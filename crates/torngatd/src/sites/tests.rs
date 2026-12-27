#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;

const NAMES: &str = "SIGN_IN=https://signin.example.com\nAPPLICATION=https://console.example.com\n\
                     API=https://api.example.com:8446\n";

fn names() -> Names {
    Names::parse(NAMES).unwrap()
}

#[test]
fn the_names_are_three_origins_with_three_names() {
    let n = Names::parse(&format!("# ours\n\n{NAMES}")).unwrap();
    let hosts = [&n.sign_in, &n.application, &n.api].map(Origin::host_name);
    assert_eq!(
        hosts,
        [
            "signin.example.com",
            "console.example.com",
            "api.example.com"
        ]
    );
    for (bad, says) in [
        ("", "all three"),
        (
            "SIGN_IN=https://a.example\nAPI=https://b.example",
            "all three",
        ),
        (
            "SIGN_IN=https://a.example/",
            "line 1: SIGN_IN: an origin is",
        ),
        ("\nSIGN_IN", "line 2: SIGN_IN: an origin is"),
        ("SIGN_IN=*", "line 1: SIGN_IN: an origin is"),
        ("SIGN_IN=null", "line 1: SIGN_IN: an origin is"),
        ("API=http://a.example", "line 1: API: an origin is"),
        (
            "SIGN_IN = https://a.example",
            "line 1: SIGN_IN=, APPLICATION=",
        ),
        ("WEB=https://a.example", "line 1: SIGN_IN=, APPLICATION="),
        (
            "API=https://a.example\nAPI=https://a.example",
            "line 2: API is there twice",
        ),
        // Two ports of one name share their cookies.
        (
            "SIGN_IN=https://a.example\nAPPLICATION=https://b.example\nAPI=https://b.example:8446",
            "three different names",
        ),
    ] {
        let e = Names::parse(bad).unwrap_err();
        assert!(e.contains(says), "{bad:?}: {e}");
    }
    let dir = tempfile::tempdir().unwrap();
    assert!(Names::read(dir.path()).unwrap().is_none());
    std::fs::write(dir.path().join("names"), "x").unwrap();
    let e = Names::read(dir.path()).unwrap_err().to_string();
    assert!(e.contains("/names: line 1"), "{e}");
}

/// A certificate for `names` from `from` days from now to `to`.
fn pem(names: &[&str], from: i64, to: i64) -> (String, String) {
    let names: Vec<_> = names.iter().map(|n| (*n).to_owned()).collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    let now = OffsetDateTime::now_utc();
    params.not_before = now + time::Duration::days(from);
    params.not_after = now + time::Duration::days(to);
    let key = rcgen::KeyPair::generate().unwrap();
    (params.self_signed(&key).unwrap().pem(), key.serialize_pem())
}

/// The operator's files in a directory, and what is made of them.
struct Files {
    dir: tempfile::TempDir,
    c: Certificate,
}

impl Files {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("tls/api")).unwrap();
        let c = Certificate::of_the_api(dir.path(), &names());
        Self { dir, c }
    }

    fn put(&self, file: &str, content: &str, mode: u32) {
        let at = self.dir.path().join("tls/api").join(file);
        std::fs::write(&at, content).unwrap();
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn put_pair(&self, (chain, key): &(String, String)) {
        self.put("cert.pem", chain, 0o644);
        self.put("key.pem", key, 0o640);
    }

    /// Whether another is presented after its files are read, and why it is not.
    fn take(&mut self) -> Result<bool, String> {
        let taken = self.c.take(OffsetDateTime::now_utc());
        taken.map_err(|e| e.to_string())
    }

    /// The end of the one that is presented.
    fn end(&self) -> Option<OffsetDateTime> {
        let (_, slot) = self.c.presented.as_ref()?;
        Some(slot.validity().not_after)
    }
}

/// One that is good for a name of the pages too, by itself or by a `*`, would let who has it answer in
/// their place, and the other way round.
#[test]
fn a_certificate_that_covers_another_program_s_name_is_refused() {
    let mut f = Files::new();
    let api = "api.example.com";
    for (of, says) in [
        (
            vec![api, "signin.example.com"],
            "for signin.example.com too",
        ),
        (
            vec![api, "console.example.com"],
            "for console.example.com too",
        ),
        (vec!["*.example.com"], "for signin.example.com too"),
        (vec![api, "*.EXAMPLE.com"], "for signin.example.com too"),
        (vec!["signin.example.com"], "not for api.example.com"),
        (vec!["*.com"], "not for api.example.com"),
    ] {
        f.put_pair(&pem(&of, -1, 90));
        let e = f.take().unwrap_err();
        assert!(e.contains(says), "{of:?}: {e}");
        assert!(f.c.look().is_none(), "{of:?}");
        f.c.read = None;
    }
    // Names that are nobody else's are no matter.
    f.put_pair(&pem(&[api, "www.example.com", "*.api.example.com"], -1, 90));
    assert_eq!(f.take(), Ok(true));
}

/// A new certificate is presented from the next time its files are read; one that cannot be taken leaves
/// the one before in its place, whatever is wrong with it.
#[test]
fn a_certificate_is_read_again_and_a_bad_one_changes_nothing() {
    let mut f = Files::new();
    assert!(f.take().unwrap_err().contains("cert.pem"));
    let first = pem(&["api.example.com"], -1, 30);
    f.put_pair(&first);
    let slot = {
        assert_eq!(f.take(), Ok(true));
        f.c.look().unwrap()
    };
    let end = f.end();
    assert_eq!(f.take(), Ok(false));

    let other = pem(&["api.example.com"], -1, 60);
    for (name, bad) in [
        ("another key's", (other.0.clone(), first.1.clone())),
        ("over", pem(&["api.example.com"], -9, -1)),
        ("not yet", pem(&["api.example.com"], 1, 9)),
        ("the pages'", pem(&["signin.example.com"], -1, 60)),
        ("damaged", ("x".into(), other.1.clone())),
        ("cut", (other.0[..200].into(), other.1.clone())),
    ] {
        f.put_pair(&bad);
        assert!(f.take().is_err(), "{name}");
        assert_eq!(f.end(), end, "{name}");
    }
    std::fs::remove_file(f.dir.path().join("tls/api/key.pem")).unwrap();
    assert!(f.take().is_err());

    f.put_pair(&other);
    // Within the minute it is not read.
    assert!(Arc::ptr_eq(&f.c.look().unwrap(), &slot));
    assert_eq!(f.end(), end);
    f.c.read = Instant::now().checked_sub(READ_AGAIN);
    assert!(
        Arc::ptr_eq(&f.c.look().unwrap(), &slot),
        "the listener's own"
    );
    assert!(f.end() > end);
}

/// A key that every user of the machine can read, or write, is taken by none of our programs; and why
/// it is not says nothing of it.
#[test]
fn a_key_that_others_can_read_is_refused() {
    let mut f = Files::new();
    let pair = pem(&["api.example.com"], -1, 90);
    f.put_pair(&pair);
    for mode in [0o644, 0o642, 0o641] {
        f.put("key.pem", &pair.1, mode);
        let e = f.take().unwrap_err();
        assert!(e.contains("mode 0640"), "{mode:o}: {e}");
    }
    f.put("key.pem", &format!("{}x", &pair.1[..60]), 0o640);
    let e = f.take().unwrap_err();
    assert!(!e.contains(&pair.1[30..50]), "{e}");
    f.put("key.pem", &"x".repeat(MAX_FILE as usize + 1), 0o640);
    assert!(f.take().unwrap_err().contains("too long"));
    f.put("key.pem", &pair.1, 0o600);
    assert_eq!(f.take(), Ok(true));
}

/// From fourteen days before the end it is said once a day, and at once of one that is new.
#[test]
fn a_certificate_that_ends_soon_is_warned_of() {
    let mut f = Files::new();
    let now = OffsetDateTime::now_utc();
    f.put_pair(&pem(&["api.example.com"], -1, 15));
    f.c.read_again(now);
    assert_eq!(f.c.warned, None);
    f.c.read_again(now + time::Duration::days(2));
    let said = f.c.warned;
    assert!(said.is_some());
    f.c.read_again(now + time::Duration::days(2));
    assert_eq!(f.c.warned, said);
    f.put_pair(&pem(&["api.example.com"], -1, 90));
    f.c.read_again(now);
    assert_eq!(f.c.warned, None);
}
