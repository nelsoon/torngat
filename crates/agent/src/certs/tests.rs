#![allow(clippy::unwrap_used)]
use super::*;
use crate::testing::Renewing;
use crate::{NodeKey, backoff};

#[test]
fn a_certificate_replaced_on_disk_is_picked_up_only_if_usable() {
    use torngat_pki::{LEAF_LIFETIME, Validity};
    let ca = torngat_pki::Ca::generate().unwrap();
    let n1 = torngat_api::Name::new("n1").unwrap();
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let issue = |ca: &torngat_pki::Ca, csr: &[u8], n: &torngat_api::Name, v: Validity| {
        ca.sign_node_csr_with(csr, n, v)
            .unwrap()
            .chain_pem
            .into_bytes()
    };
    // Issued now, and a little later (whole seconds: it expires later).
    let at = |secs| Validity::starting(now + time::Duration::seconds(secs), LEAF_LIFETIME);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    let first = issue(&ca, &csr, &n1, at(0));
    let mut cfg = AgentConfig {
        controller_url: "https://127.0.0.1:1".into(),
        controller_name: "controller.torngat".into(),
        ca_pem: ca.cert_pem().as_bytes().to_vec(),
        cert_pem: first.clone(),
        key: NodeKey::File(key.serialize_pem().into_bytes()),
        cert_path: None,
        reconnect: backoff::Policy::AGENT,
        member: None,
        follow: None,
    };
    assert!(renewed_cert(&cfg).is_none(), "no file to look at");
    cfg.cert_path = Some(path.clone());
    assert!(
        renewed_cert(&cfg).is_none(),
        "unreadable: the current one stays"
    );
    std::fs::write(&path, &first).unwrap();
    assert!(renewed_cert(&cfg).is_none(), "the same one");
    // Not usable: the current one stays.
    let other = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
    let day = time::Duration::days(1);
    for (what, bad) in [
        ("empty", Vec::new()),
        ("no certificate", key.serialize_pem().into_bytes()),
        ("another key", issue(&ca, &other, &n1, at(2))),
        (
            "another node",
            issue(&ca, &csr, &torngat_api::Name::new("n2").unwrap(), at(2)),
        ),
        (
            "another CA",
            issue(&torngat_pki::Ca::generate().unwrap(), &csr, &n1, at(2)),
        ),
        ("older", issue(&ca, &csr, &n1, at(-3600))),
        (
            "expired",
            issue(
                &ca,
                &csr,
                &n1,
                Validity {
                    not_before: now - day * 2,
                    not_after: now - day,
                },
            ),
        ),
        (
            "not valid yet",
            issue(
                &ca,
                &csr,
                &n1,
                Validity {
                    not_before: now + day,
                    not_after: now + day * 400,
                },
            ),
        ),
    ] {
        std::fs::write(&path, &bad).unwrap();
        assert!(renewed_cert(&cfg).is_none(), "{what}");
        // The same check for a renewed certificate the controller answers with.
        assert!(usable(&cfg, &first, &bad, now).is_err(), "{what}");
    }
    // Renewed: for the same key and name, from the same CA, expiring later.
    let second = issue(&ca, &csr, &n1, at(2));
    assert_eq!(usable(&cfg, &first, &second, now), Ok(()));
    std::fs::write(&path, &second).unwrap();
    let next = renewed_cert(&cfg).unwrap();
    assert_eq!(next.cert_pem, second);
    assert_eq!(next.cert_path, cfg.cert_path);
    assert_eq!(next.controller_url, cfg.controller_url);
    // What it reports holding: the one it would use.
    assert_eq!(
        held_expiry(&cfg),
        Some(
            Validity::of(&first_cert(&second).unwrap())
                .unwrap()
                .not_after
        )
    );
}

/// #144 step 1, S1-6: a node certificate the controller program relays is written only when
/// it expires later than the one held (else left, `Ok(false)`) and is [`usable`]; a refusal
/// leaves the file as it was.
#[test]
fn a_relayed_node_certificate_is_taken_only_if_newer_and_usable() {
    use torngat_pki::{LEAF_LIFETIME, Validity};
    let ca = torngat_pki::Ca::generate().unwrap();
    let n1 = torngat_api::Name::new("n1").unwrap();
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let at = |secs| Validity::starting(now + time::Duration::seconds(secs), LEAF_LIFETIME);
    let issue = |ca: &torngat_pki::Ca, csr: &[u8], v: Validity| {
        ca.sign_node_csr_with(csr, &n1, v)
            .unwrap()
            .chain_pem
            .into_bytes()
    };
    let first = issue(&ca, &csr, at(0));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    let cfg = AgentConfig {
        controller_url: "https://127.0.0.1:1".into(),
        controller_name: "controller.torngat".into(),
        ca_pem: ca.cert_pem().as_bytes().to_vec(),
        cert_pem: first.clone(),
        key: NodeKey::File(key.serialize_pem().into_bytes()),
        cert_path: Some(path.clone()),
        reconnect: backoff::Policy::AGENT,
        member: None,
        follow: None,
    };
    std::fs::write(&path, &first).unwrap();
    let other = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
    for (what, bad) in [
        ("no certificate", key.serialize_pem().into_bytes()),
        ("another key", issue(&ca, &other, at(2))),
        (
            "another CA",
            issue(&torngat_pki::Ca::generate().unwrap(), &csr, at(2)),
        ),
    ] {
        assert!(take_node_certificate(&cfg, &path, &bad).is_err(), "{what}");
        assert_eq!(std::fs::read(&path).unwrap(), first, "{what}");
    }
    assert_eq!(
        take_node_certificate(&cfg, &path, &issue(&ca, &csr, at(-3600))),
        Ok(false)
    );
    assert_eq!(take_node_certificate(&cfg, &path, &first), Ok(false));
    assert_eq!(std::fs::read(&path).unwrap(), first);
    let second = issue(&ca, &csr, at(2));
    assert_eq!(take_node_certificate(&cfg, &path, &second), Ok(true));
    assert_eq!(std::fs::read(&path).unwrap(), second);
    assert_eq!(take_node_certificate(&cfg, &path, &second), Ok(false));
}

/// `wait_for_attempt` for `wait`, from the file as it is now, and how long it took.
async fn timed_wait(cfg: &AgentConfig, wait: Duration) -> (Option<AgentConfig>, Duration) {
    timed_wait_since(cfg, wait, cert_stamp(cfg)).await
}

/// `wait_for_attempt` for `wait`, from the file as it was at `before`, and how long it took.
async fn timed_wait_since(
    cfg: &AgentConfig,
    wait: Duration,
    before: Option<Stamp>,
) -> (Option<AgentConfig>, Duration) {
    let start = tokio::time::Instant::now();
    let next = wait_for_attempt(cfg, wait, before).await;
    (next, start.elapsed())
}

/// Written while the node was trying to connect: the next wait ends at its start.
#[tokio::test(start_paused = true)]
async fn a_certificate_written_during_an_attempt_ends_the_next_wait_at_once() {
    let r = Renewing::new();
    let before = cert_stamp(&r.cfg);
    let renewed = r.issued(2);
    replace_private(&r.path, &renewed).unwrap();
    let (next, took) = timed_wait_since(&r.cfg, Duration::from_secs(60), before).await;
    assert_eq!(next.unwrap().cert_pem, renewed);
    assert_eq!(took, Duration::ZERO);
}

/// A file whose metadata did not change is not read during the wait, only at its end: here
/// one rewritten in place with a new certificate of the same size and its old modification
/// time.
#[tokio::test(start_paused = true)]
async fn a_file_whose_metadata_did_not_change_is_read_only_at_the_end_of_the_wait() {
    let r = Renewing::new();
    let len = r.cfg.cert_pem.len();
    let renewed = (2..200)
        .map(|secs| r.issued(secs))
        .find(|c| c.len() == len)
        .unwrap();
    let before = cert_stamp(&r.cfg);
    let modified = std::fs::metadata(&r.path).unwrap().modified().unwrap();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(&r.path)
        .unwrap();
    std::io::Write::write_all(&mut f, &renewed).unwrap();
    f.set_modified(modified).unwrap();
    drop(f);
    assert_eq!(cert_stamp(&r.cfg), before, "the same metadata");
    let wait = Duration::from_secs(10);
    let (next, took) = timed_wait_since(&r.cfg, wait, before).await;
    assert_eq!(took, wait, "not read during the wait");
    assert_eq!(next.unwrap().cert_pem, renewed, "read at its end");
}

/// A certificate file removed, or replaced by a directory, during a wait: the wait runs its
/// course and reads the file once, so warns once (`from_disk`).
#[tokio::test(start_paused = true)]
async fn a_certificate_file_gone_during_a_wait_is_read_once() {
    let r = Renewing::new();
    let wait = Duration::from_secs(10);
    let gone: [fn(&std::path::Path); 2] = [
        |p| std::fs::remove_file(p).unwrap(),
        |p| std::fs::create_dir(p).unwrap(),
    ];
    for go in gone {
        let path = r.path.clone();
        let change = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            go(&path);
        });
        let mut reads = 0;
        let start = tokio::time::Instant::now();
        let next = wait_reading(Some(&r.path), wait, stamp(&r.path), || {
            reads += 1;
            renewed_cert(&r.cfg)
        })
        .await;
        change.await.unwrap();
        assert!(next.is_none());
        assert_eq!(start.elapsed(), wait);
        assert_eq!(reads, 1);
        let _ = std::fs::remove_dir(&r.path);
    }
    // Unchanged through a wait: read once, at its end, as before each attempt.
    let mut reads = 0;
    let next = wait_reading(Some(&r.path), wait, stamp(&r.path), || {
        reads += 1;
        renewed_cert(&r.cfg)
    })
    .await;
    assert!(next.is_none());
    assert_eq!(reads, 1);
}

#[test]
fn a_certificate_file_is_read_up_to_64_kib() {
    let r = Renewing::new();
    let mut big = r.issued(2);
    assert_eq!(read_bounded(&r.path).unwrap(), r.cfg.cert_pem);
    big.resize(64 * 1024, b'\n');
    replace_private(&r.path, &big).unwrap();
    assert_eq!(read_bounded(&r.path).unwrap(), big);
    big.push(b'\n');
    replace_private(&r.path, &big).unwrap();
    assert!(read_bounded(&r.path).is_err());
    assert!(renewed_cert(&r.cfg).is_none());
}

#[tokio::test(start_paused = true)]
async fn a_new_certificate_on_disk_ends_the_wait_within_a_second() {
    let r = Renewing::new();
    let renewed = r.issued(2);
    let writer = r.write_after(Duration::from_millis(2500), renewed.clone());
    let (next, took) = timed_wait(&r.cfg, Duration::from_secs(60)).await;
    writer.await.unwrap();
    assert_eq!(next.unwrap().cert_pem, renewed);
    // Seen at the first look after it was written.
    assert_eq!(took, Duration::from_secs(3));
}

#[tokio::test(start_paused = true)]
async fn without_a_new_certificate_the_wait_runs_its_course() {
    let r = Renewing::new();
    let wait = Duration::from_secs(10);
    // Nothing written.
    let (next, took) = timed_wait(&r.cfg, wait).await;
    assert!(next.is_none());
    assert_eq!(took, wait);
    // Written again the same (a new file: another inode, another time), then an unusable one.
    let other_ca = torngat_pki::Ca::generate().unwrap();
    let unusable = other_ca
        .sign_node_csr_with(&r.csr, &torngat_api::Name::new("n1").unwrap(), {
            torngat_pki::Validity::starting(r.now, torngat_pki::LEAF_LIFETIME)
        })
        .unwrap()
        .chain_pem
        .into_bytes();
    let same = r.write_after(Duration::from_millis(2500), r.cfg.cert_pem.clone());
    let bad = r.write_after(Duration::from_millis(5500), unusable);
    let (next, took) = timed_wait(&r.cfg, wait).await;
    same.await.unwrap();
    bad.await.unwrap();
    assert!(next.is_none());
    assert_eq!(took, wait);
    // No file to look at: a plain wait.
    let mut cfg = r.cfg.clone();
    cfg.cert_path = None;
    let (next, took) = timed_wait(&cfg, wait).await;
    assert!(next.is_none());
    assert_eq!(took, wait);
}

/// Once the new certificate is in use, the file wakes the wait again only for one that expires
/// later still: one going back to the old one, or written again, does not.
#[tokio::test(start_paused = true)]
async fn a_certificate_wakes_the_wait_once() {
    let r = Renewing::new();
    let first = r.cfg.cert_pem.clone();
    let second = r.issued(2);
    let writer = r.write_after(Duration::from_millis(500), second.clone());
    let (next, _) = timed_wait(&r.cfg, Duration::from_secs(60)).await;
    writer.await.unwrap();
    let cfg = next.unwrap();
    assert_eq!(cfg.cert_pem, second);
    // In use now: the next wait runs its course, though the file changes back and forth.
    let wait = Duration::from_secs(10);
    let back = r.write_after(Duration::from_millis(2500), first);
    let again = r.write_after(Duration::from_millis(5500), second.clone());
    let (next, took) = timed_wait(&cfg, wait).await;
    back.await.unwrap();
    again.await.unwrap();
    assert!(next.is_none());
    assert_eq!(took, wait);
    // A later one wakes it again.
    let third = r.issued(4);
    let writer = r.write_after(Duration::from_millis(1500), third.clone());
    let (next, took) = timed_wait(&cfg, wait).await;
    writer.await.unwrap();
    assert_eq!(next.unwrap().cert_pem, third);
    assert_eq!(took, Duration::from_secs(2));
}

#[test]
fn concurrent_writers_never_leave_an_empty_or_mixed_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    // Contents of different lengths: a mix or a cut would show.
    let contents: Vec<Vec<u8>> = (1..=4u8)
        .map(|i| vec![b'a' + i; 4096 * usize::from(i)])
        .collect();
    replace_private(&path, &contents[0]).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let (path, contents, stop) = (path.clone(), contents.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let got = std::fs::read(&path).unwrap();
                assert!(contents.contains(&got), "a file of {} bytes", got.len());
            }
        })
    };
    let writers: Vec<_> = contents
        .iter()
        .cloned()
        .map(|c| {
            let path = path.clone();
            std::thread::spawn(move || {
                for _ in 0..50 {
                    replace_private(&path, &c).unwrap();
                }
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    reader.join().unwrap();
    assert!(contents.contains(&std::fs::read(&path).unwrap()));
}

#[test]
fn an_older_certificate_never_replaces_a_later_one() {
    use torngat_pki::{LEAF_LIFETIME, Validity};
    let ca = torngat_pki::Ca::generate().unwrap();
    let n1 = torngat_api::Name::new("n1").unwrap();
    let csr = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let issue = |secs| {
        let v = Validity::starting(now + time::Duration::seconds(secs), LEAF_LIFETIME);
        ca.sign_node_csr_with(&csr, &n1, v)
            .unwrap()
            .chain_pem
            .into_bytes()
    };
    let (older, later) = (issue(0), issue(10));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    assert!(replace_certificate(&path, &later).unwrap(), "no file yet");
    assert!(!replace_certificate(&path, &older).unwrap());
    assert!(!replace_certificate(&path, &later).unwrap(), "the same");
    assert_eq!(std::fs::read(&path).unwrap(), later);
    assert!(replace_certificate(&path, b"junk").is_err());
    assert_eq!(std::fs::read(&path).unwrap(), later);
    // A file that is not a certificate is replaced.
    std::fs::write(&path, b"").unwrap();
    assert!(replace_certificate(&path, &older).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), older);
}

#[test]
fn another_process_writes_through_a_temp_file_of_its_own() {
    let ca = torngat_pki::Ca::generate().unwrap();
    let n1 = torngat_api::Name::new("n1").unwrap();
    let pem = ca.issue_node(&n1).unwrap().chain_pem.into_bytes();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.pem");
    // The running process's temp file is in the way: not used.
    std::fs::create_dir(dir.path().join("node.pem.tmp")).unwrap();
    // Left by a process that is gone (above any pid Linux gives), and by one that runs (this
    // one's parent): only the first is removed. Other names are left alone.
    let gone = dir.path().join("node.pem.4194305.tmp");
    let alive = dir.path().join(format!(
        "node.pem.{}.tmp",
        std::os::unix::process::parent_id()
    ));
    let other = dir.path().join("node.pem.x1.tmp");
    for f in [&gone, &alive, &other] {
        std::fs::write(f, b"half").unwrap();
    }
    assert!(replace_certificate_apart(&path, &pem).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), pem);
    assert!(!gone.exists());
    assert!(alive.exists() && other.exists());
    let own = dir
        .path()
        .join(format!("node.pem.{}.tmp", std::process::id()));
    assert!(!own.exists(), "renamed into place");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_write_that_fails_leaves_no_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    // The target is a directory with something in it: the rename fails.
    let path = dir.path().join("node.key");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("x"), b"x").unwrap();
    let tmp = dir.path().join("node.key.tmp");
    assert!(write_replacing(&path, b"secret", &tmp).is_err());
    assert!(!tmp.exists(), "the temp file is removed on failure");
}

#[test]
fn after_a_renewal_the_next_attempt_waits_at_least_a_minute() {
    let at = |s| time::OffsetDateTime::from_unix_timestamp(s).unwrap();
    let v = torngat_pki::Validity {
        not_before: at(0),
        not_after: at(3_000_000),
    };
    // Already due on this clock: not again at once.
    assert_eq!(wait_after_renewal(&v, at(2_500_000)), RENEW_RETRY_MIN);
    // Otherwise until it is due, at most an hour at a time.
    assert_eq!(
        wait_after_renewal(&v, at(1_999_000)),
        Duration::from_secs(1000)
    );
    assert_eq!(wait_after_renewal(&v, at(0)), Duration::from_secs(3600));
}

#[test]
fn failed_renewals_are_retried_doubling_up_to_an_hour() {
    let mut waits = vec![RENEW_RETRY_MIN];
    for _ in 0..8 {
        let last = *waits.last().unwrap();
        waits.push(next_retry(last));
    }
    let minutes: Vec<u64> = waits.iter().map(|d| d.as_secs() / 60).collect();
    assert_eq!(minutes, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
}

#[test]
fn renewal_waits_for_two_thirds_of_the_lifetime() {
    let at = |s| time::OffsetDateTime::from_unix_timestamp(s).unwrap();
    let v = torngat_pki::Validity {
        not_before: at(0),
        not_after: at(3_000_000),
    };
    // Due at 2,000,000 s; waits are at most an hour.
    assert_eq!(renewal_wait(&v, at(0)), Duration::from_secs(3600));
    assert_eq!(renewal_wait(&v, at(1_999_000)), Duration::from_secs(1000));
    assert_eq!(renewal_wait(&v, at(2_000_000)), Duration::ZERO);
    assert_eq!(renewal_wait(&v, at(4_000_000)), Duration::ZERO, "expired");
}
