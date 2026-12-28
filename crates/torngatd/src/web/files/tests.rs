#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::web::tests::{built, names};

/// The policy of every page of ours, but for whom it may call.
const POLICY: &str = "default-src 'none'; script-src 'self'; \
    style-src 'self' 'sha256-38RhXrc7EdReTKsOm23ZPOCUgniTUUcjky8QOOrQx6o='; \
    img-src 'self' data:; font-src 'self'; connect-src https://api.example.com:8446; \
    frame-ancestors 'none'; base-uri 'none'; form-action 'none'; \
    require-trusted-types-for 'script'; trusted-types 'none'";
const NOTHING: &str = "default-src 'none'; frame-ancestors 'none'";
const NO_PASSKEYS: &str = "publickey-credentials-create=(), publickey-credentials-get=()";

const SIGN_IN: &str = "signin.example.com";
const CONSOLE: &str = "console.example.com:9443";

fn asks(method: &str, host: &str, path: &str) -> Request {
    let ask = Request::builder().method(method).uri(path);
    ask.header(header::HOST, host).body(Body::empty()).unwrap()
}

/// Every header of each kind of answer, written out: the policy, who may use passkeys, how long it is
/// kept. The list is the one that the built pages come with.
#[test]
fn every_answer_has_these_headers_and_no_other() {
    let dir = built();
    let files = Files::read(dir.path(), &names()).unwrap();
    // Its page asks an identity provider, wherever that is, and has no passkeys to be asked for.
    let any = POLICY.replace(":8446;", ":8446 https:;");
    // This one alone sends a form, and that to a program on the person's computer.
    let first = POLICY.replace("form-action 'none'", "form-action http://127.0.0.1:*");
    let own_page = "publickey-credentials-create=(self), publickey-credentials-get=(self)";
    let html = ("text/html; charset=utf-8", "no-cache");
    let script = (
        "text/javascript; charset=utf-8",
        "public, max-age=31536000, immutable",
    );
    let refusal = ("text/plain", "no-store");
    for (method, host, path, status, policy, passkeys, (kind, kept)) in [
        ("GET", SIGN_IN, "/", 200, first.as_str(), own_page, html),
        (
            "GET",
            SIGN_IN,
            "/sso/acme/corp?code=x",
            200,
            &any,
            NO_PASSKEYS,
            html,
        ),
        ("HEAD", CONSOLE, "/", 200, POLICY, NO_PASSKEYS, html),
        ("GET", CONSOLE, "/orgs/a/b", 200, POLICY, NO_PASSKEYS, html),
        (
            "GET",
            SIGN_IN,
            "/assets/index-abcd_-12.js",
            200,
            NOTHING,
            NO_PASSKEYS,
            script,
        ),
        ("GET", SIGN_IN, "/x", 404, NOTHING, NO_PASSKEYS, refusal),
        ("POST", SIGN_IN, "/", 405, NOTHING, NO_PASSKEYS, refusal),
        ("GET", "x", "/", 421, NOTHING, NO_PASSKEYS, refusal),
    ] {
        let answer = files.answer(&asks(method, host, path));
        assert_eq!(answer.status, status, "{method} {host}{path}");
        let mut want = BTreeMap::from([
            ("cache-control", kept),
            ("content-security-policy", policy),
            ("content-type", kind),
            ("cross-origin-opener-policy", "same-origin"),
            ("permissions-policy", passkeys),
            ("referrer-policy", "no-referrer"),
            ("strict-transport-security", "max-age=31536000"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
        ]);
        if status == 405 {
            want.insert("allow", "GET, HEAD");
        }
        let got = answer.headers.iter();
        let got: BTreeMap<_, _> = got
            .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
            .collect();
        assert_eq!(got, want, "{method} {host}{path}");
        assert_eq!(answer.headers.len(), want.len(), "one of each");
    }
}

/// Each name gives its own pages and assets, at exactly their paths, and nothing of the other's. Which
/// it is comes from `Host` alone, the whole of it.
#[test]
fn a_name_gives_its_own_files_alone() {
    let dir = built();
    let files = Files::read(dir.path(), &names()).unwrap();
    let body = |host: &str, path: &str| {
        let answer = files.answer(&asks("GET", host, path));
        let text = String::from_utf8_lossy(&answer.body).into_owned();
        (answer.status.as_u16(), text)
    };
    let page =
        "https://signin.example.com https://console.example.com:9443 https://api.example.com:8446";
    assert_eq!(body(SIGN_IN, "/"), (200, format!("sign-in {page}")));
    assert_eq!(body(SIGN_IN, "/?a=b").0, 200);
    for path in ["/", "/orgs/", "/orgs/acme", "/orgs/a/%2e%2e/%00"] {
        assert_eq!(body(CONSOLE, path), (200, format!("application {page}")));
    }
    for path in ["/sso/", "/sso/acme/corp", "/sso/a/b/c?state=x"] {
        assert_eq!(body(SIGN_IN, path), (200, format!("sign-in {page}, sso")));
    }
    let script = "/assets/index-abcd_-12.js";
    // What is in a script is not touched.
    assert_eq!(body(SIGN_IN, script), (200, "sign-in __API__".to_owned()));
    for (host, path) in [
        (CONSOLE, script),
        (SIGN_IN, "/orgs/acme"),
        (CONSOLE, "/orgs"),
        (SIGN_IN, "/index.html"),
        (SIGN_IN, "/sign-in.html"),
        (SIGN_IN, "/sso.html"),
        (SIGN_IN, "/sso"),
        (CONSOLE, "/sso/acme/corp"),
        (SIGN_IN, "/sites.json"),
        (SIGN_IN, "/assets"),
        (SIGN_IN, "/assets/"),
        (SIGN_IN, "/assets/../index.html"),
        (SIGN_IN, "/assets/../sign-in.html"),
        (SIGN_IN, "/assets/..%2findex.html"),
        (SIGN_IN, "/assets/../../application/index.html"),
        (SIGN_IN, "//assets/index-abcd_-12.js"),
        (SIGN_IN, "/etc/torngat/names"),
        // With it, another name could use the passkeys of this one.
        (SIGN_IN, "/.well-known/webauthn"),
    ] {
        assert_eq!(body(host, path), (404, "Not Found".to_owned()), "{path}");
    }
    for host in [
        "",
        "example.com",
        "api.example.com:8446",
        "console.example.com",
        "signin.example.com:443",
        "SIGNIN.example.com",
        "signin.example.com.",
        "signin.example.com, console.example.com:9443",
    ] {
        assert_eq!(body(host, "/").0, 421, "{host:?}");
    }
    let status = |req: &Request| files.answer(req).status.as_u16();
    let mut req = asks("GET", SIGN_IN, "/");
    let again = HeaderValue::from_static(SIGN_IN);
    req.headers_mut().append(header::HOST, again);
    assert_eq!(status(&req), 421, "twice");
    req.headers_mut().remove(header::HOST);
    assert_eq!(status(&req), 421, "none");
    // The line of a request that has a whole address says the same as `Host`, or is refused.
    let whole = |of: &str| status(&asks("GET", SIGN_IN, &format!("https://{of}/")));
    assert_eq!((whole(SIGN_IN), whole(CONSOLE)), (200, 421));
}

/// What a browser would be given wrongly, or could not be told apart after a change, stops the start.
#[test]
fn a_file_that_cannot_be_given_rightly_is_an_error() {
    let fails = |change: &dyn Fn(&Path)| {
        let dir = built();
        change(dir.path());
        let e = Files::read(dir.path(), &names()).unwrap_err();
        e.to_string()
    };
    for name in [
        "index.js",
        "index-abc.js",
        "index-abcd_-12.html",
        "index-abcd_-12",
        "a b-abcd_-12.js",
        "é-abcd_-12.js",
    ] {
        let put = |dir: &Path| std::fs::write(dir.join("sign-in/assets").join(name), "").unwrap();
        let e = fails(&put);
        assert!(e.contains("not NAME-HASH.EXT"), "{name}: {e}");
    }
    for (gone, says) in [
        ("sites.json", "sites.json: No such file"),
        ("sign-in/sign-in.html", "sign-in/sign-in.html: No such file"),
        ("sign-in/sso.html", "sign-in/sso.html: No such file"),
    ] {
        let e = fails(&|dir| std::fs::remove_file(dir.join(gone)).unwrap());
        assert!(e.contains(says), "{e}");
    }
    let e = fails(&|dir| std::fs::remove_dir_all(dir.join("application/assets")).unwrap());
    assert!(e.contains("application/assets: No such file"), "{e}");
    let wrong = r#"{"everywhere": {}, "sign-in": {}, "application": {}, "more": {}}"#;
    let e = fails(&|dir| std::fs::write(dir.join("sites.json"), wrong).unwrap());
    assert!(e.contains("unknown field `more`"), "{e}");
}
