#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::os::unix::fs::PermissionsExt;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;
use crate::serve_wipe::tests::{settings, values};

const UNIT: &str =
    include_str!("../../../../image/sysext/tree/usr/lib/systemd/system/torngat-web.service");
const CUSTOMERS_UNIT: &str = include_str!(
    "../../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-tenant.service"
);

const NAMES: &str = "SIGN_IN=https://signin.example.com\n\
                     APPLICATION=https://console.example.com:9443\n\
                     API=https://api.example.com:8446\n";

/// The names of the operator, the application's with a port.
pub(super) fn names() -> Names {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("names"), NAMES).unwrap();
    Names::read(dir.path()).unwrap().unwrap()
}

/// Built pages with the list of `web/`: a page that has the three names, and a script, for each name.
pub(super) fn built() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let list = include_str!("../../../../web/sites.json");
    std::fs::write(dir.path().join("sites.json"), list).unwrap();
    for (of, files) in [
        ("sign-in", &["sign-in.html", "sso.html"][..]),
        ("application", &["index.html"]),
    ] {
        let at = dir.path().join(of);
        std::fs::create_dir_all(at.join("assets")).unwrap();
        for file in files {
            let page = format!("{of} __SIGN_IN__ __APPLICATION__ __API__");
            let more = if *file == "sso.html" { ", sso" } else { "" };
            std::fs::write(at.join(file), page + more).unwrap();
        }
        let script = if of == "sign-in" {
            "index-abcd_-12.js"
        } else {
            "main-abcd_-12.js"
        };
        std::fs::write(at.join("assets").join(script), format!("{of} __API__")).unwrap();
    }
    dir
}

/// The operator's files in `dir`, the certificate for `names`: what a client trusts.
fn put(dir: &std::path::Path, names: &[&str]) -> Vec<u8> {
    std::fs::write(dir.join("names"), NAMES).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let names: Vec<_> = names.iter().map(|n| (*n).to_owned()).collect();
    let params = rcgen::CertificateParams::new(names).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let tls = dir.join("tls/pages");
    std::fs::create_dir_all(&tls).unwrap();
    std::fs::write(tls.join("cert.pem"), cert.pem()).unwrap();
    std::fs::write(tls.join("key.pem"), key.serialize_pem()).unwrap();
    let private = std::fs::Permissions::from_mode(0o640);
    std::fs::set_permissions(tls.join("key.pem"), private).unwrap();
    cert.der().to_vec()
}

/// The arguments of a program with these files, on a free port.
fn args(sites: &std::path::Path, pages: &std::path::Path) -> Args {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    Args {
        listen: free.local_addr().unwrap(),
        sites: sites.to_owned(),
        pages: pages.to_owned(),
    }
}

/// Over TLS, with no certificate asked of the client: a page, its length alone for `HEAD`, and a refusal
/// that takes no body. What is in the files after the start is given to nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_gets_the_pages_and_is_asked_for_nothing() {
    let (sites, pages) = (tempfile::tempdir().unwrap(), built());
    let trusted = put(sites.path(), &["signin.example.com", "console.example.com"]);
    let a = args(sites.path(), pages.path());
    let at = a.listen;
    let running = start(a).await.unwrap();
    std::fs::write(pages.path().join("sign-in/sign-in.html"), "changed").unwrap();
    std::fs::write(pages.path().join("sign-in/assets/new-abcd_-12.js"), "").unwrap();

    let connector =
        tokio_rustls::TlsConnector::from(torngat_apiserver::testing::client_config(&trusted, None));
    let ask = async |line: &str, host: &str, name: &'static str| {
        let tcp = TcpStream::connect(at).await.unwrap();
        let mut c = connector
            .connect(name.try_into().unwrap(), tcp)
            .await
            .unwrap();
        let ask = format!("{line} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        c.write_all(ask.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        let got = String::from_utf8(got).unwrap();
        let (head, body) = got.split_once("\r\n\r\n").unwrap();
        (head.to_owned(), body.to_owned())
    };
    let page = "sign-in https://signin.example.com https://console.example.com:9443 \
                https://api.example.com:8446";
    let signin = "signin.example.com";
    let (head, body) = ask("GET /", signin, signin).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert_eq!(body, page);
    let length = format!("content-length: {}", page.len());
    let (head, body) = ask("HEAD /", signin, signin).await;
    assert!(head.contains(&length) && body.is_empty(), "{head}: {body}");
    let new = ask("GET /assets/new-abcd_-12.js", signin, signin).await;
    assert!(new.0.starts_with("HTTP/1.1 404 "), "{}", new.0);
    let console = "console.example.com";
    let (head, _) = ask("GET /orgs/acme", "console.example.com:9443", console).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    // Every answer says the hour, and nothing else that its list does not have.
    assert!(!head.to_lowercase().contains("server:"), "{head}");
    running.stop().await;
    assert!(TcpStream::connect(at).await.is_err());
}

/// Without a certificate of its own names, or with one that is good for the API's name too, no port is
/// open; the program waits for a good one and does not end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_port_is_open_without_a_certificate_for_the_pages_alone() {
    let pages = built();
    for of in [
        &["signin.example.com"][..],
        &["*.example.com"],
        &[
            "signin.example.com",
            "console.example.com",
            "api.example.com",
        ],
    ] {
        let sites = tempfile::tempdir().unwrap();
        put(sites.path(), of);
        let a = args(sites.path(), pages.path());
        let at = a.listen;
        let waits = tokio::time::timeout(LOOK + LOOK / 2, start(a)).await;
        assert!(waits.is_err(), "{of:?}");
        assert!(TcpStream::connect(at).await.is_err(), "{of:?}");
    }
    let sites = tempfile::tempdir().unwrap();
    let begun = Instant::now();
    let a = args(sites.path(), pages.path());
    let e = start(a).await.err().unwrap().to_string();
    assert!(e.contains("names: not there"), "{e}");
    assert!(begun.elapsed() < LOOK);
}

/// #558: the unit gives the program the one port and the one capability that this takes, no call outward,
/// no local socket, and nothing of the other programs. Its sandbox is the customers' program's, line by
/// line, but for those that are narrower.
#[test]
fn the_unit_of_the_pages_gives_it_one_port_and_nothing_else() {
    let own = [
        ("SocketBindAllow", &["tcp:443"][..]),
        ("SocketBindDeny", &["any"]),
        ("AmbientCapabilities", &["CAP_NET_BIND_SERVICE"]),
        ("CapabilityBoundingSet", &["CAP_NET_BIND_SERVICE"]),
        ("ProcSubset", &["pid"]),
        ("SystemCallFilter", &["@system-service", "~connect @aio"]),
        ("RestrictAddressFamilies", &["AF_INET AF_INET6"]),
        (
            "InaccessiblePaths",
            &[
                "-/etc/torngat/tls/api -/var -/run/torngat-controller -/run/torngat \
               -/run/torngat-vm-control -/efi -/boot -/dev/shm -/dev/mqueue",
            ],
        ),
    ];
    for (key, want) in own.into_iter().chain([
        ("User", &["torngat-web"][..]),
        ("Group", &["torngat-web"]),
        ("ExecStart", &["/usr/bin/torngatd web"]),
        (
            "ConditionPathExists",
            &["/etc/torngat/names", "/usr/share/torngat/web/sites.json"],
        ),
        ("Restart", &["on-failure"]),
        ("RestartPreventExitStatus", &["217"]),
        ("StartLimitIntervalSec", &["0"]),
        ("MemoryMax", &["384M"]),
        ("MemorySwapMax", &["0"]),
        ("TasksMax", &["1024"]),
        ("OOMScoreAdjust", &["300"]),
        ("LimitCORE", &["0"]),
        ("LimitNOFILE", &["4096"]),
    ]) {
        assert_eq!(values(UNIT, key), want, "{key}");
    }
    let port = format!("tcp:{}", crate::PAGES_PORT);
    assert_eq!(values(UNIT, "SocketBindAllow"), [port]);
    assert_eq!(USER, "torngat-web");
    let list = format!("{PAGES}/sites.json");
    assert!(values(UNIT, "ConditionPathExists").contains(&list.as_str()));

    let sandbox = |unit| -> Vec<(&str, &str)> {
        let from = settings(unit)
            .into_iter()
            .skip_while(|(k, _)| *k != "UMask");
        // Where the customers' program binds the socket of its uploads.
        from.filter(|(k, _)| *k != "ReadWritePaths" && own.iter().all(|(o, _)| o != k))
            .collect()
    };
    assert!(sandbox(UNIT).len() > 20);
    assert_eq!(sandbox(UNIT), sandbox(CUSTOMERS_UNIT));
    // What makes a connection with none of the calls that the unit forbids.
    let kernel = include_str!("../../../../image/mkosi.extra/usr/lib/sysctl.d/80-torngat.conf");
    assert!(kernel.lines().any(|l| l == "net.ipv4.tcp_fastopen = 0"));
    for (key, _) in settings(UNIT) {
        let other = key.starts_with("Exec") && key != "ExecStart";
        let widens = [
            "BindPaths",
            "BindReadOnlyPaths",
            "EnvironmentFile",
            "ReadWritePaths",
            "StateDirectory",
            "SupplementaryGroups",
        ];
        assert!(!other && !widens.contains(&key), "{key}");
    }
}

/// It names nothing that reaches a store, another program or an address.
#[test]
fn the_program_of_the_pages_names_no_other_program() {
    for text in [include_str!("../web.rs"), include_str!("files.rs")] {
        let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
        let code = code.collect::<Vec<_>>().join("\n");
        for word in [
            "connect",
            "seam",
            "torngat_store",
            "Stream",
            "UdpSocket",
            "Command",
            "keys",
            "env::",
            "write",
        ] {
            assert!(!code.contains(word), "{word}");
        }
    }
}
