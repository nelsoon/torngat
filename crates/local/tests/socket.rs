//! The agent's socket as a process sees it: who is admitted, the order of requests, the bounds,
//! the relays, the CA pin.

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use torngat_api::Name;
use torngat_api::node::MemberKind;
use torngat_local::client::{Client, ClientError};
use torngat_local::message::{
    Certificate, Chain, Code, Csr, Member, Membership, NodeCsr, Outcome, Refusal, Report,
};
use torngat_local::server::{
    Config, FRAME_WITHIN, HANDLER_WITHIN, HELLO_WITHIN, Handler, IDLE_WITHIN, MAX_CONNECTIONS,
    NODE_CSR_EVERY, PEER_CERTIFICATE_EVERY, Server,
};

type Res = Result<(), Box<dyn std::error::Error>>;

const CA_A: &str = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
const CA_B: &str = "-----BEGIN CERTIFICATE-----\nAQIE\n-----END CERTIFICATE-----\n";
const LEAF: &str = "-----BEGIN CERTIFICATE-----\nBQYH\n-----END CERTIFICATE-----\n";
const CSR: &str = "-----BEGIN CERTIFICATE REQUEST-----\nBAUG\n-----END CERTIFICATE REQUEST-----\n";
const UID: &str = "0123456789abcdef0123456789abcdef";

fn chain(s: &str) -> Chain {
    Chain::try_from(s.to_owned()).unwrap_or_else(|e| unreachable!("{e}"))
}

/// A temporary directory of the test's user alone (mode 0700, whatever the umask), as the
/// socket's directory must be.
fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn cert(s: &str) -> Certificate {
    Certificate::try_from(s.to_owned()).unwrap_or_else(|e| unreachable!("{e}"))
}

fn csr() -> Csr {
    Csr::try_from(CSR.to_owned()).unwrap_or_else(|e| unreachable!("{e}"))
}

fn membership(id: u64, ca: &str, end: bool) -> Membership {
    Membership {
        node: Name::new("n1").unwrap_or_else(|e| unreachable!("{e}")),
        ca: cert(ca),
        member: Some(Member {
            id,
            cluster: UID.into(),
            kind: MemberKind::Controller,
            address: None,
            bootstrap: None,
        }),
        services: true,
        end,
    }
}

/// What the agent's side was asked, and what it answers.
#[derive(Default)]
struct Fake {
    membership: Mutex<Option<Membership>>,
    calls: Mutex<Vec<String>>,
    reports: Mutex<Vec<Report>>,
    /// Refuse reports with this, when set.
    report_refusal: Mutex<Option<Refusal>>,
    /// The node's chain `node_csr` answers, when set.
    node_chain: Mutex<Option<Chain>>,
    /// `node_csr` answers only after an hour.
    slow: Mutex<bool>,
    /// `peer_certificate` is refused (no leader), when set.
    peer_fails: Mutex<bool>,
}

impl Fake {
    fn with(m: Option<Membership>) -> Arc<Self> {
        let f = Self::default();
        *f.membership.lock().unwrap_or_else(|e| e.into_inner()) = m;
        Arc::new(f)
    }
    fn set(&self, m: Option<Membership>) {
        *self.membership.lock().unwrap_or_else(|e| e.into_inner()) = m;
    }
    fn called(&self, what: String) {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(what);
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Handler for Fake {
    async fn hello(&self) -> Result<Option<Membership>, Refusal> {
        self.called("hello".into());
        Ok(self
            .membership
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone())
    }
    async fn peer_certificate(&self, id: u64, csr: Csr) -> Result<Chain, Refusal> {
        assert_eq!(csr.as_str(), CSR);
        self.called(format!("peer_certificate {id}"));
        if *self.peer_fails.lock().unwrap_or_else(|e| e.into_inner()) {
            return Err(Refusal::new(Code::Unavailable, "no leader"));
        }
        Ok(chain(LEAF))
    }
    async fn controller_certificate(&self, csr: Csr, peer_csr: Csr) -> Result<Chain, Refusal> {
        assert_eq!(csr.as_str(), CSR);
        assert_eq!(peer_csr.as_str(), CSR);
        self.called("controller_certificate".into());
        Err(Refusal::new(Code::Unavailable, "no leader"))
    }
    async fn node_csr(&self) -> Result<NodeCsr, Refusal> {
        self.called("node_csr".into());
        if *self.slow.lock().unwrap_or_else(|e| e.into_inner()) {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        let chain = self
            .node_chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| chain(LEAF));
        Ok(NodeCsr { csr: csr(), chain })
    }
    async fn node_chain(&self) -> Result<Chain, Refusal> {
        self.called("node_chain".into());
        Ok(chain(LEAF))
    }
    async fn node_certificate(&self, chain: Chain) -> Result<Outcome, Refusal> {
        self.called(format!("node_certificate {}", chain.der().len()));
        Ok(Outcome::Kept)
    }
    async fn report(&self, report: Report) -> Result<(), Refusal> {
        self.called("report".into());
        if let Some(r) = self
            .report_refusal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Err(r);
        }
        self.reports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(report);
        Ok(())
    }
}

struct Running {
    _dir: tempfile::TempDir,
    path: PathBuf,
    uid: u32,
    gid: u32,
}

/// A socket in a fresh directory, for the test's own group, admitting `peer_uid` (the test's own
/// user when `None`), served with `h`.
fn start(h: Arc<Fake>, peer_uid: Option<u32>) -> Result<Running, Box<dyn std::error::Error>> {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let (uid, gid) = (meta.uid(), meta.gid());
    let path = dir.path().join("agent.sock");
    let server = Server::bind(&Config {
        path: path.clone(),
        group: gid,
        peer_uid: peer_uid.unwrap_or(uid),
    })?;
    tokio::spawn(server.serve(h, std::future::pending()));
    Ok(Running {
        _dir: dir,
        path,
        uid,
        gid,
    })
}

/// A `hello` of this release's protocol as a raw frame.
fn hello_frame() -> Vec<u8> {
    let body = format!(
        r#"{{"protocol":{},"release":"r"}}"#,
        torngat_local::PROTOCOL
    );
    let mut out = vec![b'H'];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

/// Everything the agent sends on a raw connection until it closes it.
async fn rest(s: &mut UnixStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

fn refused(e: &ClientError, code: Code) -> bool {
    matches!(e, ClientError::Refused(r) if r.code == code)
}

// H1, by mode: the socket is 0660, of the controller user's group, and never at its path with
// another mode (made under another name, then renamed).
#[tokio::test]
async fn the_socket_is_mode_0660_of_the_group_given() -> Res {
    let r = start(Fake::with(None), None)?;
    let m = std::fs::symlink_metadata(&r.path)?;
    assert!(m.file_type().is_socket());
    assert_eq!(m.permissions().mode() & 0o7777, 0o660);
    assert_eq!(m.gid(), r.gid);
    assert_eq!(m.uid(), r.uid);
    // Nothing else is left beside it.
    let names: Vec<_> = std::fs::read_dir(r.path.parent().ok_or("no parent")?)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<_, _>>()?;
    assert_eq!(names, vec![std::ffi::OsString::from("agent.sock")]);
    Ok(())
}

// H1, by the kernel's credentials: a connection of a user other than the one admitted is closed
// before anything is read from it, whatever it sends.
#[tokio::test]
async fn a_connection_of_another_user_is_refused_by_its_credentials() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let dir = private_tempdir()?;
    let own = std::fs::metadata(dir.path())?.uid();
    let r = start(fake.clone(), Some(own.wrapping_add(1)))?;
    let mut c = Client::connect(&r.path, None).await?;
    let e = c.hello("2026.1.0").await.err().ok_or("answered")?;
    assert!(
        matches!(e, ClientError::Closed | ClientError::Frame(_)),
        "{e}"
    );
    assert!(fake.calls().is_empty());
    // And the user admitted is served.
    let r = start(fake.clone(), Some(own))?;
    let mut c = Client::connect(&r.path, None).await?;
    assert_eq!(c.hello("2026.1.0").await?, Some(membership(2, CA_A, false)));
    Ok(())
}

// R-c: a program of another protocol version is refused; the connection is closed.
#[tokio::test]
async fn a_hello_of_another_protocol_is_refused_and_the_connection_closed() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    for other in [
        0,
        torngat_local::PROTOCOL - 1,
        torngat_local::PROTOCOL + 1,
        u32::MAX,
    ] {
        let mut c = Client::connect(&r.path, None).await?;
        let e = c
            .hello_as(other, "2027.1.0")
            .await
            .err()
            .ok_or("answered")?;
        assert!(matches!(e, ClientError::Protocol(_)), "{e}");
        assert!(c.hello("2027.1.0").await.is_err(), "still open");
    }
    // The agent's side was never asked anything.
    assert!(fake.calls().is_empty());
    Ok(())
}

#[tokio::test]
async fn hello_comes_first() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    let e = c.report(Report::default()).await.err().ok_or("answered")?;
    assert!(refused(&e, Code::HelloFirst), "{e}");
    assert!(c.hello("2026.1.0").await.is_err(), "still open");
    assert!(fake.calls().is_empty());
    Ok(())
}

#[tokio::test]
async fn an_unknown_kind_or_a_malformed_body_closes_the_connection() -> Res {
    let fake = Fake::with(None);
    let r = start(fake.clone(), None)?;
    for frame in [
        &b"S\x00\x00\x00\x02{}"[..],
        b"H\x00\x00\x00\x02{}",
        b"H\x00\x00\x00\x05nope!",
    ] {
        let mut s = UnixStream::connect(&r.path).await?;
        s.write_all(frame).await?;
        let got = rest(&mut s).await;
        assert_eq!(got.first(), Some(&b'E'), "{frame:?}");
        assert!(String::from_utf8_lossy(&got).contains("\"malformed\""));
    }
    assert!(fake.calls().is_empty());
    Ok(())
}

// A private key where a certificate request goes is refused when it is read: it reaches neither
// the agent's side nor the leader.
#[tokio::test]
async fn a_key_sent_as_a_request_is_refused_before_the_agent_sees_it() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut s = UnixStream::connect(&r.path).await?;
    let key = r#"{"id":2,"csr":"-----BEGIN PRIVATE KEY-----\nBwgJ\n-----END PRIVATE KEY-----\n"}"#;
    let mut out = hello_frame();
    out.push(b'P');
    out.extend_from_slice(&(key.len() as u32).to_be_bytes());
    out.extend_from_slice(key.as_bytes());
    s.write_all(&out).await?;
    let got = String::from_utf8_lossy(&rest(&mut s).await).into_owned();
    assert!(got.contains("\"malformed\""), "{got}");
    assert_eq!(fake.calls(), vec!["hello".to_owned()]);
    Ok(())
}

// Bounded reads: a frame longer than the bound is refused on its length, before its body.
#[tokio::test]
async fn a_frame_over_the_bound_is_refused_on_its_length() -> Res {
    let fake = Fake::with(None);
    let r = start(fake.clone(), None)?;
    let mut s = UnixStream::connect(&r.path).await?;
    let mut head = vec![b'H'];
    head.extend_from_slice(&(64 * 1024 + 1u32).to_be_bytes());
    s.write_all(&head).await?;
    // No body is sent: the agent closes without waiting for it.
    assert!(
        tokio::time::timeout(Duration::from_secs(5), rest(&mut s))
            .await?
            .is_empty()
    );
    assert!(fake.calls().is_empty());
    Ok(())
}

// Bounded reads in time: no hello, or a frame cut short, and the connection is closed.
#[tokio::test(start_paused = true)]
async fn a_silent_or_slow_peer_is_closed() -> Res {
    let fake = Fake::with(None);
    let r = start(fake.clone(), None)?;
    let mut silent = UnixStream::connect(&r.path).await?;
    let t = tokio::time::Instant::now();
    assert!(rest(&mut silent).await.is_empty());
    assert!(t.elapsed() >= HELLO_WITHIN);

    let mut slow = UnixStream::connect(&r.path).await?;
    slow.write_all(b"H\x00\x00\x00\x23{\"protocol\"").await?;
    let t = tokio::time::Instant::now();
    assert!(rest(&mut slow).await.is_empty());
    assert!(t.elapsed() >= FRAME_WITHIN);
    assert!(fake.calls().is_empty());
    Ok(())
}

#[tokio::test]
async fn at_most_a_few_connections_at_once() -> Res {
    let r = start(Fake::with(None), None)?;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        let mut c = Client::connect(&r.path, None).await?;
        assert_eq!(c.hello("r").await?, None);
        held.push(c);
    }
    let mut extra = Client::connect(&r.path, None).await?;
    assert!(extra.hello("r").await.is_err());
    // One closed, one more served once the agent has seen it close (tried until a deadline, not
    // after a fixed wait).
    drop(held.pop());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let mut again = Client::connect(&r.path, None).await?;
        match again.hello("r").await {
            Ok(m) => {
                assert_eq!(m, None);
                break;
            }
            Err(e) if tokio::time::Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => return Err(format!("never served again: {e}").into()),
        }
    }
    Ok(())
}

// A peer certificate only for the member section's id, while the membership has not ended.
#[tokio::test]
async fn a_peer_certificate_is_relayed_only_for_the_sections_id() -> Res {
    let fake = Fake::with(None);
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    let e = c.peer_certificate(2, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::NotMember), "{e}");
    fake.set(Some(membership(2, CA_A, false)));
    let e = c.peer_certificate(3, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::NotMember), "{e}");
    fake.set(Some(membership(2, CA_A, true)));
    let e = c.peer_certificate(2, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::NotMember), "{e}");
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.starts_with("peer_certificate"))
    );
    // The connection stays open after these refusals.
    fake.set(Some(membership(2, CA_A, false)));
    assert_eq!(c.peer_certificate(2, csr()).await?, chain(LEAF));
    assert!(fake.calls().contains(&"peer_certificate 2".to_owned()));
    Ok(())
}

// One peer certificate request a minute for the whole socket, a new connection included.
#[tokio::test(start_paused = true)]
async fn one_peer_certificate_request_a_minute() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    c.peer_certificate(2, csr()).await?;
    let e = c.peer_certificate(2, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::TooSoon), "{e}");
    let mut c2 = Client::connect(&r.path, None).await?;
    c2.hello("r").await?;
    let e = c2.peer_certificate(2, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::TooSoon), "{e}");
    tokio::time::advance(PEER_CERTIFICATE_EVERY).await;
    c2.peer_certificate(2, csr()).await?;
    let relayed = fake
        .calls()
        .iter()
        .filter(|c| c.starts_with("peer_certificate"))
        .count();
    assert_eq!(relayed, 2);
    Ok(())
}

/// A request of the node's key (a TPM signature each) is answered at most once a minute for the
/// whole socket; its chain alone, at any time.
#[tokio::test(start_paused = true)]
async fn one_request_of_the_node_s_key_a_minute() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    c.node_csr().await?;
    let e = c.node_csr().await.err().ok_or("answered")?;
    assert!(refused(&e, Code::TooSoon), "{e}");
    let mut c2 = Client::connect(&r.path, None).await?;
    c2.hello("r").await?;
    let e = c2.node_csr().await.err().ok_or("answered")?;
    assert!(refused(&e, Code::TooSoon), "{e}");
    assert_eq!(c2.node_chain().await?, chain(LEAF));
    assert_eq!(c2.node_chain().await?, chain(LEAF));
    tokio::time::advance(NODE_CSR_EVERY).await;
    c2.node_csr().await?;
    let asked = fake.calls().iter().filter(|c| *c == "node_csr").count();
    assert_eq!(asked, 2);
    Ok(())
}

/// A relay that failed (here: no leader) does not use up the minute: the program may ask again
/// at once, and the minute counts from the relay that was answered with a certificate.
#[tokio::test(start_paused = true)]
async fn a_failed_peer_certificate_relay_does_not_use_up_the_minute() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    *fake.peer_fails.lock().unwrap_or_else(|e| e.into_inner()) = true;
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    let e = c.peer_certificate(2, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::Unavailable), "{e}");
    *fake.peer_fails.lock().unwrap_or_else(|e| e.into_inner()) = false;
    c.peer_certificate(2, csr()).await?;
    let e = c.peer_certificate(2, csr()).await.err().ok_or("relayed")?;
    assert!(refused(&e, Code::TooSoon), "{e}");
    Ok(())
}

#[tokio::test]
async fn the_other_relays_and_the_report_reach_the_agent_as_sent() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    let e = c
        .controller_certificate(csr(), csr())
        .await
        .err()
        .ok_or("issued")?;
    assert!(refused(&e, Code::Unavailable), "{e}");
    assert_eq!(c.node_csr().await?.chain, chain(LEAF));
    assert_eq!(
        c.node_certificate(chain(&format!("{LEAF}{CA_A}"))).await?,
        Outcome::Kept
    );
    let report = Report {
        services: Some(true),
        peer_protocol: Some(1),
        controller_keys: None,
        ..Report::default()
    };
    c.report(report.clone()).await?;
    assert_eq!(
        fake.calls(),
        vec![
            "hello",
            "controller_certificate",
            "node_csr",
            "node_certificate 2",
            "report"
        ]
    );
    assert_eq!(
        *fake.reports.lock().unwrap_or_else(|e| e.into_inner()),
        vec![report]
    );
    Ok(())
}

// The program pins the CA the first hello names, and refuses another one in a later answer; a
// CA it pinned before connecting holds the same way.
#[tokio::test]
async fn the_ca_is_pinned_at_the_first_hello() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    assert_eq!(c.pinned_ca(), Some(&cert(CA_A)));
    fake.set(Some(membership(2, CA_B, false)));
    assert!(matches!(c.hello("r").await, Err(ClientError::CaChanged)));
    assert_eq!(c.pinned_ca(), Some(&cert(CA_A)));
    // The same certificates laid out otherwise are the same CA (on a new connection, with the
    // same pin: a client that saw another CA is not used again).
    let mut c = Client::connect(&r.path, Some(cert(CA_A))).await?;
    fake.set(Some(membership(
        2,
        &format!("\n{}", CA_A.replace('\n', "\r\n")),
        false,
    )));
    assert!(c.hello("r").await?.is_some());

    let mut c = Client::connect(&r.path, Some(cert(CA_B))).await?;
    fake.set(Some(membership(2, CA_A, false)));
    assert!(matches!(c.hello("r").await, Err(ClientError::CaChanged)));
    assert_eq!(c.pinned_ca(), Some(&cert(CA_B)));
    Ok(())
}

#[tokio::test]
async fn a_stale_socket_is_replaced_and_anything_else_is_not() -> Res {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let cfg = |p: &Path| Config {
        path: p.to_owned(),
        group: meta.gid(),
        peer_uid: meta.uid(),
    };
    let path = dir.path().join("agent.sock");
    drop(std::os::unix::net::UnixListener::bind(&path)?);
    let s = Server::bind(&cfg(&path))?;
    tokio::spawn(s.serve(Fake::with(None), std::future::pending()));
    let mut c = Client::connect(&path, None).await?;
    assert_eq!(c.hello("r").await?, None);

    let file = dir.path().join("file.sock");
    std::fs::write(&file, b"kept")?;
    assert!(Server::bind(&cfg(&file)).is_err());
    assert_eq!(std::fs::read(&file)?, b"kept");
    Ok(())
}

// The client never takes a late answer for the next request's: after a timeout (or any error but
// a refusal that keeps the connection) it is closed for good.
#[tokio::test(start_paused = true)]
async fn a_late_answer_is_never_taken_for_the_next_one() -> Res {
    use torngat_local::frame::{read_body, read_kind, write_frame};
    let dir = private_tempdir()?;
    let path = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path)?;
    tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        // The hello, answered too late.
        if read_kind(&mut s).await.is_err() || read_body(&mut s).await.is_err() {
            return;
        }
        tokio::time::sleep(torngat_local::client::ANSWER_WITHIN + Duration::from_secs(10)).await;
        let _ = write_frame(&mut s, b'h', b"null").await;
        // Anything else: answered at once, as a report.
        while let Ok(Some(_)) = read_kind(&mut s).await {
            if read_body(&mut s).await.is_err() || write_frame(&mut s, b'r', b"{}").await.is_err() {
                return;
            }
        }
    });
    let mut c = Client::connect(&path, None).await?;
    let e = c.hello("r").await.err().ok_or("answered")?;
    assert!(matches!(e, ClientError::Timeout), "{e}");
    // The late answer is there by now.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let e = c.report(Report::default()).await.err().ok_or("answered")?;
    assert!(matches!(e, ClientError::Closed), "{e}");
    let e = c.node_csr().await.err().ok_or("answered")?;
    assert!(matches!(e, ClientError::Closed), "{e}");
    Ok(())
}

// The directory the socket is made in is the agent's alone: not a link, not writable by others.
#[tokio::test]
async fn the_socket_directory_must_be_the_agents_alone() -> Res {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let cfg = |d: &Path| Config {
        path: d.join("agent.sock"),
        group: meta.gid(),
        peer_uid: meta.uid(),
    };
    for mode in [0o777, 0o770, 0o757, 0o1777] {
        let d = dir.path().join(format!("m{mode:o}"));
        std::fs::create_dir(&d)?;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode))?;
        assert!(Server::bind(&cfg(&d)).is_err(), "{mode:o}");
        assert!(!d.join("agent.sock").exists());
    }
    let good = dir.path().join("good");
    std::fs::create_dir(&good)?;
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755))?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&good, &link)?;
    assert!(Server::bind(&cfg(&link)).is_err());
    assert!(!good.join("agent.sock").exists());
    assert!(Server::bind(&cfg(&good)).is_ok());
    Ok(())
}

// Root is never the admitted user.
#[tokio::test]
async fn root_is_never_the_admitted_user() -> Res {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let path = dir.path().join("agent.sock");
    let cfg = Config {
        path: path.clone(),
        group: meta.gid(),
        peer_uid: 0,
    };
    assert!(Server::bind(&cfg).is_err());
    assert!(!path.exists());
    Ok(())
}

// A socket that someone still listens on is not replaced.
#[tokio::test]
async fn a_live_socket_is_not_replaced() -> Res {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let path = dir.path().join("agent.sock");
    let live = std::os::unix::net::UnixListener::bind(&path)?;
    let cfg = Config {
        path: path.clone(),
        group: meta.gid(),
        peer_uid: meta.uid(),
    };
    assert!(Server::bind(&cfg).is_err());
    // The one listening still is.
    let _c = std::os::unix::net::UnixStream::connect(&path)?;
    assert!(live.accept().is_ok());
    Ok(())
}

// The CA is pinned only from a present membership that has not ended; once pinned, any other CA
// is refused, an unknown one in an answer that ends the membership included.
#[tokio::test]
async fn the_ca_is_pinned_only_from_a_current_membership() -> Res {
    const CA_C: &str = "-----BEGIN CERTIFICATE-----\nCQoL\n-----END CERTIFICATE-----\n";
    let fake = Fake::with(Some(membership(2, CA_B, true)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    assert!(c.pinned_ca().is_none());
    let mut none = membership(2, CA_B, false);
    none.member = None;
    fake.set(Some(none));
    c.hello("r").await?;
    assert!(c.pinned_ca().is_none());
    fake.set(Some(membership(2, CA_A, false)));
    c.hello("r").await?;
    assert!(c.pinned_ca().is_some_and(|p| p.same_as(&cert(CA_A))));
    fake.set(Some(membership(2, CA_C, true)));
    assert!(matches!(c.hello("r").await, Err(ClientError::CaChanged)));
    assert!(c.pinned_ca().is_some_and(|p| p.same_as(&cert(CA_A))));
    Ok(())
}

// A refusal's text reaches the program's logs: the client keeps no control character of it.
#[tokio::test]
async fn a_refusal_keeps_no_control_character() -> Res {
    let fake = Fake::with(None);
    *fake
        .report_refusal
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(Refusal::new(
        Code::Failed,
        "a\u{1b}[31mb\nc\rd\u{7}e\tf\u{202e}g\u{2066}h\u{200b}i\u{200f}j\u{feff}k\u{ad}l\u{e0041}m",
    ));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    let e = c.report(Report::default()).await.err().ok_or("answered")?;
    let ClientError::Refused(r) = &e else {
        return Err(format!("{e}").into());
    };
    assert!(!r.detail.chars().any(char::is_control), "{:?}", r.detail);
    assert!(!e.to_string().chars().any(char::is_control));
    // Nor a format character (bidi controls, zero-width marks, tags).
    for f in [
        '\u{202e}',
        '\u{2066}',
        '\u{200b}',
        '\u{200f}',
        '\u{feff}',
        '\u{ad}',
        '\u{e0041}',
    ] {
        assert!(!r.detail.contains(f), "{:?}", r.detail);
    }
    assert!(r.detail.contains('m'));
    Ok(())
}

// A connection that said hello and then sends nothing is closed after a while.
#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_closed_after_a_while() -> Res {
    let r = start(Fake::with(None), None)?;
    let mut c = UnixStream::connect(&r.path).await?;
    c.write_all(&hello_frame()).await?;
    let t = tokio::time::Instant::now();
    let got = tokio::time::timeout(Duration::from_secs(3600), rest(&mut c)).await?;
    assert_eq!(got.first(), Some(&b'h'));
    assert!(t.elapsed() >= IDLE_WITHIN);
    Ok(())
}

// A peer that does not read its answers is closed once an answer cannot be written in time.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_read_is_closed() -> Res {
    // About 52 KiB of answer: 8 certificates of 100 base64 lines.
    let one = format!(
        "-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n",
        format!("{}\n", "A".repeat(64)).repeat(100)
    );
    let fake = Fake::with(None);
    *fake.node_chain.lock().unwrap_or_else(|e| e.into_inner()) = Some(chain(&one.repeat(8)));
    let r = start(fake.clone(), None)?;
    let mut s = UnixStream::connect(&r.path).await?;
    s.write_all(&hello_frame()).await?;
    const ASKED: usize = 64;
    for _ in 0..ASKED {
        s.write_all(b"N\x00\x00\x00\x02{}").await?;
    }
    // Nothing is read meanwhile: the agent's writes fill the socket's buffer and stop.
    tokio::time::sleep(FRAME_WITHIN * 3).await;
    let got = tokio::time::timeout(Duration::from_secs(3600), rest(&mut s)).await?;
    assert!(got.len() < ASKED * 50 * 1024, "{} bytes", got.len());
    let answered = fake.calls().iter().filter(|c| *c == "node_csr").count();
    assert!(answered < ASKED, "{answered}");
    Ok(())
}

// A handler that does not answer in time is refused for it, before the program's own timeout.
#[tokio::test(start_paused = true)]
async fn a_slow_handler_is_answered_unavailable() -> Res {
    let fake = Fake::with(None);
    *fake.slow.lock().unwrap_or_else(|e| e.into_inner()) = true;
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    let t = tokio::time::Instant::now();
    let e = c.node_csr().await.err().ok_or("answered")?;
    assert!(refused(&e, Code::Unavailable), "{e}");
    assert!(t.elapsed() >= HANDLER_WITHIN);
    // The connection is still in step.
    *fake.slow.lock().unwrap_or_else(|e| e.into_inner()) = false;
    assert_eq!(c.node_csr().await?.chain, chain(LEAF));
    Ok(())
}

// Told to stop, the server returns and closes every connection.
#[tokio::test]
async fn the_server_stops_when_told() -> Res {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let path = dir.path().join("agent.sock");
    let server = Server::bind(&Config {
        path: path.clone(),
        group: meta.gid(),
        peer_uid: meta.uid(),
    })?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(server.serve(Fake::with(None), async {
        let _ = rx.await;
    }));
    let mut c = Client::connect(&path, None).await?;
    assert_eq!(c.hello("r").await?, None);
    let _ = tx.send(());
    tokio::time::timeout(Duration::from_secs(10), served).await???;
    assert!(c.hello("r").await.is_err());
    Ok(())
}

// A call dropped before its answer (an outer timeout, a `select!` on stop) leaves the client out
// of step: the next call never reads that late answer.
#[tokio::test(start_paused = true)]
async fn a_cancelled_call_closes_the_client() -> Res {
    let fake = Fake::with(None);
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    *fake.slow.lock().unwrap_or_else(|e| e.into_inner()) = true;
    assert!(
        tokio::time::timeout(Duration::from_secs(5), c.node_csr())
            .await
            .is_err()
    );
    *fake.slow.lock().unwrap_or_else(|e| e.into_inner()) = false;
    let e = c.report(Report::default()).await.err().ok_or("answered")?;
    assert!(matches!(e, ClientError::Closed), "{e}");
    Ok(())
}

// After the agent named another CA, the client is not used again.
#[tokio::test]
async fn a_changed_ca_closes_the_client() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut c = Client::connect(&r.path, None).await?;
    c.hello("r").await?;
    fake.set(Some(membership(2, CA_B, false)));
    assert!(matches!(c.hello("r").await, Err(ClientError::CaChanged)));
    fake.set(Some(membership(2, CA_A, false)));
    let e = c.hello("r").await.err().ok_or("answered")?;
    assert!(matches!(e, ClientError::Closed), "{e}");
    Ok(())
}

/// A controller certificate is relayed only with a request of the member key: the leader issues
/// the controller certificate in the same call as a peer certificate for that key (S1-6). A
/// request without one does not decode: refused as malformed, and the agent is not asked.
#[tokio::test]
async fn a_controller_certificate_without_the_member_key_s_request_is_refused() -> Res {
    use torngat_local::frame::{read_body, read_kind, write_frame};
    use torngat_local::message::{Answer, Hello, Request};
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let r = start(fake.clone(), None)?;
    let mut s = tokio::net::UnixStream::connect(&r.path).await?;
    let (kind, body) = Request::Hello(Hello {
        protocol: torngat_local::PROTOCOL,
        release: "r".into(),
    })
    .encode();
    write_frame(&mut s, kind, &body).await?;
    let kind = read_kind(&mut s).await?.ok_or("closed")?;
    Answer::decode(kind, &read_body(&mut s).await?)?;
    let without = serde_json::json!({ "csr": CSR }).to_string();
    write_frame(&mut s, b'C', without.as_bytes()).await?;
    let kind = read_kind(&mut s).await?.ok_or("closed")?;
    let answer = Answer::decode(kind, &read_body(&mut s).await?)?;
    let Answer::Refused(refusal) = answer else {
        return Err(format!("{answer:?}").into());
    };
    assert_eq!(refusal.code, Code::Malformed);
    assert_eq!(fake.calls(), vec!["hello"]);
    Ok(())
}

/// A socket as `torngatd.socket` makes it on a node: bound at the path, given mode `mode` (and,
/// on a node, the group), listening; then passed to the agent, which has no `CAP_CHOWN` to give it
/// the group itself.
fn made_by_systemd(dir: &Path, mode: u32) -> std::io::Result<std::os::unix::net::UnixListener> {
    let path = dir.join("agent.sock");
    let l = std::os::unix::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

/// Q58 b: the socket systemd made is served, once it is checked to be the one at the path, of the
/// agent's user, of the group given and mode 0660; the user admitted is still only the one given.
#[tokio::test]
async fn a_socket_made_by_systemd_is_served_once_checked() -> Res {
    let fake = Fake::with(Some(membership(2, CA_A, false)));
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let path = dir.path().join("agent.sock");
    let l = made_by_systemd(dir.path(), 0o660)?;
    let server = Server::inherited(
        l.into(),
        &Config {
            path: path.clone(),
            group: meta.gid(),
            peer_uid: meta.uid(),
        },
    )?;
    tokio::spawn(server.serve(fake.clone(), std::future::pending()));
    let mut c = Client::connect(&path, None).await?;
    assert_eq!(c.hello("2026.1.0").await?, Some(membership(2, CA_A, false)));
    Ok(())
}

/// Q58 b: a socket passed that is not exactly the one the agent would have made is refused:
/// another mode, another group, another path, root admitted, a socket that does not listen, a
/// file.
#[tokio::test]
async fn a_passed_socket_is_refused_unless_it_is_the_one_the_agent_would_make() -> Res {
    let dir = private_tempdir()?;
    let meta = std::fs::metadata(dir.path())?;
    let cfg = Config {
        path: dir.path().join("agent.sock"),
        group: meta.gid(),
        peer_uid: meta.uid(),
    };
    let refused = |fd: std::os::fd::OwnedFd, cfg: &Config, what: &str| {
        assert!(Server::inherited(fd, cfg).is_err(), "{what}");
    };
    for mode in [0o666, 0o600, 0o670] {
        let l = made_by_systemd(dir.path(), mode)?;
        refused(l.into(), &cfg, &format!("mode {mode:o}"));
        std::fs::remove_file(&cfg.path)?;
    }
    let other_group = Config {
        group: meta.gid().wrapping_add(1),
        ..cfg.clone()
    };
    let l = made_by_systemd(dir.path(), 0o660)?;
    refused(l.into(), &other_group, "another group");
    // Bound elsewhere, while a socket of the right mode is at the path.
    let elsewhere = std::os::unix::net::UnixListener::bind(dir.path().join("other.sock"))?;
    refused(elsewhere.into(), &cfg, "bound at another path");
    // The right socket at the path, but root to be admitted.
    let root = Config {
        peer_uid: 0,
        ..cfg.clone()
    };
    std::fs::remove_file(&cfg.path)?;
    let l = made_by_systemd(dir.path(), 0o660)?;
    refused(l.into(), &root, "root admitted");
    let (a, _b) = std::os::unix::net::UnixStream::pair()?;
    refused(a.into(), &cfg, "a connected socket");
    // Bound at the path with its mode and group, but not listening, or not a stream (a
    // sequenced-packet socket listens too).
    for (kind, listen, what) in [
        (rustix::net::SocketType::STREAM, false, "not listening"),
        (rustix::net::SocketType::SEQPACKET, true, "not a stream"),
    ] {
        std::fs::remove_file(&cfg.path)?;
        let s = rustix::net::socket(rustix::net::AddressFamily::UNIX, kind, None)?;
        rustix::net::bind(&s, &rustix::net::SocketAddrUnix::new(&cfg.path)?)?;
        if listen {
            rustix::net::listen(&s, 1)?;
        }
        std::fs::set_permissions(&cfg.path, std::fs::Permissions::from_mode(0o660))?;
        refused(s, &cfg, what);
    }
    refused(
        std::fs::File::open(dir.path())?.into(),
        &cfg,
        "not a socket",
    );
    // In a directory others can write to.
    std::fs::remove_file(&cfg.path)?;
    let l = made_by_systemd(dir.path(), 0o660)?;
    let dir_mode = std::fs::metadata(dir.path())?.permissions().mode();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777))?;
    let open = Server::inherited(l.into(), &cfg);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(dir_mode))?;
    assert!(open.is_err(), "a directory others write to");
    // And the right one, the same path: served.
    std::fs::remove_file(&cfg.path)?;
    let l = made_by_systemd(dir.path(), 0o660)?;
    assert!(Server::inherited(l.into(), &cfg).is_ok());
    Ok(())
}

/// Q58 b: the socket systemd passes as standard input is taken, and standard input becomes
/// `/dev/null`, so that no program the agent starts inherits it; the descriptor taken is
/// close-on-exec. Standard input that is not a listening socket is left alone. Run in a child
/// process of this test (standard input is the process's).
#[test]
fn the_socket_passed_as_standard_input_is_taken_and_not_inherited() -> Res {
    const CHILD: &str = "TORNGAT_TEST_STDIN_SOCKET";
    const NAME: &str = "the_socket_passed_as_standard_input_is_taken_and_not_inherited";
    if let Some(want) = std::env::var_os(CHILD) {
        let taken = torngat_local::server::take_stdin_socket()?;
        if want == "none" || want == "connected" {
            assert!(taken.is_none());
            // Left as it was: a connected socket (SSH gives one) stays standard input.
            let stdin = rustix::net::sockopt::socket_type(std::io::stdin());
            assert_eq!(stdin.is_ok(), want == "connected");
            return Ok(());
        }
        let taken = taken.ok_or("no socket taken")?;
        let flags = rustix::io::fcntl_getfd(&taken)?;
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        assert!(rustix::net::sockopt::socket_acceptconn(&taken)?);
        let stdin = std::fs::metadata("/proc/self/fd/0")?;
        assert!(
            stdin.file_type().is_char_device()
                && stdin.rdev() == std::fs::metadata("/dev/null")?.rdev(),
            "standard input is not /dev/null"
        );
        return Ok(());
    }
    let dir = private_tempdir()?;
    let l = made_by_systemd(dir.path(), 0o660)?;
    for (stdin, want) in [
        (
            std::process::Stdio::from(std::os::fd::OwnedFd::from(l)),
            "socket",
        ),
        (std::process::Stdio::null(), "none"),
        (
            std::process::Stdio::from(std::os::fd::OwnedFd::from(
                std::os::unix::net::UnixStream::pair()?.0,
            )),
            "connected",
        ),
    ] {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, want)
            .stdin(stdin)
            .output()?;
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{want}: {said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(said.contains("1 passed"), "{want}: {said}");
    }
    Ok(())
}
