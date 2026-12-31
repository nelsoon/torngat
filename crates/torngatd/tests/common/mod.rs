//! What the tests of the real program share: the administrator's key, and the API, which is served
//! over TLS only.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;

/// A new administrator key, as `torngat admin-key new` makes it: its key file (certificate and
/// key, PEM) and its fingerprint, for `torngatd init --admin-key`.
pub fn admin_key() -> (String, String) {
    let (file, fp) = torngat_pki::admin::new_admin_key("test").unwrap();
    (file.to_string(), fp.to_string())
}

/// All that `torngatd` prints for an argument with PEM armour (#257): `ARMOUR_REFUSED` in
/// `src/main.rs`, on stderr.
#[allow(dead_code)]
pub const ARMOUR_REFUSED: &str = "error: an argument holds PEM armour (five dashes): it is key \
     text, not shown, and nothing was done. Give a file by its path, and a key by its fingerprint\n";

/// Where a controller's API is reached (#571): the customers' side (`--api-tls`, its only one for programs),
/// and the operators' on loopback (`--platform-api`), which has what an administrator's key opens.
#[allow(dead_code)]
#[derive(Clone)]
pub struct Apis {
    pub customers: String,
    pub operators: String,
}

#[allow(dead_code)]
impl Apis {
    /// On addresses kept for this test program ([`free`]).
    pub fn free() -> Self {
        let [customers, operators] = [free(), free()].map(|a| a.to_string());
        Self {
            customers,
            operators,
        }
    }

    /// Whether both sides accept connections.
    pub fn up(&self) -> bool {
        [&self.customers, &self.operators]
            .iter()
            .all(|a| TcpStream::connect(a).is_ok())
    }

    /// [`exchange`] with the side that has the path of `request`, verified by that side's name.
    pub fn exchange(&self, ca_pem: &[u8], key: Option<&str>, request: &[u8]) -> Vec<u8> {
        let head = String::from_utf8_lossy(request);
        let path = head.split(' ').nth(1).unwrap();
        let org = path.strip_prefix("/v1/orgs/");
        let org = org.and_then(|below| below.split(['/', '?']).next());
        let (addr, name) = match org {
            Some(org) if !torngat_api::tenancy::is_on_operators_side(org) => {
                (&self.customers, torngat_pki::API_NAME)
            }
            _ => (&self.operators, torngat_pki::PLATFORM_NAME),
        };
        let tcp = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{addr}: {e}"));
        over(tcp, name, ca_pem, key, request).unwrap_or_else(|e| panic!("{addr}: {e}"))
    }
}

/// Sends `request` (a whole HTTP/1.1 request, `Connection: close`) to the customers' API at `addr`
/// over TLS,
/// verifying the server as the CLI does: as `api.torngat`, against the one CA certificate in
/// `ca_pem`; as the administrator whose key file is `key`, if given. The answer, read until the
/// server closes the connection.
#[allow(dead_code)]
pub fn exchange(addr: &str, ca_pem: &[u8], key: Option<&str>, request: &[u8]) -> Vec<u8> {
    let tcp = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{addr}: {e}"));
    over(tcp, torngat_pki::API_NAME, ca_pem, key, request).unwrap_or_else(|e| panic!("{addr}: {e}"))
}

/// The client's side of TLS on `tcp`, verifying the server as the CLI does ([`exchange`]), as
/// `name`.
#[allow(dead_code)]
pub fn tls_over(
    tcp: TcpStream,
    name: &'static str,
    ca_pem: &[u8],
    key: Option<&str>,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for der in torngat_pki::pem_certs(ca_pem).unwrap() {
        roots.add(der.into()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match key {
        Some(file) => builder
            .with_client_auth_cert(
                vec![rustls::pki_types::CertificateDer::from_pem_slice(file.as_bytes()).unwrap()],
                rustls::pki_types::PrivateKeyDer::from_pem_slice(file.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let name = name.try_into().unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

/// The client's side of `tls`'s handshake but for its last flight, which stays unsent: the server's
/// handshake is in progress until the next write.
#[allow(dead_code)]
pub fn all_but_the_last_flight(tls: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>) {
    while tls.conn.is_handshaking() {
        while tls.conn.wants_write() {
            tls.conn.write_tls(&mut tls.sock).unwrap();
        }
        assert!(tls.conn.read_tls(&mut tls.sock).unwrap() > 0, "closed");
        tls.conn.process_new_packets().unwrap();
    }
}

/// [`exchange`] on a connection already made: an error instead of a panic when the connection or
/// the TLS handshake fails (a server that is not ours, or not up yet).
#[allow(dead_code)]
pub fn over(
    tcp: TcpStream,
    name: &'static str,
    ca_pem: &[u8],
    key: Option<&str>,
    request: &[u8],
) -> std::io::Result<Vec<u8>> {
    let addr = tcp.peer_addr()?;
    let mut tls = tls_over(tcp, name, ca_pem, key);
    tls.write_all(request)?;
    let mut got = Vec::new();
    match tls.read_to_end(&mut got) {
        Ok(_) => {}
        // A close without TLS's close_notify is an end only if the answer is whole: it could be
        // an attacker's truncation, or a server that died.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            assert!(
                is_complete(&got),
                "{addr}: the connection closed without close_notify in an incomplete answer: {:?}",
                String::from_utf8_lossy(&got)
            );
        }
        Err(e) => return Err(e),
    }
    Ok(got)
}

/// Whether `got` is a whole HTTP/1.1 answer: a status line and headers, and a body of the length
/// announced (`Content-Length`) or ended as chunked bodies end. With neither, only a clean close
/// says it is whole, so it is not.
#[allow(dead_code)]
fn is_complete(got: &[u8]) -> bool {
    let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
    if !head.starts_with("http/1.1 ") {
        return false;
    }
    let body = &got[end + 4..];
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':').map(str::trim))
    };
    if let Some(n) = header("content-length") {
        return n.parse::<usize>().is_ok_and(|n| body.len() == n);
    }
    header("transfer-encoding").is_some_and(|t| t.contains("chunked"))
        && body.ends_with(b"0\r\n\r\n")
}

/// The controller program's directory of the node whose state directory is `data`: beside it,
/// `<name>-controller` (#144 step 1, S1-6), as `torngatd` finds it.
#[allow(dead_code)]
pub fn ctl(data: &Path) -> PathBuf {
    let name = data.file_name().unwrap().to_string_lossy();
    data.with_file_name(format!("{name}-controller"))
}

/// The serving program's directory of the node whose state directory is `data`, in the child form
/// (#144 S2-6e): beside the controller program's ([`ctl`]), `<its name>-serve`.
#[allow(dead_code)]
pub fn serving(data: &Path) -> PathBuf {
    beside_ctl(data, "serve")
}

/// The operators' program's directory, as [`serving`] is the serving program's: `<its name>-platform`.
#[allow(dead_code)]
pub fn platform(data: &Path) -> PathBuf {
    beside_ctl(data, "platform")
}

/// The customers' program's directory, as [`serving`] is the serving program's: `<its name>-tenant`.
#[allow(dead_code)]
pub fn tenant(data: &Path) -> PathBuf {
    beside_ctl(data, "tenant")
}

fn beside_ctl(data: &Path, program: &str) -> PathBuf {
    let ctl = ctl(data);
    let name = ctl.file_name().unwrap().to_string_lossy();
    ctl.with_file_name(format!("{name}-{program}"))
}

/// `args` of a `torngatd` command, with `--controller-child` for those that run in two halves
/// (#144 step 1, S1-7a; `init` and `restore` since S1-7b): their controller half then runs as a
/// child process of the test's user,
/// on the directory beside `--data` ([`ctl`]), where a node runs it as a unit of the controller's
/// user. An `init` that names no peer address also gets [`PEER_ADDRESS`] (`init` requires one).
#[allow(dead_code)]
pub fn halves<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let two = matches!(
        args,
        [
            "init" | "restore" | "new-recovery-code" | "set-admin-key" | "recover-store",
            ..
        ] | ["member", "reset", ..]
    );
    let mut all = args.to_vec();
    if two {
        all.push("--controller-child");
    }
    if args.first() == Some(&"init") && !args.contains(&"--peer-address") {
        all.extend(PEER_ADDRESS);
    }
    all
}

/// The peer address `init` is given in tests that name none (`init` requires one, Q159): a
/// documentation address (RFC 5737), which other members could reach and no test dials. The
/// first controller's peer listener cannot bind it and tries again every 10 s.
#[allow(dead_code)]
pub const PEER_ADDRESS: [&str; 2] = ["--peer-address", "192.0.2.10"];

/// Where `rel`, a path a node's state named before #144 step 1 (S1-6), is now: its identity and
/// `node.json` in the node's directory `data`, the rest in the controller's ([`ctl`]).
#[allow(dead_code)]
pub fn file_of(data: &Path, rel: &str) -> PathBuf {
    if rel.starts_with("identity") || rel == "node.json" {
        data.join(rel)
    } else {
        ctl(data).join(rel)
    }
}

/// Stops `torngatd run` as systemd does: SIGTERM (its controller program, a child in the child
/// form, stops with it), then SIGKILL if it has not ended within 30 s.
#[allow(dead_code)]
pub fn stop(child: &mut std::process::Child) {
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < end {
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// A loopback address kept for this test program until it ends: a socket bound there with
/// `SO_REUSEADDR` that does not listen. A dial there is refused, as at an address where nothing
/// runs; no other process is given the port (a bind to port 0 or a dial's own port skips it),
/// while a listener of this test or of the program it runs binds it whenever it serves (each binds
/// with `SO_REUSEADDR` too: tokio's `TcpListener::bind`, `torngat_controller::tls::listen`). A
/// port picked and let go at once could be taken by another test before it is bound, or answer
/// where nothing should.
#[allow(dead_code)]
pub fn free() -> std::net::SocketAddr {
    static KEPT: std::sync::Mutex<Vec<tokio::net::TcpSocket>> = std::sync::Mutex::new(Vec::new());
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = socket.local_addr().unwrap();
    KEPT.lock().unwrap().push(socket);
    address
}
