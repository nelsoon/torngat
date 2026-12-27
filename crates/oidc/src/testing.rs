//! Tests only: a provider on loopback, whose names, keys and answers the test chooses.
//!
//! It serves the discovery document at `https://idp.test` and the key set at `https://keys.test`,
//! under a certificate authority of its own ([`Double::ca`]). Its names lead to it only through
//! [`Double::names`].

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use torngat_fetch::Names;

/// The double's issuer.
pub const ISSUER: &str = "https://idp.test";
/// Where its discovery document is.
pub const DISCOVERY: &str = "/.well-known/openid-configuration";
/// Where its key set is, on another host than the issuer.
pub const KEYS: &str = "/keys";

/// What the double sends in place of a document.
#[derive(Clone, Debug)]
pub enum Answer {
    /// These bytes, the whole answer.
    Raw(Vec<u8>),
    /// These bytes and then nothing more, the connection kept open.
    Stall(Vec<u8>),
}

impl Answer {
    /// `200` with `body`.
    pub fn ok(body: impl AsRef<[u8]>) -> Self {
        let body = body.as_ref();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        Self::Raw([head.as_bytes(), body].concat())
    }
}

/// What a test answers itself, by the path with its query and the body.
type Own = Arc<dyn Fn(&Double, &str, &str) -> Option<Answer> + Send + Sync>;

#[derive(Default)]
struct State {
    own: Option<Own>,
    keys: Vec<(String, EcdsaKeyPair)>,
    answers: HashMap<String, Answer>,
    requests: Vec<String>,
}

/// A provider that signs with ES256.
#[derive(Clone)]
pub struct Double {
    address: SocketAddr,
    ca: String,
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for Double {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Double")
    }
}

impl Double {
    /// A provider with one key, named `k1`.
    pub async fn start() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap().pem();
        let issuer = Issuer::new(params, key);
        let key = KeyPair::generate().unwrap();
        let names = vec!["idp.test".to_owned(), "keys.test".to_owned()];
        let leaf = CertificateParams::new(names).unwrap();
        let leaf = leaf.signed_by(&key, &issuer).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(torngat_pki::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let double = Self {
            address: listener.local_addr().unwrap(),
            ca,
            state: Arc::default(),
        };
        double.rotate("k1");
        let served = double.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (tls, double) = (tls.clone(), served.clone());
                tokio::spawn(async move {
                    // A client that goes away early is its own affair.
                    if let Ok(tls) = tls.accept(tcp).await {
                        let _ = serve(tls, &double).await;
                    }
                });
            }
        });
        double
    }

    /// Its certificate authority (PEM).
    pub fn ca(&self) -> &str {
        &self.ca
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Its two hosts lead to it; no other name has an address.
    pub fn names(&self) -> Names {
        let address = self.address;
        Names::Fake(Arc::new(move |host, _| match host {
            "idp.test" | "keys.test" => Ok(vec![address]),
            _ => Err(io::ErrorKind::NotFound.into()),
        }))
    }

    /// Signs with a new key from now on, the one key that it lists.
    pub fn rotate(&self, kid: &str) {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        self.state.lock().unwrap().keys = vec![(kid.to_owned(), key)];
    }

    /// What it answers at `path`; `None`: its document again.
    pub fn answer(&self, path: &str, answer: Option<Answer>) {
        let answers = &mut self.state.lock().unwrap().answers;
        match answer {
            Some(answer) => answers.insert(path.to_owned(), answer),
            None => answers.remove(path),
        };
    }

    /// Asks `own` first: what it gives is the answer.
    pub fn answers_by(
        &self,
        own: impl Fn(&Self, &str, &str) -> Option<Answer> + Send + Sync + 'static,
    ) {
        self.state.lock().unwrap().own = Some(Arc::new(own));
    }

    /// The heads of the requests it got since the last call.
    pub fn requests(&self) -> Vec<String> {
        std::mem::take(&mut self.state.lock().unwrap().requests)
    }

    /// Its key set, as it serves it.
    pub fn key_set(&self) -> Value {
        self.state.lock().unwrap().key_set()
    }

    /// A token of `claims`, signed with its key.
    pub fn token(&self, claims: &Value) -> String {
        let state = self.state.lock().unwrap();
        let (kid, key) = &state.keys[0];
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": kid});
        let signed = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let signature = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        format!("{signed}.{}", b64(signature))
    }
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

impl State {
    fn key_set(&self) -> Value {
        let keys = self.keys.iter().map(|(kid, key)| {
            let point = key.public_key().as_ref();
            json!({"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
                "x": b64(&point[1..33]), "y": b64(&point[33..])})
        });
        json!({"keys": keys.collect::<Vec<_>>()})
    }

    fn answer_to(&self, path: &str) -> Answer {
        if let Some(answer) = self.answers.get(path) {
            return answer.clone();
        }
        match path {
            DISCOVERY => Answer::ok(
                json!({
                    "issuer": ISSUER, "jwks_uri": format!("https://keys.test{KEYS}"),
                    "id_token_signing_alg_values_supported": ["ES256"],
                })
                .to_string(),
            ),
            KEYS => Answer::ok(self.key_set().to_string()),
            _ => Answer::Raw(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()),
        }
    }
}

/// One request and its answer.
async fn serve(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    double: &Double,
) -> io::Result<()> {
    let mut stream = BufReader::new(tls);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).await? == 0 {
            return Ok(());
        }
    }
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, length)| length.trim().parse().ok());
    let mut body = vec![0; length.unwrap_or(0)];
    stream.read_exact(&mut body).await?;
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    let own = {
        let mut state = double.state.lock().unwrap();
        state.requests.push(head);
        state.own.clone()
    };
    let own = own.and_then(|own| own(double, &path, &String::from_utf8_lossy(&body)));
    let answer = own.unwrap_or_else(|| double.state.lock().unwrap().answer_to(&path));
    match answer {
        Answer::Raw(bytes) => stream.write_all(&bytes).await?,
        Answer::Stall(bytes) => {
            stream.write_all(&bytes).await?;
            stream.flush().await?;
            // Until the client goes away.
            stream.read_u8().await?;
        }
    }
    stream.shutdown().await
}
