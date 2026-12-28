//! The client for a person's identity provider, apart from the API's: it trusts the system's
//! certificate authorities, or the one the person gave in their place. It reads the provider's
//! documents, exchanges a code for tokens and renews them; the checks of a token are
//! `torngat_oidc`'s.
//!
//! The address is the person's own choice, so it may be a private one and any port, where the
//! platform's own fetch of keys goes to public ones alone. Only `https`, and no redirect is
//! followed. No text of an answer is shown.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::uri::Authority;
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::Deserialize;
use torngat_oidc::{
    Algorithm, KeySet, KeySource, MAX_KEY_SET_BYTES, Provider, SubjectClaim, Unverified,
};
use zeroize::Zeroizing;

use crate::common::encode_to;
use crate::http::dial;
use crate::session::{Secret, Session};

/// For each request.
const TIME: Duration = Duration::from_secs(20);
/// Largest answer: a key set's bound, the largest there is.
const MAX_ANSWER: usize = MAX_KEY_SET_BYTES;

/// The answer of a token endpoint (RFC 6749, 5.1; OpenID Connect Core, 3.1.3.3 and 12.2):
/// what is used of it.
#[derive(Default, Deserialize)]
pub struct Renewed {
    pub id_token: Option<Secret>,
    /// The one to use from now on, in place of the one sent.
    pub refresh_token: Option<Secret>,
}

pub enum NotRenewed {
    /// The provider takes the refresh token no more.
    Refused,
    /// The refresh token was not used; `may_pass`: a later try may work without a change.
    Failed { why: String, may_pass: bool },
    /// The refresh token was sent, and it is not known what came of it: it may be used up.
    Unknown(String),
}

fn failed(what: String, may_pass: bool) -> NotRenewed {
    let why = format!("cannot renew the session now: {what}");
    NotRenewed::Failed { why, may_pass }
}

/// The codes a provider refuses with (RFC 6749, 4.1.2.1 and 5.2; OpenID Connect Core, 3.1.2.6).
const ERRORS: [&str; 14] = [
    "access_denied",
    "account_selection_required",
    "consent_required",
    "interaction_required",
    "invalid_client",
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "login_required",
    "server_error",
    "temporarily_unavailable",
    "unauthorized_client",
    "unsupported_grant_type",
    "unsupported_response_type",
];

/// `error` if it is a code of the standards: no other text is shown.
pub fn known_error(error: &str) -> &'static str {
    let known = ERRORS.into_iter().find(|known| *known == error);
    known.unwrap_or("for a reason of its own")
}

/// The code in a token endpoint's refusal.
fn refusal(body: &[u8]) -> &'static str {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
    }
    serde_json::from_slice::<Refusal>(body).map_or("no reason given", |r| known_error(&r.error))
}

/// Asks the provider of `s` for a new token (RFC 6749, 6). `openid` is always among the scopes:
/// some providers leave the ID token out without it. Without an answer that says what came of it, the
/// refresh token counts as used: there are providers that end the whole sign-in at its second use.
pub async fn renew(s: &Session) -> Result<Renewed, NotRenewed> {
    let Some(refresh) = &s.refresh else {
        return Err(NotRenewed::Refused);
    };
    let mut scopes = refresh.scopes.clone();
    if !scopes.iter().any(|s| s == "openid") {
        scopes.push("openid".into());
    }
    let scope = scopes.join(" ");
    let mut fields = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.token.expose()),
        ("client_id", &s.client_id),
        ("scope", &scope),
    ];
    if let Some(secret) = &refresh.client_secret {
        fields.push(("client_secret", secret.expose()));
    }
    let tls = tls(refresh.issuer_ca.as_deref()).map_err(|e| failed(e, false))?;
    let answer = request(&tls, &refresh.token_endpoint, Some(form(&fields))).await;
    let unknown = |what: &str| NotRenewed::Unknown(format!("the session was not renewed: {what}"));
    let (status, body) = answer.map_err(|e| {
        if e.sent {
            unknown(e.why)
        } else {
            failed(e.why.into(), true)
        }
    })?;
    if status != StatusCode::OK {
        return Err(match refusal(&body) {
            "invalid_grant" => NotRenewed::Refused,
            // Refused, or not taken in. Any other may be a gateway's, for an answer it lost.
            _ if status.is_client_error() || status == StatusCode::SERVICE_UNAVAILABLE => {
                failed(answered(status), matches!(status.as_u16(), 408 | 429 | 503))
            }
            _ => unknown(&answered(status)),
        });
    }
    let mut new: Renewed = serde_json::from_slice(&body).map_err(|_| unknown(NO_TOKEN))?;
    new.id_token = new.id_token.filter(|token| is_ours(s, token));
    Ok(new)
}

const NO_TOKEN: &str = "the identity provider's answer is not a token's";

fn answered(status: StatusCode) -> String {
    format!("the identity provider answered {}", status.as_u16())
}

/// Whether `token` says that it is a sign-in token of the session's provider, for its client and of
/// the person who signed in (OpenID Connect Core, 12.2). It came from the provider itself, over TLS;
/// the API checks the signature.
pub fn is_ours(s: &Session, token: &Secret) -> bool {
    let provider = record(&s.issuer, &s.client_id);
    Unverified::parse(token.expose().as_bytes())
        .is_ok_and(|new| new.vouched_by(&provider).is_ok() && new.is_of(&s.subject))
}

/// The provider as this client knows it, for the checks of a token. Which algorithms, groups and
/// age are accepted is for the API to say, from the organization's record.
fn record(issuer: &str, client_id: &str) -> Provider {
    Provider {
        key_source: SOURCE,
        issuer: issuer.to_owned(),
        audiences: vec![client_id.to_owned()],
        algorithms: Algorithm::ALL.to_vec(),
        subject_claim: SubjectClaim::Sub,
        groups_claim: None,
        max_token_age: time::Duration::DAY,
        tokens_not_before: None,
        disabled: false,
    }
}

/// The one key set read is of the one provider asked.
const SOURCE: KeySource = KeySource::new(uuid::Uuid::nil(), 0);

/// What is used of a discovery document (OpenID Connect Discovery, 3).
#[derive(Deserialize)]
struct Document {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    /// The provider names itself in each answer (RFC 9207, 3).
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// What a code was exchanged for.
pub struct Tokens {
    pub id: Secret,
    pub refresh: Option<Secret>,
    /// Who the ID token names (`sub`).
    pub subject: String,
    /// What the provider calls the person.
    pub name: Option<String>,
}

/// A provider to sign in at.
pub struct Issuer {
    tls: Arc<rustls::ClientConfig>,
    client_id: String,
    document: Document,
}

impl Issuer {
    /// Reads the discovery document of `issuer`, which must say that it is that issuer's.
    pub async fn discover(issuer: &str, client_id: &str, ca: Option<&str>) -> Result<Self, String> {
        let tls = tls(ca)?;
        let base = issuer.strip_suffix('/').unwrap_or(issuer);
        let url = format!("{base}/.well-known/openid-configuration");
        let document = get(&tls, &url).await?;
        let document: Document = serde_json::from_slice(&document)
            .map_err(|_| "the issuer's address does not lead to an identity provider")?;
        if document.issuer != issuer {
            let why = "the provider there says that it is another issuer: give its address \
                       exactly, with or without the last /";
            return Err(why.into());
        }
        // Before the person is sent there.
        https(&document.authorization_endpoint)?;
        https(&document.token_endpoint)?;
        https(&document.jwks_uri)?;
        Ok(Self {
            tls,
            client_id: client_id.to_owned(),
            document,
        })
    }

    pub fn token_endpoint(&self) -> &str {
        &self.document.token_endpoint
    }

    /// Whether an answer that does not name the provider is not one of its own.
    pub fn names_itself(&self) -> bool {
        self.document.authorization_response_iss_parameter_supported
    }

    /// Where the person signs in, asked with `fields`.
    pub fn sign_in_address(&self, fields: &[(&str, &str)]) -> String {
        let base = &self.document.authorization_endpoint;
        let sign = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sign}{}", *form(fields))
    }

    /// Exchanges `code` for the tokens, and checks the ID token: its signature by a key of the
    /// provider, its issuer, audience and times, and that it is of the sign-in with `nonce`.
    pub async fn redeem(
        &self,
        code: &Secret,
        verifier: &Secret,
        redirect: &str,
        secret: Option<&Secret>,
        nonce: &Secret,
    ) -> Result<Tokens, String> {
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", redirect),
            ("client_id", &self.client_id),
            ("code_verifier", verifier.expose()),
        ];
        if let Some(secret) = secret {
            fields.push(("client_secret", secret.expose()));
        }
        let form = form(&fields);
        let (status, body) = request(&self.tls, self.token_endpoint(), Some(form)).await?;
        if status != StatusCode::OK {
            return Err(format!("{} ({})", answered(status), refusal(&body)));
        }
        let given: Renewed = serde_json::from_slice(&body).map_err(|_| NO_TOKEN)?;
        let id_token = given.id_token;
        let id_token = id_token.ok_or("the identity provider gave no ID token")?;
        let keys = get(&self.tls, &self.document.jwks_uri).await?;
        let keys = KeySet::parse(SOURCE, &keys)
            .map_err(|e| format!("the identity provider's keys cannot be used: {e}"))?;
        let (subject, name) = self
            .check(&id_token, &keys, nonce)
            .map_err(|e| format!("the identity provider's ID token is refused: {e}"))?;
        Ok(Tokens {
            id: id_token,
            refresh: given.refresh_token,
            subject,
            name,
        })
    }

    /// Whom `token` is of (its `sub`), and what the provider calls that person, once it is checked.
    fn check(
        &self,
        token: &Secret,
        keys: &KeySet,
        nonce: &Secret,
    ) -> Result<(String, Option<String>), String> {
        let record = record(&self.document.issuer, &self.client_id);
        let token = Unverified::parse(token.expose().as_bytes()).map_err(|e| e.to_string())?;
        let signed = token.verify(&record, keys).map_err(|e| e.to_string())?;
        let now = time::OffsetDateTime::now_utc();
        let person = signed.check(now).map_err(|e| e.to_string())?;
        if signed.has_nonce(nonce.expose()) {
            let name = signed.shown_name().map(str::to_owned);
            Ok((person.subject().to_owned(), name))
        } else {
            Err("it is of another sign-in".into())
        }
    }
}

/// TLS that trusts the one certificate `ca`, or the system's authorities.
fn tls(ca: Option<&str>) -> Result<Arc<rustls::ClientConfig>, String> {
    let roots = match ca {
        None => torngat_fetch::system_roots(),
        Some(ca) => {
            let bad = "the identity provider's authority is not one certificate (PEM)";
            let certs = torngat_pki::pem_certs(ca.as_bytes()).map_err(|_| bad)?;
            let [ca] = <[Vec<u8>; 1]>::try_from(certs).map_err(|_| bad)?;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ca)).map_err(|_| bad)?;
            roots
        }
    };
    torngat_fetch::client_config(roots).map_err(|e| e.to_string())
}

/// `fields` as a form, erased when dropped.
fn form(fields: &[(&str, &str)]) -> Zeroizing<String> {
    // Room for every byte encoded: a buffer that grows leaves copies behind.
    let room = fields.iter().map(|(k, v)| 3 * (k.len() + v.len()) + 2);
    let mut form = Zeroizing::new(String::with_capacity(room.sum()));
    for (name, value) in fields {
        if !form.is_empty() {
            form.push('&');
        }
        form.push_str(name);
        form.push('=');
        encode_to(&mut form, value);
    }
    form
}

/// `url` as an `https://` address without credentials, in printable ASCII. A `#` would cut off what
/// is added to it, and is not in any address of a provider (RFC 6749, 3.1 and 3.2).
pub fn https(url: &str) -> Result<(Uri, Authority), &'static str> {
    let bad = "the identity provider's address is not an https:// one, without a user name or a #";
    if !url.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        return Err(bad);
    }
    let uri: Uri = url.parse().map_err(|_| bad)?;
    let authority = uri.authority().ok_or(bad)?.clone();
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return Err(bad);
    }
    Ok((uri, authority))
}

/// The document at `url`.
async fn get(tls: &Arc<rustls::ClientConfig>, url: &str) -> Result<Bytes, String> {
    match request(tls, url, None).await? {
        (StatusCode::OK, document) => Ok(document),
        (status, _) => Err(answered(status)),
    }
}

/// Why there is no answer, with nothing of the address or of what was answered.
struct Unanswered {
    why: &'static str,
    /// The request may have arrived.
    sent: bool,
}

impl From<Unanswered> for String {
    fn from(e: Unanswered) -> Self {
        e.why.into()
    }
}

/// The status and the body answered at `url`: to `form`, or to a GET without one.
async fn request(
    tls: &Arc<rustls::ClientConfig>,
    url: &str,
    form: Option<Zeroizing<String>>,
) -> Result<(StatusCode, Bytes), Unanswered> {
    let sent = AtomicBool::new(false);
    exchange(tls, url, form, &sent)
        .await
        .map_err(|why| Unanswered {
            why,
            sent: sent.load(Ordering::Relaxed),
        })
}

/// [`request`], which says in `sent` when the request begins to be sent.
async fn exchange(
    tls: &Arc<rustls::ClientConfig>,
    url: &str,
    form: Option<Zeroizing<String>>,
    sent: &AtomicBool,
) -> Result<(StatusCode, Bytes), &'static str> {
    let bad = "the identity provider's address cannot be used";
    let (uri, authority) = https(url)?;
    let host = authority.host();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_owned()).map_err(|_| bad)?;
    let mut request = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header(HOST, authority.as_str())
        .header(ACCEPT, "application/json");
    if form.is_some() {
        request = request
            .method(Method::POST)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let body = form.map_or_else(Bytes::new, Bytes::from_owner);
    let request = request.body(Full::new(body)).map_err(|_| bad)?;
    let exchange = async {
        let tcp = dial(host, authority.port_u16().unwrap_or(443))
            .await
            .map_err(|_| "the identity provider cannot be reached")?;
        let tls = tokio_rustls::TlsConnector::from(tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|_| "no trusted connection to the identity provider")?;
        let unanswered = |_| "the identity provider gave no answer";
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(unanswered)?;
        tokio::spawn(conn);
        sent.store(true, Ordering::Relaxed);
        let answer = sender.send_request(request).await.map_err(unanswered)?;
        let status = answer.status();
        let body = Limited::new(answer.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(|_| "the identity provider's answer was cut or is too long")?;
        Ok((status, body.to_bytes()))
    };
    tokio::time::timeout(TIME, exchange)
        .await
        .map_err(|_| "the identity provider did not answer in time")?
}
