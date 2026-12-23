//! The client for a person's identity provider, apart from the API's: it trusts the system's
//! certificate authorities and sends nothing but what the provider gave.
//!
//! The address is from the person's own session, so it may be a private one and any port, where the
//! platform's own fetch of keys goes to public ones alone. Only `https`, and no redirect is
//! followed. No text of an answer is shown.

use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::{Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use torngat_oidc::{Algorithm, KeySource, Provider, SubjectClaim, Unverified};
use zeroize::Zeroizing;

use crate::common::encode_to;
use crate::http::dial;
use crate::session::{Refresh, Secret, Session};

/// For the whole request.
const TIME: Duration = Duration::from_secs(20);
const MAX_ANSWER: usize = 64 << 10;

/// The answer of a token endpoint (RFC 6749, 5.1; OpenID Connect Core, 12.2): what is used of it.
#[derive(Deserialize)]
pub struct Renewed {
    pub id_token: Option<Secret>,
    /// The one to use from now on, in place of the one sent.
    pub refresh_token: Option<Secret>,
}

pub enum NotRenewed {
    /// The provider takes the refresh token no more.
    Refused,
    /// Anything else: another try may work.
    Failed(String),
}

fn failed(what: &str) -> NotRenewed {
    NotRenewed::Failed(format!("cannot renew the session now: {what}"))
}

/// Asks the provider of `s` for a new token (RFC 6749, 6). `openid` is always among the scopes:
/// some providers leave the ID token out without it.
pub async fn renew(s: &Session, refresh: &Refresh) -> Result<Renewed, NotRenewed> {
    let mut scopes = refresh.scopes.clone();
    if !scopes.iter().any(|s| s == "openid") {
        scopes.push("openid".into());
    }
    let form = form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.token.expose()),
        ("client_id", &s.client_id),
        ("scope", &scopes.join(" ")),
    ]);
    let (status, body) = tokio::time::timeout(TIME, post(&refresh.token_endpoint, form))
        .await
        .map_err(|_| failed("the identity provider did not answer in time"))??;
    if status != StatusCode::OK {
        #[derive(Deserialize)]
        struct Refusal {
            error: String,
        }
        return Err(match serde_json::from_slice::<Refusal>(&body) {
            Ok(r) if r.error == "invalid_grant" => NotRenewed::Refused,
            _ => failed(&format!(
                "the identity provider answered {}",
                status.as_u16()
            )),
        });
    }
    let mut new: Renewed = serde_json::from_slice(&body)
        .map_err(|_| failed("the identity provider's answer is not a token's"))?;
    new.id_token = new.id_token.filter(|token| is_ours(s, token));
    Ok(new)
}

/// Whether `token` says that it is a sign-in token of the session's provider, for its client and of
/// the same person as the one it replaces (OpenID Connect Core, 12.2). It came from the provider
/// itself, over TLS; the API checks the signature.
fn is_ours(s: &Session, token: &Secret) -> bool {
    let provider = Provider {
        key_source: KeySource::new(uuid::Uuid::nil(), 0),
        issuer: s.issuer.clone(),
        audiences: vec![s.client_id.clone()],
        algorithms: Algorithm::ALL.to_vec(),
        subject_claim: SubjectClaim::Sub,
        groups_claim: None,
        max_token_age: time::Duration::ZERO,
        tokens_not_before: None,
        disabled: false,
    };
    let Ok(old) = Unverified::parse(s.token.expose().as_bytes()) else {
        return false;
    };
    Unverified::parse(token.expose().as_bytes())
        .is_ok_and(|new| new.vouched_by(&provider).is_ok() && new.same_subject(&old))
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

/// The status and the body answered to `form`, sent to `url`.
async fn post(url: &str, form: Zeroizing<String>) -> Result<(StatusCode, Bytes), NotRenewed> {
    let bad = || failed("the identity provider's address is not an https:// one");
    let uri: Uri = url.parse().map_err(|_| bad())?;
    let authority = uri.authority().ok_or_else(bad)?;
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return Err(bad());
    }
    let host = authority.host();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_owned()).map_err(|_| bad())?;
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let request = Request::post(path)
        .header(HOST, authority.as_str())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ACCEPT, "application/json")
        .body(Full::new(Bytes::from_owner(form)))
        .map_err(|_| bad())?;
    let tls = torngat_fetch::client_config(torngat_fetch::system_roots())
        .map_err(|e| failed(&e.to_string()))?;
    let tcp = dial(host, authority.port_u16().unwrap_or(443))
        .await
        .map_err(|_| failed("the identity provider cannot be reached"))?;
    let tls = tokio_rustls::TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|_| failed("no trusted connection to the identity provider"))?;
    let unanswered = |_| failed("the identity provider gave no answer");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(unanswered)?;
    tokio::spawn(conn);
    let answer = sender.send_request(request).await.map_err(unanswered)?;
    let status = answer.status();
    let body = Limited::new(answer.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|_| failed("the identity provider's answer was cut or is too long"))?;
    Ok((status, body.to_bytes()))
}
