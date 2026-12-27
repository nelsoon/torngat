//! The fetch of a provider's key set: its discovery document, then the key set that names.
//!
//! The addresses are an organization's choice and this program sits inside the operator's network.
//! So: public addresses only (Q635 c), port 443 only, each address checked before the connection
//! goes to it (`torngat_fetch`), no redirect followed, and every step bounded in bytes and time.
//! A request carries nothing of ours. An error says one of two things, and nothing of an address,
//! a status or an answer; the program's log gets the step that failed besides ([`Failed`]).

use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::{Response, StatusCode, Uri, header};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tokio::time::timeout;
use torngat_api::identity::valid_issuer;
use torngat_api::image::valid_provider_url;
use torngat_fetch::{Dial, Names, Reach, client_config, system_roots};
use zeroize::Zeroizing;

use crate::json::{Json, Object};
use crate::keys::{KeySet, MAX_KEY_SET_BYTES};
use crate::provider::KeySource;

/// Largest discovery document, and answer of a token endpoint.
pub(crate) const MAX_DOCUMENT_BYTES: usize = 64 << 10;

/// Why a provider's keys could not be fetched: all that its organization is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// One answer for a name without an address, an address that may not be reached, no connection,
    /// a certificate that is not trusted and an answer that takes too long.
    #[error("the provider cannot be reached")]
    Unreachable,
    #[error("the provider answered something that is not a provider's document")]
    NotADocument,
}

/// A failed request: what the caller may be told, and `why`, which is for the program's log
/// alone. A text fixed in the source, so that nothing of an answer can be in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failed<E = FetchError> {
    pub(crate) error: E,
    pub(crate) why: &'static str,
}

pub(crate) const fn unreachable(why: &'static str) -> Failed {
    Failed {
        error: FetchError::Unreachable,
        why,
    }
}

const fn not_a_document(why: &'static str) -> Failed {
    Failed {
        error: FetchError::NotADocument,
        why,
    }
}

/// What is fetched, as the provider's record said before the fetch began.
#[derive(Debug)]
pub(crate) struct Target {
    pub(crate) source: KeySource,
    pub(crate) issuer: String,
    /// The one certificate trusted (PEM), in place of the system's.
    pub(crate) ca: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Fetcher {
    /// `None`: the system trusts nobody, so only a provider with a `ca` can be fetched.
    system: Option<Arc<rustls::ClientConfig>>,
    pub(crate) reach: Reach,
    names: Names,
    /// For each name lookup, each connection and the head of each answer.
    pub(crate) step: Duration,
    /// For everything, both documents.
    pub(crate) total: Duration,
}

impl Fetcher {
    pub(crate) fn new(reach: Reach, names: Names) -> Self {
        Self {
            system: client_config(system_roots()).ok(),
            reach,
            names,
            step: Duration::from_secs(5),
            total: Duration::from_secs(10),
        }
    }

    /// The key set, from where the discovery document says now. `place` is held by each name lookup
    /// until its thread has ended.
    pub(crate) async fn fetch<P: Send + Sync + 'static>(
        &self,
        target: &Target,
        place: &Arc<P>,
    ) -> Result<KeySet, Failed> {
        timeout(self.total, self.fetch_within(target, place))
            .await
            .map_err(|_| unreachable("the time for both documents is over"))?
    }

    async fn fetch_within<P: Send + Sync + 'static>(
        &self,
        target: &Target,
        place: &Arc<P>,
    ) -> Result<KeySet, Failed> {
        let tls = self.tls(target.ca.as_deref())?;
        let dial = self.dial(&tls);
        let document = discovery(&target.issuer).ok_or(unreachable("the issuer's address"))?;
        let document = get(&dial, &document, MAX_DOCUMENT_BYTES, place.clone()).await?;
        let (jwks_uri, token_endpoint) = addresses(&document, &target.issuer)
            .ok_or(not_a_document("not the issuer's discovery document"))?;
        let address = address(&jwks_uri).ok_or(not_a_document("the key set's address"))?;
        let keys = get(&dial, &address, MAX_KEY_SET_BYTES, place.clone()).await?;
        let mut keys = KeySet::parse(target.source, &keys)
            .map_err(|_| not_a_document("the key set is refused"))?;
        keys.token_endpoint = token_endpoint;
        Ok(keys)
    }

    /// TLS that trusts the one certificate `ca` (PEM), or the system's authorities.
    pub(crate) fn tls(&self, ca: Option<&str>) -> Result<Arc<rustls::ClientConfig>, Failed> {
        match ca {
            Some(ca) => trusting(ca),
            None => self.system.clone(),
        }
        .ok_or(unreachable("no usable certificate authority"))
    }

    pub(crate) fn dial<'a>(&'a self, tls: &'a Arc<rustls::ClientConfig>) -> Dial<'a> {
        Dial {
            tls,
            reach: self.reach,
            connect: self.step,
            answer: self.step,
            names: &self.names,
        }
    }
}

/// TLS that trusts the one certificate `ca`.
fn trusting(ca: &str) -> Option<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let ca = CertificateDer::from_pem_slice(ca.as_bytes()).ok()?;
    roots.add(ca).ok()?;
    client_config(roots).ok()
}

/// `url`, if a provider may be fetched there ([`valid_provider_url`]). Its port is looked at again
/// as this parser reads it, whose reading is what is dialled.
fn address(url: &str) -> Option<Uri> {
    let uri: Uri = url.parse().ok().filter(|_| valid_provider_url(url))?;
    matches!(uri.port_u16(), None | Some(443)).then_some(uri)
}

/// Where the discovery document of `issuer` is.
fn discovery(issuer: &str) -> Option<Uri> {
    if !valid_issuer(issuer) {
        return None;
    }
    let issuer = issuer.strip_suffix('/').unwrap_or(issuer);
    address(&format!("{issuer}/.well-known/openid-configuration"))
}

/// The key set's address and the token endpoint, if `document` is the discovery document of
/// `issuer`. A provider without an endpoint that can be used here still has its keys.
fn addresses(document: &[u8], issuer: &str) -> Option<(String, Option<Uri>)> {
    let document = Object::parse(document).ok()?;
    if document.text("issuer") != Some(issuer) {
        return None;
    }
    let jwks_uri = document.text("jwks_uri")?.to_owned();
    Some((jwks_uri, token_endpoint(&document)))
}

/// Where a code is exchanged, if the client's secret is taken there in the form. A document that does
/// not say how it takes one means another way (OpenID Connect Discovery, 3).
fn token_endpoint(document: &Object) -> Option<Uri> {
    let Json::List(ways) = document.get("token_endpoint_auth_methods_supported")? else {
        return None;
    };
    if !ways
        .iter()
        .any(|way| way.text() == Some("client_secret_post"))
    {
        return None;
    }
    address(document.text("token_endpoint")?)
}

/// The document at `uri`: a plain `200`, unencoded, of at most `max` bytes.
async fn get(
    dial: &Dial<'_>,
    uri: &Uri,
    max: usize,
    place: impl Send + 'static,
) -> Result<Zeroizing<Vec<u8>>, Failed> {
    let answer = dial.get(uri, place).await;
    let answer = answer.map_err(|e| unreachable(e.kind()))?;
    if answer.status() != StatusCode::OK {
        return Err(not_a_document("a status other than 200"));
    }
    read(answer, max).await
}

/// The body of `answer`, unencoded and of at most `max` bytes. Erased when dropped, as one can hold a
/// token.
pub(crate) async fn read(
    answer: Response<Incoming>,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, Failed> {
    let mut encodings = answer.headers().get_all(header::CONTENT_ENCODING).iter();
    if encodings.any(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity")) {
        return Err(not_a_document("an encoded document"));
    }
    let mut body = answer.into_body();
    // Room for all of it: a buffer that grows leaves copies behind.
    let mut document = Zeroizing::new(Vec::with_capacity(max));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| unreachable("the document was cut"))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > max - document.len() {
            return Err(not_a_document("a document too long"));
        }
        document.extend_from_slice(&data);
    }
    Ok(document)
}

#[cfg(test)]
mod tests;
