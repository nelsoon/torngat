//! The fetch of a provider's key set: its discovery document, then the key set that names.
//!
//! The addresses are an organization's choice and this program sits inside the operator's network.
//! So: public addresses only (Q635 c), port 443 only, each address checked before the connection
//! goes to it (`torngat_fetch`), no redirect followed, and every step bounded in bytes and time.
//! A request carries nothing of ours. An error says one of two things, and nothing of an address,
//! a status or an answer.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt as _;
use hyper::{StatusCode, Uri, header};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tokio::time::timeout;
use torngat_api::image::valid_url;
use torngat_fetch::{Dial, Names, Reach, client_config, system_roots};

use crate::json::Object;
use crate::keys::{KeySet, MAX_KEY_SET_BYTES};
use crate::provider::KeySource;

/// Largest discovery document.
const MAX_DOCUMENT_BYTES: usize = 64 << 10;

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

/// What is fetched, as the provider's record said before the fetch began.
#[derive(Debug)]
pub(crate) struct Target {
    pub(crate) source: KeySource,
    pub(crate) issuer: String,
    /// The one certificate trusted (PEM), in place of the system's.
    pub(crate) ca: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Fetched {
    /// Where the discovery document says the keys are.
    pub(crate) jwks_uri: String,
    pub(crate) keys: KeySet,
}

#[derive(Debug)]
pub(crate) struct Fetcher {
    /// `None`: the system trusts nobody, so only a provider with a `ca` can be fetched.
    system: Option<Arc<rustls::ClientConfig>>,
    reach: Reach,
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

    /// The key set, from `jwks_uri` when the discovery document is known already. `place` is held
    /// by each name lookup until its thread has ended.
    pub(crate) async fn fetch<P: Send + Sync + 'static>(
        &self,
        target: &Target,
        jwks_uri: Option<String>,
        place: &Arc<P>,
    ) -> Result<Fetched, FetchError> {
        timeout(self.total, self.fetch_within(target, jwks_uri, place))
            .await
            .map_err(|_| FetchError::Unreachable)?
    }

    async fn fetch_within<P: Send + Sync + 'static>(
        &self,
        target: &Target,
        jwks_uri: Option<String>,
        place: &Arc<P>,
    ) -> Result<Fetched, FetchError> {
        let tls = match &target.ca {
            Some(ca) => trusting(ca),
            None => self.system.clone(),
        }
        .ok_or(FetchError::Unreachable)?;
        let dial = Dial {
            tls: &tls,
            reach: self.reach,
            connect: self.step,
            answer: self.step,
            names: &self.names,
        };
        let jwks_uri = match jwks_uri {
            Some(known) => known,
            None => {
                let document = discovery(&target.issuer).ok_or(FetchError::Unreachable)?;
                let document = get(&dial, &document, MAX_DOCUMENT_BYTES, place.clone()).await?;
                keys_address(&document, &target.issuer).ok_or(FetchError::NotADocument)?
            }
        };
        let address = address(&jwks_uri).ok_or(FetchError::NotADocument)?;
        let keys = get(&dial, &address, MAX_KEY_SET_BYTES, place.clone()).await?;
        let keys = KeySet::parse(target.source, &keys).map_err(|_| FetchError::NotADocument)?;
        Ok(Fetched { jwks_uri, keys })
    }
}

/// TLS that trusts the one certificate `ca`.
fn trusting(ca: &str) -> Option<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let ca = CertificateDer::from_pem_slice(ca.as_bytes()).ok()?;
    roots.add(ca).ok()?;
    client_config(roots).ok()
}

/// `url`, if a provider may be fetched there: `https`, no credentials, and the host alone or with
/// port 443, so that no fetch is aimed at another service (the platform's own API among them).
fn address(url: &str) -> Option<Uri> {
    let uri: Uri = url.parse().ok().filter(|_| valid_url(url))?;
    let (host, authority) = (uri.host()?, uri.authority()?.as_str());
    let port = authority.strip_prefix(host)?;
    matches!(port, "" | ":443").then_some(uri)
}

/// Where the discovery document of `issuer` is.
fn discovery(issuer: &str) -> Option<Uri> {
    address(issuer).filter(|uri| uri.query().is_none())?;
    let issuer = issuer.strip_suffix('/').unwrap_or(issuer);
    address(&format!("{issuer}/.well-known/openid-configuration"))
}

/// The key set's address, if `document` is the discovery document of `issuer`.
fn keys_address(document: &[u8], issuer: &str) -> Option<String> {
    let document = Object::parse(document).ok()?;
    if document.text("issuer") != Some(issuer) {
        return None;
    }
    document.text("jwks_uri").map(str::to_owned)
}

/// The document at `uri`: a plain `200`, unencoded, of at most `max` bytes.
async fn get(
    dial: &Dial<'_>,
    uri: &Uri,
    max: usize,
    place: impl Send + 'static,
) -> Result<Vec<u8>, FetchError> {
    let answer = dial.get(uri, place).await;
    let answer = answer.map_err(|_| FetchError::Unreachable)?;
    let mut encodings = answer.headers().get_all(header::CONTENT_ENCODING).iter();
    if answer.status() != StatusCode::OK
        || encodings.any(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(FetchError::NotADocument);
    }
    let mut body = answer.into_body();
    let mut document = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| FetchError::Unreachable)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > max - document.len() {
            return Err(FetchError::NotADocument);
        }
        document.extend_from_slice(&data);
    }
    Ok(document)
}

#[cfg(test)]
mod tests;
