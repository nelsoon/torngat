//! The answers of the program of the pages, all made at its start from the built files.
//!
//! ```text
//! sites.json                       the pages of each name, and the headers of every answer (web/sites.json)
//! sign-in/sign-in.html, assets/    what the sign-in's name gives
//! application/index.html, assets/  what the application's name gives
//! ```
//!
//! A name gives the pages that `sites.json` lists for it and the files of its own `assets/`, each at
//! its exact path; a page listed at `/x/*` is given at every path that begins with `/x/`. All else is
//! `404`. In a page and in a header `__SIGN_IN__`, `__APPLICATION__` and `__API__` are the operator's
//! origins.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use serde::Deserialize;

use crate::Res;
use crate::sites::Names;

type Headers = BTreeMap<String, String>;
/// By their path.
type Pages = BTreeMap<String, Page>;

/// `sites.json`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Listed {
    /// The headers of every answer; a page's own take the place of those with the same name.
    everywhere: Headers,
    sign_in: Pages,
    application: Pages,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    file: String,
    headers: Headers,
}

/// One answer, the same for whoever asks.
#[derive(Debug, Clone)]
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

/// What one name gives.
#[derive(Debug)]
struct Site {
    /// The name as a browser's `Host` has it, with the port unless it is 443.
    name: String,
    exact: BTreeMap<String, Answer>,
    /// The pages of all paths that begin so.
    below: Vec<(String, Answer)>,
}

/// All that the program gives.
#[derive(Debug)]
pub(super) struct Files {
    sites: [Site; 2],
    not_found: Answer,
    /// To another method than `GET` and `HEAD`.
    not_taken: Answer,
    /// To a request for another name, or for none.
    misdirected: Answer,
}

impl Files {
    /// Those in `dir`, for `names`. One that a browser could not be given rightly is an error.
    pub(super) fn read(dir: &Path, names: &Names) -> Res<Self> {
        let list = dir.join("sites.json");
        let all: Listed = serde_json::from_slice(&read(&list)?)
            .map_err(|e| format!("{}: {e}", list.display()))?;
        let everywhere = headers(&all.everywhere, names)?;
        let site = |of: &str, origin: &str, pages| {
            Site::read(&dir.join(of), origin, pages, &everywhere, names)
        };
        let refusal = |status: StatusCode| {
            let body = status.canonical_reason().unwrap_or_default();
            Answer::new(status, everywhere.clone(), "text/plain", "no-store", body)
        };
        let mut not_taken = refusal(StatusCode::METHOD_NOT_ALLOWED);
        let takes = HeaderValue::from_static("GET, HEAD");
        not_taken.headers.insert(header::ALLOW, takes);
        Ok(Self {
            sites: [
                site("sign-in", names.sign_in.as_str(), &all.sign_in)?,
                site("application", names.application.as_str(), &all.application)?,
            ],
            not_found: refusal(StatusCode::NOT_FOUND),
            not_taken,
            misdirected: refusal(StatusCode::MISDIRECTED_REQUEST),
        })
    }

    pub(super) fn router(self) -> Router {
        let give = |State(files): State<Arc<Self>>, req: Request| async move {
            let answer = files.answer(&req).clone();
            let mut response = Response::new(Body::from(answer.body));
            *response.status_mut() = answer.status;
            *response.headers_mut() = answer.headers;
            response
        };
        Router::new().fallback(give).with_state(Arc::new(self))
    }

    fn answer(&self, req: &Request) -> &Answer {
        let mut hosts = req.headers().get_all(header::HOST).iter();
        let (host, second) = (hosts.next(), hosts.next());
        // A request line with a whole address names a host too.
        let line = req.uri().authority().map(|a| a.as_str());
        let is_asked = |site: &&Site| {
            host.is_some_and(|h| h == site.name.as_str()) && line.is_none_or(|l| l == site.name)
        };
        let site = self.sites.iter().find(is_asked);
        let Some(site) = site.filter(|_| second.is_none()) else {
            return &self.misdirected;
        };
        if ![Method::GET, Method::HEAD].contains(req.method()) {
            return &self.not_taken;
        }
        let path = req.uri().path();
        let below = || site.below.iter().find(|(from, _)| path.starts_with(from));
        let page = site.exact.get(path).or_else(|| Some(&below()?.1));
        page.unwrap_or(&self.not_found)
    }
}

impl Answer {
    fn new(
        status: StatusCode,
        mut headers: HeaderMap,
        kind: &'static str,
        kept: &'static str,
        body: impl Into<Bytes>,
    ) -> Self {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(kept));
        let body = body.into();
        Self {
            status,
            headers,
            body,
        }
    }
}

impl Site {
    fn read(
        dir: &Path,
        origin: &str,
        pages: &Pages,
        everywhere: &HeaderMap,
        names: &Names,
    ) -> Res<Self> {
        let name = origin.strip_prefix("https://").unwrap_or(origin).to_owned();
        let (mut exact, mut below) = (BTreeMap::new(), Vec::new());
        for (path, page) in pages {
            let text = filled(&String::from_utf8(read(&dir.join(&page.file))?)?, names);
            let mut own = everywhere.clone();
            own.extend(headers(&page.headers, names)?);
            let kind = "text/html; charset=utf-8";
            let answer = Answer::new(StatusCode::OK, own, kind, "no-cache", text);
            if let Some(from) = path.strip_suffix('*') {
                below.push((from.to_owned(), answer));
            } else {
                exact.insert(path.clone(), answer);
            }
        }
        let assets = dir.join("assets");
        let failed = |e| format!("{}: {e}", assets.display());
        for file in std::fs::read_dir(&assets).map_err(failed)? {
            let at = file?.path();
            let name = at.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let kind = kind_of(name).ok_or_else(|| {
                format!(
                    "{}: not NAME-HASH.EXT of a kind that pages use",
                    at.display()
                )
            })?;
            // Another content has another name.
            let kept = "public, max-age=31536000, immutable";
            let answer = Answer::new(StatusCode::OK, everywhere.clone(), kind, kept, read(&at)?);
            exact.insert(format!("/assets/{name}"), answer);
        }
        Ok(Self { name, exact, below })
    }
}

/// The type of the asset `name`, if it is one: `NAME-HASH.EXT`, the hash of 8 letters as the build of
/// the pages makes it.
fn kind_of(name: &str) -> Option<&'static str> {
    let (stem, ending) = name.rsplit_once('.')?;
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    let dash = stem.len().checked_sub(9)?;
    if !name.bytes().all(is_plain) || stem.as_bytes()[dash] != b'-' {
        return None;
    }
    Some(match ending {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

/// `text` with the operator's origins in their places. An origin is a name and a port ([`Names`]), so
/// it ends no attribute of a page and no part of a header.
fn filled(text: &str, names: &Names) -> String {
    text.replace("__SIGN_IN__", names.sign_in.as_str())
        .replace("__APPLICATION__", names.application.as_str())
        .replace("__API__", names.api.as_str())
}

fn headers(listed: &Headers, names: &Names) -> Res<HeaderMap> {
    let one = |(name, value): (&String, &String)| -> Res<_> {
        let value = HeaderValue::from_str(&filled(value, names))?;
        Ok((name.parse::<HeaderName>()?, value))
    };
    listed.iter().map(one).collect()
}

fn read(file: &Path) -> Res<Vec<u8>> {
    std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()).into())
}

#[cfg(test)]
mod tests;
