//! What the API does for the web interface (#558): its two origins, the cookie of its sessions, and
//! the headers that let its pages read an answer.
//!
//! The pages are on another origin than the API, under one registrable domain with it, so a browser
//! sends the cookie with a request of any page under that domain. The API therefore takes a cookie
//! only with the `Origin` of the application's own pages (`auth::credential`), and the exchange makes
//! such a session only for the pages of the sign-in ([`crate::auth::exchange`]). The API's own origin is that
//! of the two requests alone which a browser makes by itself ([`crate::auth::browser`]). Without the two
//! origins there is no session of the web interface, and no cookie is looked at.
//!
//! All of it is on a listener of its own ([`Listener::Browsers`]), which asks a browser for no
//! certificate and is open only where the API is led from. On every other listener the pages are
//! answered nothing that they could read, and a cookie is no credential.

use std::str::FromStr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use torngat_accounts::Passkeys;
use torngat_accounts::browser::{PASS_LIFETIME, Shown};
use torngat_api::Name;
use torngat_api::session::{
    BrowserCredential, BrowserInstructions, BrowserScope, BrowserScopeRule,
};
use torngat_oidc::ProviderKeys;
use zeroize::Zeroizing;

use crate::auth::browser::REFRESH;
use crate::auth::session::SentToken;
use crate::{ApiError, Listener};

/// A browser that was here comes back over TLS alone, for a year. The names beside this one are not
/// spoken for.
const TLS_ONLY: HeaderValue = HeaderValue::from_static("max-age=31536000");

/// How long a browser keeps the answer to its question whether it may send a request, in seconds.
const PREFLIGHT_KEPT: HeaderValue = HeaderValue::from_static("600");

/// The methods of the whole API: what every path is said to take.
const METHODS: HeaderValue = HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE");

/// An origin as a browser writes it: `https://`, a name in small letters, and the port unless it is
/// 443. It is compared byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(HeaderValue);

impl Origin {
    pub fn as_str(&self) -> &str {
        // Made of a text ([`Origin::from_str`]).
        self.0.to_str().unwrap_or_default()
    }

    /// Its name, without the port.
    pub fn host_name(&self) -> &str {
        let at = self.as_str().strip_prefix("https://").unwrap_or_default();
        at.split(':').next().unwrap_or_default()
    }
}

impl FromStr for Origin {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = "an origin is https://NAME or https://NAME:PORT, as a browser writes it: in small \
                   letters, without port 443, and with nothing after it";
        let at = s.strip_prefix("https://").ok_or(bad)?;
        let (host, port) = at
            .split_once(':')
            .map_or((at, None), |(host, port)| (host, Some(port)));
        let of_a_name = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-';
        let is_label = |l: &str| !l.is_empty() && l.bytes().all(of_a_name);
        let is_port = |p: &str| {
            let read = p.parse::<u16>().ok().filter(|n| ![0, 443].contains(n));
            read.is_some_and(|n| n.to_string() == p)
        };
        if !host.split('.').all(is_label) || !port.is_none_or(is_port) {
            return Err(bad);
        }
        HeaderValue::from_str(s).map(Self).map_err(|_| bad)
    }
}

/// What the credentials of organizations are checked with on the customers' listener on the network.
#[derive(Debug, Clone)]
pub struct SignIns {
    /// The keys that a provider's tokens are signed with.
    pub keys: ProviderKeys,
    /// `None`: nobody signs in in a browser, and no cookie is a credential. Else on the listener for
    /// browsers alone.
    pub web: Option<WebInterface>,
}

impl From<ProviderKeys> for SignIns {
    fn from(keys: ProviderKeys) -> Self {
        Self { keys, web: None }
    }
}

/// Where the pages of the web interface are.
#[derive(Debug, Clone)]
pub struct WebInterface {
    /// Of the application, which calls the API with a session.
    application: Origin,
    /// Of the pages of the sign-in, which hand a provider's token in for one.
    login: Origin,
    /// Of the API, as those pages call it.
    api: Origin,
    /// The check of the passkeys of super admin accounts, which are used on those pages: bound to their
    /// host's name, for ever.
    passkeys: Arc<Passkeys>,
}

impl WebInterface {
    pub fn new(application: Origin, login: Origin, api: Origin) -> Result<Self, &'static str> {
        // Nor another port of it: a browser does not keep the cookies of two ports apart.
        if application.host_name() == login.host_name() {
            return Err(
                "the pages of the sign-in are on a name of their own, not on the application's",
            );
        }
        let bad = "the pages of the sign-in need a domain name, not an address, for passkeys";
        let passkeys = Passkeys::new(login.host_name(), login.as_str()).map_err(|_| bad)?;
        let passkeys = Arc::new(passkeys);
        Ok(Self {
            application,
            login,
            api,
            passkeys,
        })
    }

    pub(crate) fn passkeys(&self) -> &Passkeys {
        &self.passkeys
    }

    /// Where a provider sends a person of `org` back to, as the pages of the sign-in name it: of our own
    /// two origins, nothing that a request says.
    pub(crate) fn return_address(&self, org: &Name, provider: &Name) -> String {
        format!("{}/sso/{org}/{provider}", self.login.as_str())
    }

    /// Whether the application's pages sent a request with these headers. One without an `Origin`, or
    /// with several, is nobody's.
    pub(crate) fn is_application(&self, headers: &HeaderMap) -> bool {
        origin(headers) == Some(&self.application.0)
    }

    /// Whether the pages of the sign-in did.
    pub(crate) fn is_sign_in(&self, headers: &HeaderMap) -> bool {
        origin(headers) == Some(&self.login.0)
    }

    /// Whether a browser sent it by itself, for a session that it binds: such a request is of the API's own
    /// origin, where no page of ours or of anybody is.
    pub(crate) fn is_api(&self, headers: &HeaderMap) -> bool {
        let site = headers.get("sec-fetch-site");
        origin(headers) == Some(&self.api.0) && site.is_some_and(|site| site == "same-origin")
    }

    /// How a browser goes on with the session at `org` that it binds.
    pub(crate) fn instructions(&self, org: &Name) -> BrowserInstructions {
        let rule = |rule: &str, path: String| BrowserScopeRule {
            rule: rule.into(),
            domain: self.api.host_name().into(),
            path,
        };
        BrowserInstructions {
            session_identifier: org.clone(),
            refresh_url: REFRESH.replace("{org}", org.as_str()),
            scope: BrowserScope {
                origin: self.api.as_str().into(),
                include_site: false,
                scope_specification: vec![
                    rule("exclude", "/".into()),
                    rule("include", format!("/v1/orgs/{org}")),
                ],
            },
            credentials: vec![BrowserCredential {
                kind: "cookie".into(),
                name: pass_name(org),
                attributes: ATTRIBUTES.into(),
            }],
            allowed_refresh_initiators: [&self.application, &self.login]
                .map(|page| page.host_name().to_owned())
                .into(),
        }
    }
}

fn origin(headers: &HeaderMap) -> Option<&HeaderValue> {
    let mut all = headers.get_all(header::ORIGIN).iter();
    all.next().filter(|_| all.next().is_none())
}

/// On the listener for browsers, the layer outside the gate that lets the pages read what is answered to them, a refusal too. The
/// question of a browser whether it may send a request is answered here, before who asks is known, and
/// the same for every path.
pub(crate) async fn across_origins(
    State(web): State<Arc<WebInterface>>,
    req: Request,
    next: Next,
) -> Response {
    if req.extensions().get::<Listener>() != Some(&Listener::Browsers) {
        return next.run(req).await;
    }
    let headers = req.headers();
    let ours = web.is_application(headers) || web.is_sign_in(headers);
    let from = origin(headers).filter(|_| ours).cloned();
    let preflight = req.method() == Method::OPTIONS
        && headers.contains_key(header::ORIGIN)
        && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut answer = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let told = answer.headers_mut();
    told.insert(header::STRICT_TRANSPORT_SECURITY, TLS_ONLY);
    told.append(header::VARY, HeaderValue::from_static("origin"));
    if preflight {
        // Else the router says here what the path takes, so whether it is there.
        told.insert(header::ALLOW, METHODS);
    }
    let Some(from) = from else { return answer };
    let mut tell = |name: HeaderName, value| told.insert(name, HeaderValue::from_static(value));
    tell(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    if preflight {
        let headers = "authorization, content-type";
        tell(header::ACCESS_CONTROL_ALLOW_HEADERS, headers);
        told.insert(header::ACCESS_CONTROL_ALLOW_METHODS, METHODS);
        told.insert(header::ACCESS_CONTROL_MAX_AGE, PREFLIGHT_KEPT);
    } else {
        tell(header::ACCESS_CONTROL_EXPOSE_HEADERS, "retry-after");
    }
    told.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, from);
    answer
}

/// The name of the cookie of a session at `org`: one for each organization, so that a browser can have
/// a session at several. `__Host-`: the browser takes it only from this host itself, over TLS.
fn cookie_name(org: &Name) -> String {
    format!("__Host-torngat-session-{org}")
}

/// That of the pass beside it, which only the browser that binds the session gets ([`crate::auth::browser`]).
fn pass_name(org: &Name) -> String {
    format!("__Host-torngat-pass-{org}")
}

/// Of both cookies. A browser is told those of the pass twice: with any difference it binds no session, or
/// asks for a pass before every request, and says nothing.
const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Strict";

/// How long a browser keeps a pass, in seconds: half a minute less than it is good for, so that one sent at
/// the last moment is still good as it arrives.
const PASS_KEPT: u64 = PASS_LIFETIME.whole_seconds().unsigned_abs() - 30;

/// `Set-Cookie` for the session `text` at `org`, for the `seconds` that it lasts.
pub(crate) fn session_cookie(
    org: &Name,
    text: &str,
    seconds: u64,
) -> Result<HeaderValue, ApiError> {
    cookie(&cookie_name(org), text, seconds)
}

/// `Set-Cookie` for a `pass` at `org`.
pub(crate) fn pass_cookie(org: &Name, pass: &str) -> Result<HeaderValue, ApiError> {
    cookie(&pass_name(org), pass, PASS_KEPT)
}

fn cookie(name: &str, text: &str, seconds: u64) -> Result<HeaderValue, ApiError> {
    secret_header(format!("{name}={text}; Max-Age={seconds}; {ATTRIBUTES}"))
}

/// The value of a header that holds a secret.
pub(crate) fn secret_header(text: String) -> Result<HeaderValue, ApiError> {
    // Its bytes, not a copy: they are erased with it.
    let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(Zeroizing::new(text)))
        .map_err(|_| ApiError::Internal("a secret for a browser is no header".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// `Set-Cookie`, twice, that takes the cookies at `org` away.
pub(crate) fn no_cookies(org: &Name) -> Result<[HeaderValue; 2], ApiError> {
    let gone = |name: String| cookie(&name, "", 0);
    Ok([gone(cookie_name(org))?, gone(pass_name(org))?])
}

/// By which a browser shows the key that it binds a session to.
const KEY_SHOWN: &str = "secure-session-response";

/// The cookies of a request, and what its browser sent to show its key.
pub(crate) struct Cookies {
    all: Vec<HeaderValue>,
    shown: Option<HeaderValue>,
}

/// Takes `Cookie` off the request, whatever it holds, and what shows a key: no handler sees either.
pub(crate) fn take_cookies(headers: &mut HeaderMap) -> Cookies {
    let all = headers.get_all(header::COOKIE).iter().cloned().collect();
    headers.remove(header::COOKIE);
    let shown = headers.remove(KEY_SHOWN);
    Cookies { all, shown }
}

impl Cookies {
    /// The session of the cookie at `org`; `None`: there is no such cookie. `Some(None)`: it is no
    /// session, or its name is there twice, as when another host of the domain sent one more.
    pub(crate) fn session_at(&self, org: &Name) -> Option<Option<SentToken>> {
        let text = self.named(&cookie_name(org))?;
        Some(text.and_then(SentToken::parse))
    }

    /// The pass at `org`, unless there are two.
    pub(crate) fn pass_at(&self, org: &Name) -> Option<Zeroizing<String>> {
        let text = self.named(&pass_name(org))??;
        Some(Zeroizing::new(text.to_owned()))
    }

    /// What the browser sent to show its key; `Some(None)`: it is not of the form of that.
    pub(crate) fn shown(&self) -> Option<Option<Shown>> {
        let shown = self.shown.as_ref()?;
        Some(shown.to_str().ok().and_then(Shown::read))
    }

    /// The value of the one cookie with this name. `Some(None)`: there are two, or it is no text.
    fn named(&self, name: &str) -> Option<Option<&str>> {
        let mut values = self
            .all
            .iter()
            .flat_map(|all| all.as_bytes().split(|c| *c == b';'))
            .filter_map(|one| {
                let value = one.trim_ascii().strip_prefix(name.as_bytes())?;
                value.strip_prefix(b"=")
            });
        let first = values.next()?;
        let alone = values.next().is_none();
        Some(std::str::from_utf8(first).ok().filter(|_| alone))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn an_origin_is_taken_as_a_browser_writes_it_alone() {
        for good in [
            "https://console.example.com",
            "https://console.example.com:8443",
            "https://localhost",
        ] {
            assert!(good.parse::<Origin>().is_ok(), "{good}");
        }
        for bad in [
            "",
            "null",
            "*",
            "https://",
            "http://console.example.com",
            "https://console.example.com/",
            "https://console.example.com:443",
            "https://console.example.com:0",
            "https://console.example.com:08443",
            "https://console.example.com:65536",
            "https://console.example.com:",
            "https://Console.example.com",
            "https://*.example.com",
            "https://console..example.com",
            "https://console.example.com.",
            "https://me@console.example.com",
            "https://console.example.com https://x",
            " https://console.example.com",
        ] {
            assert!(bad.parse::<Origin>().is_err(), "{bad}");
        }
        let one: Origin = "https://a.example".parse().unwrap();
        let api: Origin = "https://api.example".parse().unwrap();
        for same in ["https://a.example", "https://a.example:8443"] {
            let made = WebInterface::new(one.clone(), same.parse().unwrap(), api.clone());
            assert!(made.is_err());
        }
        for (login, good) in [
            ("https://b.example", true),
            ("https://b.example:8443", true),
            // Passkeys are bound to a name.
            ("https://192.0.2.1", false),
        ] {
            let made = WebInterface::new(one.clone(), login.parse().unwrap(), api.clone());
            assert_eq!(made.is_ok(), good, "{login}");
        }
    }

    /// The whole of it: a browser that has the cookie keeps what it was told.
    #[test]
    fn the_session_cookie_known_answer() {
        let acme = Name::new("acme").unwrap();
        let cookie = session_cookie(&acme, "torngatu1.a.b.c", 3600).unwrap();
        assert_eq!(
            cookie,
            "__Host-torngat-session-acme=torngatu1.a.b.c; Max-Age=3600; Path=/; Secure; HttpOnly; \
             SameSite=Strict"
        );
        assert!(cookie.is_sensitive() && !format!("{cookie:?}").contains("torngatu1"));
        assert_eq!(
            no_cookies(&acme).unwrap(),
            [
                "__Host-torngat-session-acme=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict",
                "__Host-torngat-pass-acme=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict",
            ]
        );
    }
}
