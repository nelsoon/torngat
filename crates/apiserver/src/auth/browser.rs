//! A session of the web interface that its browser binds to a key of its own ("Device Bound Session
//! Credentials", a W3C draft that Chrome has; #558), so that a copy of its cookie is worth nothing elsewhere.
//! A person's at their own organization, a switch, which is another session and gets another key, and the
//! super admin's.
//!
//! - The answer to a sign-in has an offer ([`registration`]). A browser that knows how answers it by itself,
//!   seconds later, with a new key ([`register`]), and gets a pass: a second cookie, good for
//!   [`torngat_accounts::browser::PASS_LIFETIME`]. For the next one it signs a challenge ([`refresh`]). Any other browser passes over
//!   the offer, and its session is its cookie, as ever.
//! - The first request that shows a pass binds the session, by the one write that a request makes for its
//!   session ([`Beside::admits`]): until then the browser may not have got the pass, and from then on nobody
//!   is let in by the cookie alone.
//! - A browser ends its session at almost any refusal of its two requests, so a session that goes on is
//!   refused none: it is asked for a signature (`403`), or told to come again (`503`, `429`). One that does not go
//!   on is told so in a `200`.
//! - Two keys for one offer: whoever has the second one, the session is not one browser's alone, so it is
//!   ended.

use axum::Json;
use axum::extract::Extension;
use axum::http::HeaderMap;
use axum::http::header::{CACHE_CONTROL, HeaderName, SET_COOKIE};
use time::OffsetDateTime;
use torngat_accounts::browser::{OFFER_LIFETIME, Offer, PassSecret, Shown};
use torngat_api::Name;
use torngat_api::session::BrowserSession;
use torngat_iam::StoredSession;
use torngat_pki::SessionId;
use torngat_store::{Condition, Key, Operation, ReadSet, StoreError, Transaction, Versioned};
use zeroize::Zeroizing;

use super::exchange::{TRIES, as_it_was, encoded, organization};
use super::session::{Current, NotIn, Open, Sent, is_web, still_vouched};
use super::*;
use crate::answer::{Answer, Answered, Show};
use crate::external::{agreed_since, both};
use crate::handlers::{in_own_task, now};
use crate::shape::Form;
use crate::web::{Cookies, WebInterface, pass_cookie, secret_header};

pub(crate) const REGISTER: &str = "/v1/orgs/{org}/sessions/current:register";
pub(crate) const REFRESH: &str = "/v1/orgs/{org}/sessions/current:refresh";

/// How long either request may take: a browser waits 20 seconds, and holds its page's requests meanwhile.
const ANSWERED_WITHIN: Duration = Duration::from_secs(5);
/// How long after the bind a request without a pass is told to come again and not that its session ended:
/// it may have left before the pass was there, and was overtaken.
const SETTLES_WITHIN: Duration = Duration::from_secs(60);

/// Says that a browser sent a request without the pass that it should have.
const SKIPPED: &str = "secure-session-skipped";
const CHALLENGE: HeaderName = HeaderName::from_static("secure-session-challenge");
pub(super) const REGISTRATION: HeaderName = HeaderName::from_static("secure-session-registration");

/// What the answer to a sign-in at `org` says to a browser that can bind its session.
pub(super) fn registration(org: &Name, offer: &Offer) -> Result<HeaderValue, ApiError> {
    let path = REGISTER.replace("{org}", org.as_str());
    let (challenge, text) = (offer.challenge(), offer.text());
    secret_header(format!(
        "(ES256);path=\"{path}\";challenge=\"{challenge}\";authorization=\"{text}\""
    ))
}

/// The session `made` just now, whose id is `id`: of a browser with an offer for it, and any other as it is.
pub(super) fn offered(
    made: StoredSession,
    id: &SessionId,
) -> Result<(StoredSession, Option<Offer>), ApiError> {
    if !is_web(&made) {
        return Ok((made, None));
    }
    let offer = Offer::make().map_err(|_| ApiError::Internal("no offer was made".into()))?;
    let offered = made.offered(id, &offer.sha256(), now() + OFFER_LIFETIME);
    let offered = offered.map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok((offered, Some(offer)))
}

/// What a request had beside its session's cookie, and when it came.
#[derive(Clone)]
pub(super) struct Beside {
    pass: Option<Zeroizing<String>>,
    skipped: bool,
    /// By the clock of this controller, as the time of the bind is. The pass is judged as it was then,
    /// however long the request takes.
    arrived: OffsetDateTime,
    /// Whether the request was let in already ([`Self::let_in`]).
    is_let_in: bool,
}

/// Not the pass.
impl std::fmt::Debug for Beside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Beside")
            .field("arrived", &self.arrived)
            .finish_non_exhaustive()
    }
}

impl Beside {
    pub(super) fn new(cookies: &Cookies, headers: &HeaderMap, org: &Name) -> Self {
        Self {
            pass: cookies.pass_at(org),
            skipped: headers.contains_key(SKIPPED),
            arrived: now(),
            is_let_in: false,
        }
    }

    /// The same of a request that was let in, for whatever looks at its session again: it needs no pass any
    /// more, as another request may have bound the session meanwhile.
    pub(super) fn let_in(self) -> Self {
        Self {
            is_let_in: true,
            ..self
        }
    }

    /// Whether the session `stored`, at `key` with the `revision`, lets this request in: as it was read, or
    /// as it is once it is bound. `None`: it changed since it was read.
    ///
    /// A pass that is none, or of another session of this browser, is passed over until the session is
    /// bound. Then who has none is refused, and nobody pays for it: they have the session's own cookie. By
    /// no clock: only a request that was let in already goes on without one. `home`: that of a switch.
    pub(super) async fn admits(
        &self,
        state: &AppState,
        (org, key, id): (&Name, &Key, &SessionId),
        home: Option<&Name>,
        stored: StoredSession,
        revision: Option<u64>,
    ) -> Result<Option<(StoredSession, Option<u64>)>, ApiError> {
        let Some((browser, secret)) = stored.browser().and_then(|b| Some((b, b.pass_secret()?)))
        else {
            return Ok(Some((stored, revision)));
        };
        let pass = self.pass.as_ref();
        let has_one = pass.is_some_and(|p| PassSecret::new(&secret).is_pass(p, self.arrived));
        match browser.bound_time() {
            Some(_) if has_one || self.is_let_in => return Ok(Some((stored, revision))),
            Some(since) => {
                return Err(
                    match self.skipped || self.arrived < since + SETTLES_WITHIN {
                        // It is good for the choice of the error alone: anybody can send that header.
                        true => ApiError::SignInUnchecked,
                        false => ApiError::SessionEnded,
                    },
                );
            }
            None if !has_one => return Ok(Some((stored, revision))),
            None => {}
        }
        let bound = stored.bound(id, now());
        let (Some(bound), Some(read)) = (bound, revision) else {
            return Err(ApiError::Internal("a session cannot be bound".into()));
        };
        let Some(written) =
            replace(state, (key, read), &bound, home.map(|home| (org, home))).await?
        else {
            return Ok(None);
        };
        tracing::info!(session = id.id(), %org, "a session now needs its browser");
        Ok(Some((bound, Some(written))))
    }
}

/// Writes `session` over the one read at `key` with the `revision`: its new one. `None`: it changed since,
/// or is gone, and nothing is written.
///
/// A switch is one at the first and from the second organization of `switch`. It is told by the revision of its
/// record whether it was made before they agreed again ([`agreed_since`]), and this gives it a newer one: so
/// it is written only while it stands by what they say, or the write would bring back one that is over.
pub(crate) async fn replace(
    state: &AppState,
    (key, revision): (&Key, u64),
    session: &StoredSession,
    switch: Option<(&Name, &Name)>,
) -> Result<Option<u64>, ApiError> {
    let (key, value) = (key.clone(), encoded(session)?);
    let mut as_read = vec![as_it_was(key.clone(), Some(revision))];
    if let Some(switch) = switch {
        as_read.extend(still_agreed(state, switch, revision).await?);
    }
    let txn = Transaction::new(as_read, vec![Operation::Put { key, value }]);
    match state.seam.transact(txn).await {
        Ok(revision) => Ok(Some(revision)),
        Err(StoreError::ConditionFailed { .. }) => Ok(None),
        Err(e) => Err(unwritten(&e)),
    }
}

/// That what the two organizations of a switch say of each other is as it is now. Refused when the switch, of
/// the `revision`, is over by it.
async fn still_agreed(
    state: &AppState,
    (at, home): (&Name, &Name),
    revision: u64,
) -> Result<[Condition; 2], ApiError> {
    let keys = both(at, home)?;
    let set = ReadSet::new(keys.to_vec(), Vec::new())?;
    let read = state.seam.read_set(set, state.loads.by()).await;
    let mut values = read.map_err(|e| unwritten(&e))?.keys.into_iter();
    let (inbound_access, outbound_access) = (values.next().flatten(), values.next().flatten());
    match agreed_since(
        (at, inbound_access.as_ref()),
        (home, outbound_access.as_ref()),
    ) {
        Some(since) if since < revision => {}
        _ => return Err(ApiError::SessionEnded),
    }
    let [says_in, says_out] = keys;
    let was = |key, v: Option<Versioned>| as_it_was(key, v.map(|v| v.revision));
    Ok([was(says_in, inbound_access), was(says_out, outbound_access)])
}

/// Logged at most once every few seconds.
fn unwritten(why: &StoreError) -> ApiError {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if due(&LAST) {
        tracing::error!(error = %why, "a session's binding was not written");
    }
    ApiError::SignInUnchecked
}

/// One of a browser's two requests, of a session that its cookie proved.
#[derive(Clone)]
pub(crate) struct Asking(Arc<Asked>);

struct Asked {
    state: AppState,
    web: WebInterface,
    org: Name,
    sent: Sent,
    caller: Caller,
    /// `Some(None)`: the browser showed something else than a key.
    shown: Option<Option<Shown>>,
}

impl std::fmt::Debug for Asking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Asking")
    }
}

/// The gate for a browser's two requests, which it makes by itself: the session's cookie is all that says
/// whose they are, also of a session that is bound. `tokens` are those of the listener for browsers. Only a
/// cookie that is no session's counts against its address, as on every other route.
pub(super) async fn let_in(
    gate: &Gate,
    admitted: Admitted<'_>,
    (tokens, cookies): (&SignIn, Cookies),
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let web = tokens.web().ok_or(ApiError::Unauthenticated)?;
    if !web.is_api(req.headers()) {
        return Err(ApiError::OtherOrigin);
    }
    if admitted.place != Place::Here || admitted.check != KeyCheck::Current {
        drain_unknown(req.into_body());
        return Err(ApiError::SignInUnchecked);
    }
    let org = organization_in(req.uri().path()).ok_or(ApiError::Unauthenticated)?;
    let answers = req.extensions().get::<Answers>().cloned();
    let answered = async {
        let over = || Ok(Told::over(&org).into_response());
        let Some(session) = cookies.session_at(&org) else {
            return over();
        };
        let source = req.extensions().get::<Limited>().map(|l| l.source);
        let beside = Beside::new(&cookies, req.headers(), &org);
        let by = tokens.asked_from(source);
        // Its secret is enough here, as it is to end it.
        let sent = Sent::new(session, Some(beside), true, org.clone(), by);
        let presented = Credential::Session(sent.clone());
        let state = &gate.state;
        let caller = identify(state, &presented, KeyCheck::Current, admitted.in_check).await;
        let caller = match caller {
            Ok(caller) => caller,
            Err(e) if is_over(&e) => return over(),
            Err(e) => return Err(e),
        };
        let places = &state.places;
        let held = Arc::new(places.take(Listener::Browsers, &caller.principal)?);
        // Every other route finds this in its decision's read.
        let (who, on) = (gate.evaluator.who(&caller.principal), organization(&org));
        let loads = &state.loads;
        let read = loads.read(&state.seam, &who, &on, caller.checked_by(), false, None);
        if still_vouched(&caller, &read.await?).is_err() {
            return over();
        }
        let (mut head, body) = req.into_parts();
        // It has none.
        drain(body);
        head.extensions.insert(Asking(Arc::new(Asked {
            state: state.clone(),
            web: web.clone(),
            org: org.clone(),
            sent,
            caller,
            shown: cookies.shown(),
        })));
        let req = Request::from_parts(head, axum::body::Body::empty());
        let answer = places::holding(Some(held.clone()), next.run(req)).await;
        Ok(answers.unwrap_or_default().hold(answer, held))
    };
    let answered = tokio::time::timeout(ANSWERED_WITHIN, Box::pin(answered)).await;
    answered.unwrap_or(Err(ApiError::SignInUnchecked))
}

/// Whether a session refused so is no more, for its browser: it asks no more then.
fn is_over(why: &ApiError) -> bool {
    matches!(why, ApiError::Unauthenticated | ApiError::SessionEnded)
}

impl Asked {
    /// The session as it is now; `None`: it is no more.
    async fn again(&self) -> Result<Option<Caller>, ApiError> {
        match self.sent.check(&self.state).await {
            Ok(caller) => Ok(Some(caller)),
            Err(NotIn::Gone) => Ok(None),
            Err(NotIn::Why(e)) if is_over(&e) => Ok(None),
            Err(NotIn::Why(e)) => Err(e),
        }
    }

    /// A new pass and the challenge for the next one.
    fn pass(&self, secret: &[u8; 32]) -> Result<Told, ApiError> {
        let (secret, now) = (PassSecret::new(secret), now());
        Ok(Told::Pass {
            instructions: BrowserSession::Instructions(self.web.instructions(&self.org)),
            pass: pass_cookie(&self.org, &secret.pass(now))?,
            challenge: self.challenge(&secret, now)?,
        })
    }

    fn challenge(&self, secret: &PassSecret, now: OffsetDateTime) -> Result<HeaderValue, ApiError> {
        let (challenge, org) = (secret.challenge(now), &self.org);
        secret_header(format!("\"{challenge}\";id=\"{org}\""))
    }

    /// The answer to the offer: only one that is right, in its time and signed with the key that it shows
    /// changes anything.
    async fn register(&self) -> Result<Told, ApiError> {
        let over = || Ok(Told::over(&self.org));
        let mut caller = self.caller.clone();
        for _ in 0..TRIES {
            let (Some(open), Some(Stamp { key, revision })) = (&caller.session, &caller.checked)
            else {
                return over();
            };
            let Open { id, stored, .. } = &**open;
            let (Some(browser), Some(Some(shown))) = (stored.browser(), &self.shown) else {
                return over();
            };
            if now() >= browser.offer_until() || !shown.answers_offer(browser.offer_sha256()) {
                return over();
            }
            let Some(new) = shown.new_key() else {
                return over();
            };
            match (browser.key(), browser.pass_secret()) {
                // A browser repeats it when it got no answer.
                (Some(its), Some(secret)) if its == new => return self.pass(&secret),
                (Some(_), _) => return self.two_keys(&caller).await,
                _ => {}
            }
            let secret = torngat_pki::random::<32>().map(Zeroizing::new);
            let secret = secret.map_err(|e| ApiError::Internal(e.to_string()))?;
            let registered = stored.registered(id, &new, &secret);
            let (Some(registered), Some(revision)) = (registered, *revision) else {
                return Err(ApiError::Internal("a session cannot be registered".into()));
            };
            let switch = caller.guest().map(|switch| (&switch.at, &switch.home));
            match replace(&self.state, (key, revision), &registered, switch).await {
                Ok(Some(_)) => return self.pass(&secret),
                Ok(None) => {}
                Err(e) if is_over(&e) => return over(),
                Err(e) => return Err(e),
            }
            match self.again().await? {
                Some(now) => caller = now,
                None => return over(),
            }
        }
        Err(ApiError::SignInUnchecked)
    }

    /// Ends the session of `caller`: a browser that answers the offer has one key.
    async fn two_keys(&self, caller: &Caller) -> Result<Told, ApiError> {
        let current = Current::of(&self.state, caller).ok_or(ApiError::Unauthenticated)?;
        current.end("two keys").await?;
        let session = caller.session_id();
        tracing::warn!(session, org = %self.org,
            "a session was ended: two different browsers answered the offer of one sign-in");
        Ok(Told::over(&self.org))
    }

    fn refresh(&self) -> Result<Told, ApiError> {
        let over = || Ok(Told::over(&self.org));
        let browser = self.caller.session.as_ref();
        let browser = browser.and_then(|open| open.stored.browser());
        let its = browser.and_then(|b| Some((b.key()?, b.pass_secret()?)));
        let Some((key, secret)) = its else {
            return over();
        };
        let (of_session, now) = (PassSecret::new(&secret), now());
        match &self.shown {
            Some(Some(shown)) if shown.is_signed_by(&key) => {
                if of_session.is_challenge(shown.challenge(), now) {
                    return self.pass(&secret);
                }
            }
            Some(_) => return over(),
            None => {}
        }
        Ok(Told::Challenge(self.challenge(&of_session, now)?))
    }
}

/// What a browser is told that binds its session.
#[derive(Debug)]
pub(crate) enum Told {
    /// It has a pass.
    Pass {
        instructions: BrowserSession,
        pass: HeaderValue,
        challenge: HeaderValue,
    },
    /// It is to sign this one.
    Challenge(HeaderValue),
    Over(BrowserSession),
}

impl Told {
    /// No cookie is taken away: it may be that of a newer sign-in.
    fn over(org: &Name) -> Self {
        Self::Over(BrowserSession::Over {
            session_identifier: org.clone(),
            goes_on: false,
        })
    }
}

impl IntoResponse for Told {
    fn into_response(self) -> Response {
        let mut answer = match self {
            Self::Pass {
                instructions,
                pass,
                challenge,
            } => {
                let told = [(SET_COOKIE, pass), (CHALLENGE, challenge)];
                (told, Json(instructions)).into_response()
            }
            Self::Challenge(challenge) => {
                (StatusCode::FORBIDDEN, [(CHALLENGE, challenge)]).into_response()
            }
            Self::Over(over) => Json(over).into_response(),
        };
        let not_kept = HeaderValue::from_static("no-store");
        answer.headers_mut().insert(CACHE_CONTROL, not_kept);
        answer
    }
}

impl Answered for Told {
    const ANSWER: Answer = Show::<BrowserSession>::ANSWER;
    const FORM: Form = Show::<BrowserSession>::FORM;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Show::<BrowserSession>::SCHEMA;

    fn holds() -> &'static str {
        Show::<BrowserSession>::holds()
    }
}

/// `POST /v1/orgs/{org}/sessions/current:register`: a browser answers the offer of a sign-in with its key. In
/// a task of its own: whoever goes away does not keep a session that has two keys.
pub(crate) async fn register(Extension(by): Extension<Asking>) -> Result<Told, ApiError> {
    in_own_task(async move { by.0.register().await }).await
}

/// `POST /v1/orgs/{org}/sessions/current:refresh`: a browser asks for the next pass.
pub(crate) async fn refresh(Extension(by): Extension<Asking>) -> Result<Told, ApiError> {
    by.0.refresh()
}
