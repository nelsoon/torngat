//! The sign-in of an organization's emergency account (#557), with a passkey, and the account's session.
//! The use of a code, with which it gets that passkey, is in [`enrolment`]; the sign-in of a program
//! on the person's computer is in [`program`]. Their routes, the one that says which providers a page can
//! send somebody to ([`providers`]), and the exchange when it is handed a provider's code
//! ([`super::exchange::code`]), are the only ones that take a request of nobody known. The
//! checks of the passkey and what is stored of the account are `torngat-accounts`'; this reads, asks it, and writes.
//!
//! The organization's local users sign in and enrol by the same routes, each with `?account=user` ([`Of`]):
//! what differs for them, which account it is and their session above all, is in [`user`]. The emergency
//! account's requests read nothing of them.
//!
//! - What a stranger learns is one answer, whether there is no such organization, no account in it, one
//!   that waits for its recovery's code, or another passkey: `401`. A challenge is given for any name
//!   without a read, and names nothing but that name's hash.
//! - What a stranger costs is bounded before anything is read: only the pages of the sign-in ask, in a
//!   browser; the body is small and has its time; at most [`AT_ONCE`] such requests with their bodies are
//!   here at once, [`AT_ONCE_EACH`] from one address; and a `401` counts among the address's refusals, as
//!   any credential's. A challenge that is over, or that was not given here, costs no read of the store.
//! - A sign-in reads the organization's state, the account and its newest code in one view, and writes on
//!   the condition that all three are so still ([`Stranger::write`] says it of a user's): none passes a recovery. The passkey's challenge is used
//!   up before that write, so it is tried again only while both records of the account are as they were.
//! - The session is at one fixed key, so there is never more than one: a new one takes the place of the
//!   last. It is therefore in no count of the organization's sessions, and a full organization does not
//!   keep the account out.

use axum::extract::{Extension, Path};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use torngat_accounts::{Account, Asked, CodeRecord, Passkey, Passkeys, Refused, SignInAnswer, Use};
use torngat_api::Name;
use torngat_api::emergency::{
    AccountKind, ChallengePurpose, EmergencyChallenge, EmergencySignInRequest,
};
use torngat_api::session::WEB_CLIENT;
use torngat_api::tenancy::StateKey;
use torngat_iam::{
    StoredSession, emergency_account_path, emergency_code_path, emergency_session_path,
    emergency_use_path,
};
use torngat_pki::Holder;
use torngat_store::{Condition, Key, Operation, ReadSet, StoreError, Transaction};
use uuid::Uuid;

use super::bounds::ReadPlace;
use super::exchange::{self, NewSession, TRIES, as_it_was, encoded, organization, told_once};
use super::*;
use crate::answer::Show;
use crate::crud::{Params, invalid, retry_wait};
use crate::handlers::{body, now, query, store_key};
use crate::load::LOAD_WITHIN;
use crate::tenancy::empty::{refuse_frozen, refuse_in_use};
use crate::tenancy::{Body, read_state, resolved, state_key};
use crate::tokens::{SignIn, StrangerAsks};

pub(crate) mod enrolment;
pub(crate) mod program;
pub(crate) mod providers;
mod user;

/// Requests of strangers here at once in one program, and from one address. Chosen, not measured.
pub(crate) const AT_ONCE: usize = 32;
pub(crate) const AT_ONCE_EACH: usize = 4;

/// The longest body of a stranger: some times that of a passkey's answer. Chosen, not measured.
const MAX_BODY: usize = 16 << 10;

/// A request of nobody known, let in to its handler.
#[derive(Debug, Clone)]
pub(crate) struct Stranger {
    gate: Gate,
    by: SignIn,
    source: Option<Source>,
    /// Held until the request is over, and what it began in the store.
    _place: Arc<ReadPlace>,
}

/// The gate for a request of nobody known ([`Access::Stranger`], or the exchange without a token): no credential is looked at,
/// and each is taken off the request (its key by [`gate`]); but for a browser's own two requests, which
/// [`browser::let_in`] judges by their cookie. `401` where nobody can sign in so: on another
/// listener than the customers' for browsers (for a program that comes for its session: than theirs on the
/// network), without a web interface, and for an organization of the other side. The body is read before a
/// place is taken, so that a slow one holds none.
pub(super) async fn let_in(
    gate: &Gate,
    admitted: Admitted<'_>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    drop(tokens::take_token(req.headers_mut()));
    let cookies = take_cookies(req.headers_mut());
    read_params(req.uri(), gate.state.cluster)?;
    query::check(req.uri(), admitted.route.map_or(&[], |r| r.query))?;
    let path = admitted.route.map(|r| r.path);
    let from_a_page = path != Some(program::REDEEM);
    let its = match from_a_page {
        true => Listener::Browsers,
        false => Listener::Network,
    };
    let there = req.extensions().get::<Listener>() == Some(&its);
    // One whose name is written another way is of no side.
    let ours = organization_in(req.uri().path()).is_some_and(|org| {
        let side = Side::of_organization(org.as_str());
        gate.only.is_none_or(|only| only == side)
    });
    let tokens = gate.tokens.as_ref().filter(|_| there && ours);
    let tokens = tokens.ok_or(ApiError::Unauthenticated)?;
    if [Some(browser::REGISTER), Some(browser::REFRESH)].contains(&path) {
        return browser::let_in(gate, admitted, (tokens, cookies), req, next).await;
    }
    drop(cookies);
    let web = tokens.web().ok_or(ApiError::Unauthenticated)?;
    if from_a_page && !web.is_sign_in(req.headers()) {
        return Err(ApiError::OtherOrigin);
    }
    if admitted.place != Place::Here || admitted.check != KeyCheck::Current {
        return Err(ApiError::SignInUnchecked);
    }
    let source = req.extensions().get::<Limited>().map(|l| l.source);
    let by = tokens.asked_from(source);
    let asks = match path {
        Some(providers::PATH) => StrangerAsks::ForProviders,
        Some(program::REDEEM) => StrangerAsks::WithAProgramsCode,
        Some(routes::SESSIONS) => StrangerAsks::WithAProvidersCode,
        Some(path) if enrolment::PATHS.contains(&path) => StrangerAsks::WithACode,
        _ => StrangerAsks::ToSignIn,
    };
    let longest = match asks {
        StrangerAsks::WithAProvidersCode => exchange::code::MAX_BODY,
        _ => MAX_BODY,
    };
    let (mut head, body) = req.into_parts();
    let (body, late) = body_time::within(body, Some(body_time::SIGN_IN_BODY_TIME));
    let body = axum::body::to_bytes(body, longest).await;
    let body = body.map_err(|_| match late.is_late() {
        true => ApiError::BodyTooSlow,
        false => invalid("the body is too long, or was cut"),
    })?;
    let place = by.stranger(asks).ok_or(ApiError::SignInBusy)?;
    head.extensions.insert(Stranger {
        gate: gate.clone(),
        by,
        source,
        _place: Arc::new(place),
    });
    let answer = next.run(Request::from_parts(head, body.into())).await;
    if let (StatusCode::UNAUTHORIZED, Some(check)) = (answer.status(), admitted.in_check) {
        check.refused(Instant::now());
    }
    Ok(answer)
}

/// Whose account a request is for: the emergency account's, or a local user's of that organization.
#[derive(Debug, Clone)]
struct Of {
    org: Name,
    kind: AccountKind,
}

impl Of {
    /// What a challenge for it is bound to: a hash of the organization's name, of its own for each kind, so
    /// that an answer for one is none for the other. Not its uid, which whoever gets a challenge could read
    /// in it, and which one that is not there has not.
    fn bound(&self) -> Uuid {
        let of = match self.kind {
            AccountKind::Emergency => "torngat/challenge/v1",
            AccountKind::User => "torngat/challenge/user/v1",
        };
        let digest: [u8; 32] = Sha256::digest(format!("{of}\0{}", self.org)).into();
        let (half, _) = digest.split_at(16);
        Uuid::from_slice(half).unwrap_or_default()
    }

    /// The account, for the log.
    fn whose(&self) -> &'static str {
        match self.kind {
            AccountKind::Emergency => "the emergency account of an organization",
            AccountKind::User => "a local user",
        }
    }
}

/// The query of what a page or a program sends for an account.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct AccountQuery {
    #[serde(default)]
    account: AccountKind,
}

impl AccountQuery {
    fn of(q: Params<Self>, org: Name) -> Result<Of, ApiError> {
        let kind = query(q)?.account;
        Ok(Of { org, kind })
    }
}

#[derive(Debug, serde::Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct ChallengeQuery {
    #[serde(default)]
    account: AccountKind,
    #[serde(default)]
    purpose: ChallengePurpose,
    program: Option<String>,
}

/// `POST /v1/orgs/{org}/emergency:challenge`: a challenge for a passkey of the account. Nothing is read,
/// and nothing is kept of it.
pub(crate) async fn challenge(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    q: Params<ChallengeQuery>,
) -> Result<Show<EmergencyChallenge>, ApiError> {
    let ChallengeQuery {
        account: kind,
        purpose,
        program,
    } = query(q)?;
    let (passkeys, org) = (by.passkeys()?, Of { org, kind }.bound());
    let asked = match (purpose, program) {
        (ChallengePurpose::SignIn, None) => passkeys.begin_sign_in(org, now()),
        (ChallengePurpose::Enrolment, None) => passkeys.begin_proof(org, now()),
        (ChallengePurpose::Program, Some(hash)) => {
            let hash = bytes(&hash)?.try_into();
            let hash = hash.map_err(|_| invalid("program must be a SHA-256, in base64url"))?;
            passkeys.begin_program(org, hash, now())
        }
        _ => {
            return Err(invalid(
                "program is for the purpose program, which needs it",
            ));
        }
    };
    to_sign(asked.map_err(|e| not_made(&e))?)
}

fn not_made(why: &dyn std::fmt::Debug) -> ApiError {
    ApiError::Internal(format!("no challenge: {why:?}"))
}

/// The text at `path` of a challenge's options.
fn part(asked: &Asked, path: &str) -> Result<String, ApiError> {
    let text = asked.options["publicKey"].pointer(path);
    let text = text.and_then(|v| v.as_str()).map(str::to_owned);
    text.ok_or_else(|| not_made(&path))
}

/// The seconds a challenge can be answered in.
fn expires_in() -> u64 {
    torngat_accounts::LIFETIME.whole_seconds().unsigned_abs()
}

/// What a page is told of a challenge for a sign-in.
fn to_sign(asked: Asked) -> Result<Show<EmergencyChallenge>, ApiError> {
    Ok(Show(EmergencyChallenge {
        challenge: part(&asked, "/challenge")?,
        rp_id: part(&asked, "/rpId")?,
        sealed: asked.sealed,
        expires_in: expires_in(),
    }))
}

fn text(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The bytes of a part of an answer.
fn bytes(text: &str) -> Result<Vec<u8>, ApiError> {
    let read = URL_SAFE_NO_PAD.decode(text);
    read.map_err(|_| invalid("a part of the request is not base64url text"))
}

/// The answer to a sign-in's challenge.
fn answered(asked: &EmergencySignInRequest) -> Result<SignInAnswer, ApiError> {
    Ok(SignInAnswer {
        credential_id: bytes(&asked.credential_id)?,
        client_data_json: bytes(&asked.client_data_json)?,
        authenticator_data: bytes(&asked.authenticator_data)?,
        signature: bytes(&asked.signature)?,
        user_handle: bytes(&asked.user_handle)?,
    })
}

/// `POST /v1/orgs/{org}/emergency:signIn`: a session for whoever answered with a passkey of the
/// account, in the browser's cookie.
pub(crate) async fn login(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    q: Params<AccountQuery>,
    asked: Body<EmergencySignInRequest>,
) -> Result<NewSession, ApiError> {
    let of = AccountQuery::of(q, org)?;
    let asked = body(asked)?;
    let answer = answered(&asked)?;
    // In a task of its own: whoever goes away once their challenge is used up does not stop the write.
    let made = tokio::spawn(async move { by.login(&of, &asked.sealed, &answer).await });
    made.await
        .map_err(|e| ApiError::Internal(format!("a sign-in stopped: {e}")))?
}

/// What is stored of an account of an organization, in one view.
pub(crate) struct Found {
    /// Of the organization's state, the account and its code, in this order.
    stamps: [Stamp; 3],
    /// The organization, if it is there.
    state: Option<StateKey>,
    /// What is that organization's.
    pub(crate) account: torngat_accounts::Found,
    /// If it is that organization's and can be read.
    pub(crate) code: Option<CodeRecord>,
    /// Of a local user's account, whose it is. `None`: it is the emergency account.
    user: Option<user::Record>,
}

impl Found {
    /// Whether the account and its code are those of `before`, of the same organization.
    fn is_as(&self, before: &Self) -> bool {
        self.owner() == before.owner() && self.records().eq(before.records())
    }

    /// What was read of the account: it, its code, and the user whose it is.
    fn records(&self) -> impl Iterator<Item = &Stamp> {
        let user = self.user.iter().map(|u| &u.stamp);
        self.stamps[1..].iter().chain(user)
    }

    /// [`Found::as_read`], and that its organization's state is as it was read.
    fn all_as_read(&self) -> Vec<Condition> {
        conditions(self.stamps[..1].iter().chain(self.records()))
    }

    /// The writes of the account as it is `after` it was `used`. The uses of a user's are not kept.
    fn recording(
        &self,
        org: &Name,
        after: &Account,
        used: &Use,
    ) -> Result<Vec<Operation>, ApiError> {
        match &self.user {
            None => recording(org, after, used),
            Some(user) => Ok(vec![user::account(org, user.uid, after)?]),
        }
    }

    /// The condition that its newest code is the one that was read.
    pub(crate) fn code_as_read(&self) -> Condition {
        let [_, _, code] = &self.stamps;
        as_it_was(code.key.clone(), code.revision)
    }

    /// The conditions of a write that the account and its code are as they were read, and the user whose it
    /// is. Its organization's state is not among them.
    pub(crate) fn as_read(&self) -> Vec<Condition> {
        conditions(self.records())
    }

    /// The uid of the organization.
    pub(crate) fn owner(&self) -> Option<Uuid> {
        self.state.map(|s| s.uid)
    }

    /// The uid of the user whose account it is, if it is one's.
    fn whose(&self) -> Option<Uuid> {
        self.user.as_ref().map(|u| u.uid)
    }

    pub(crate) fn account(&self) -> Option<&Account> {
        match &self.account {
            torngat_accounts::Found::Account(account) => Some(account),
            _ => None,
        }
    }
}

/// Reads the emergency account of `org`.
pub(crate) async fn read(state: &AppState, org: &Name) -> Result<Found, ApiError> {
    let ((account_in, account), (code_in, code)) =
        (emergency_account_path(org), emergency_code_path(org));
    let at = [store_key(account_in, &account)?, store_key(code_in, &code)?];
    read_at(state, org, at, None).await
}

/// Reads an account of `org` and its code, which are at these places; that of a local user (`user`) with
/// their record.
async fn read_at(
    state: &AppState,
    org: &Name,
    [account, code]: [Key; 2],
    user: Option<(Uuid, Key)>,
) -> Result<Found, ApiError> {
    let of = organization(org);
    let keys = [state_key(&of)?, account, code];
    let mut all = keys.to_vec();
    all.extend(user.iter().map(|(_, key)| key.clone()));
    let set = ReadSet::new(all, Vec::new())?;
    let until = tokio::time::Instant::now() + LOAD_WITHIN;
    let read = state.seam.read_set(set, until).await;
    let mut values = read.map_err(|e| unread(org, &e))?.keys.into_iter();
    let mut found = [None, None, None];
    let stamps = std::array::from_fn(|n| {
        found[n] = values.next().flatten();
        let revision = found[n].as_ref().map(|v| v.revision);
        let key = keys[n].clone();
        Stamp { key, revision }
    });
    let [state, account, code] = found;
    let state = state.map(|v| read_state(&of, &v)).transpose();
    let state = state.map_err(|_| unread(org, &"its state cannot be read"))?;
    let state = state.filter(|s| !matches!(s.state, Life::Gone(_)));
    let uid = state.map_or(Uuid::nil(), |s| s.uid);
    let account = account.filter(|_| state.is_some());
    let account = account.as_ref().map(|v| &v.value[..]);
    let user = user.map(|(whose, key)| {
        let stored = values.next().flatten();
        user::Record::read((org, uid), whose, key, stored.as_ref())
    });
    let (account, code) = match &user {
        None => (
            torngat_accounts::Found::decode(uid, account),
            code.and_then(|v| CodeRecord::decode(uid, &v.value)),
        ),
        Some(u) if u.active.is_some() => (
            torngat_accounts::Found::decode_of(uid, u.uid, account),
            code.and_then(|v| CodeRecord::decode_of(uid, u.uid, &v.value)),
        ),
        // Who may not sign in has neither here, so that it is told as an account that is not there.
        Some(_) => (torngat_accounts::Found::Nothing, None),
    };
    Ok(Found {
        stamps,
        state,
        account,
        code,
        user,
    })
}

/// An answer that held: with a passkey of the account as it was `found`.
struct Shown {
    found: Found,
    /// The account once that is written, and its record.
    after: Account,
    used: Use,
    at: time::OffsetDateTime,
}

/// The check of an answer: of a sign-in, or of a proof.
type Check = fn(
    &Passkeys,
    Uuid,
    &str,
    &SignInAnswer,
    Uuid,
    &[Passkey],
    time::OffsetDateTime,
) -> Result<Passkey, Refused>;

/// The account after an answer that held: of a sign-in, or of a proof.
type After = fn(&Account, Passkey, time::OffsetDateTime) -> Result<(Account, Use), Refused>;

/// What must be so of an organization that is there, for a write to an account of it.
#[derive(Clone, Copy)]
enum Needs {
    Nothing,
    NotFrozen,
    Empty,
}

impl Stranger {
    pub(super) fn gate(&self) -> &Gate {
        &self.gate
    }

    pub(super) fn tokens(&self) -> &SignIn {
        &self.by
    }

    pub(super) fn source(&self) -> Option<Source> {
        self.source
    }

    fn passkeys(&self) -> Result<&Passkeys, ApiError> {
        let web = self.by.web().ok_or(ApiError::Unauthenticated)?;
        Ok(web.passkeys())
    }

    /// What is stored of the account that a request is for; of a user's, the one with the uid `whose`.
    async fn found(&self, of: &Of, whose: Uuid) -> Result<Found, ApiError> {
        match of.kind {
            AccountKind::Emergency => read(&self.gate.state, &of.org).await,
            AccountKind::User => user::read(&self.gate.state, &of.org, whose).await,
        }
    }

    /// The answer to a challenge given for `of`, by `check`. Nothing is written but that a counter went back.
    async fn shown(
        &self,
        of: &Of,
        sealed: &str,
        answer: &SignInAnswer,
        (check, after): (Check, After),
    ) -> Result<Shown, ApiError> {
        let (bound, passkeys) = (of.bound(), self.passkeys()?);
        let asked = passkeys.is_asked(bound, sealed, now());
        asked.map_err(|why| self.refused(of, why))?;
        // The device keeps the uid of its account and gives it back.
        let whose = Uuid::from_slice(&answer.user_handle).unwrap_or_default();
        let found = self.found(of, whose).await?;
        let at = now();
        // The same work, and the same refusals, where there is nobody.
        let account = found.account();
        let uid = account.map_or(Uuid::nil(), Account::uid);
        let has = account.and_then(|a| a.passkeys(found.code.as_ref()).ok());
        let has = has.unwrap_or_default();
        let passkey = match check(passkeys, bound, sealed, answer, uid, &has, at) {
            Ok(passkey) => passkey,
            Err(why) => {
                let refused = self.refused(of, why);
                if why == Refused::CounterBack {
                    self.counter_back(of, &found, &answer.credential_id).await?;
                }
                return Err(refused);
            }
        };
        let after = account.and_then(|a| after(a, passkey, at).ok());
        let (after, used) = after.ok_or(ApiError::Unauthenticated)?;
        Ok(Shown {
            found,
            after,
            used,
            at,
        })
    }

    async fn login(
        &self,
        of: &Of,
        sealed: &str,
        answer: &SignInAnswer,
    ) -> Result<NewSession, ApiError> {
        let how: (Check, After) = (Passkeys::finish_sign_in, Account::signed_in);
        let shown = self.shown(of, sealed, answer, how).await?;
        self.session(of, shown, WEB_CLIENT).await
    }

    /// The account's session for `client`, in one write with what is `shown`: the emergency account's in the
    /// place of the one before.
    async fn session(&self, of: &Of, shown: Shown, client: &str) -> Result<NewSession, ApiError> {
        if shown.found.user.is_some() {
            return self.user_s_session(&of.org, shown, client).await;
        }
        let org = &of.org;
        let Shown {
            found,
            after,
            used,
            at,
        } = shown;
        let owner = found.owner().ok_or(ApiError::Unauthenticated)?;
        let code = after.opened_by(found.code.as_ref());
        let code = code.map_err(|_| ApiError::Unauthenticated)?;
        let named = Name::new(client).map_err(|e| ApiError::Internal(e.to_string()))?;
        let made = StoredSession::make_emergency(org, owner, after.uid(), code, named, at);
        let (token, session) = made.map_err(|e| ApiError::Internal(e.to_string()))?;
        let (session, offer) = browser::offered(session, token.id())?;
        let value = encoded(&session)?;
        let mut writes = recording(org, &after, &used)?;
        let key = session_key(org)?;
        writes.push(Operation::Put { key, value });
        self.write(of, found, writes, None).await?;
        let id = token.id().id();
        tracing::warn!(%org, session = id, client, source = ?self.source,
            "the emergency account of an organization signed in");
        let person = session.person().ok_or(ApiError::Unauthenticated)?;
        let told = (token.id().id(), token.encode());
        told_once(Principal::User(person), org, told, &session, offer)
    }

    /// Writes `writes` over what was `found`, in an organization that is as `needs` says, if at all. The
    /// challenge that led here is used up, so it is tried again while only the organization's state
    /// differs, which whoever changes what is in the organization writes.
    ///
    /// A local user's rests on their record, which every act on them writes, and on that state only if it
    /// `needs` something of the organization: so a passkey that is shown and a change by anybody else do not
    /// hold each other up.
    async fn write(
        &self,
        of: &Of,
        mut found: Found,
        writes: Vec<Operation>,
        needs: Option<Needs>,
    ) -> Result<(), ApiError> {
        let but_state = found.user.is_some() && needs.is_none();
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
                let again = self.found(of, found.whose().unwrap_or_default()).await?;
                if !again.is_as(&found) {
                    return Err(ask_again());
                }
                if let Some(needs) = needs {
                    self.is_fit(&of.org, &again, needs).await?;
                }
                found = again;
            }
            let as_read = match but_state {
                true => found.as_read(),
                false => found.all_as_read(),
            };
            if commit(&self.gate.state, as_read, writes.clone()).await? {
                return Ok(());
            }
        }
        Err(ApiError::SignInBusy)
    }

    /// Refuses an organization that is not there, or not as `needs` says, as it was `found`.
    async fn is_fit(&self, org: &Name, found: &Found, needs: Needs) -> Result<(), ApiError> {
        let of = organization(org);
        resolved(&of, found.state)?;
        if matches!(needs, Needs::Empty) {
            refuse_in_use(&self.gate.state, org).await?;
        }
        if !matches!(needs, Needs::Nothing) {
            refuse_frozen(&self.gate.state, &of).await?;
        }
        Ok(())
    }

    /// What is told of an answer that did not hold. That its challenge is over says nothing of the account:
    /// every one ends so.
    fn refused(&self, of: &Of, why: Refused) -> ApiError {
        match why {
            Refused::AskAgain => ask_again(),
            why => self.unknown(of, why),
        }
    }

    /// The one answer to everything that says nothing of why.
    fn unknown(&self, of: &Of, why: Refused) -> ApiError {
        let (org, source, whose) = (&of.org, self.source, of.whose());
        tracing::info!(%org, ?source, ?why, "a request for {whose} was refused");
        ApiError::Unauthenticated
    }

    /// Logs `what` was done with the emergency account, which stands out, or with that of the user `whose`.
    fn log(&self, org: &Name, whose: Option<Uuid>, what: &str) {
        let source = self.source;
        match whose {
            None => tracing::warn!(%org, ?source, "{what}"),
            Some(user) => tracing::info!(%org, %user, ?source, "{what}"),
        }
    }

    /// Records that a passkey's counter went back, which a copy of it does. The passkey stays: it could
    /// be the last. Once: when the account changed meanwhile, what changed it is the newer word.
    async fn counter_back(&self, of: &Of, found: &Found, id: &[u8]) -> Result<(), ApiError> {
        let account = found.account();
        if let Some((after, used)) = account.and_then(|a| a.counter_back(id, now())) {
            let (org, user, whose) = (&of.org, found.whose(), of.whose());
            tracing::warn!(%org, ?user, source = ?self.source, "the counter of a passkey of {whose} went \
                back: there may be a copy of it");
            let writes = found.recording(org, &after, &used)?;
            commit(&self.gate.state, found.as_read(), writes).await?;
        }
        Ok(())
    }
}

/// `account` as it was `found`, without its passkey `name`: what to write on what conditions, and how many
/// are left. Its session goes too: it could be of that passkey.
pub(crate) fn removal(
    org: &Name,
    found: &Found,
    name: &str,
) -> Result<(Vec<Condition>, Vec<Operation>, usize), ApiError> {
    let none = || ApiError::NotFound(format!("orgs/{org}/emergency: the passkey"));
    let account = found.account().ok_or_else(none)?;
    let (after, used) = account.removed(name, now()).map_err(|why| match why {
        Refused::Last => ApiError::WouldLockOut(
            "it is the last passkey of the emergency account, which would open for nobody: enrol \
             another first"
                .into(),
        ),
        _ => none(),
    })?;
    let mut writes = recording(org, &after, &used)?;
    writes.push(Operation::Delete {
        key: session_key(org)?,
    });
    Ok((found.all_as_read(), writes, after.labels().count()))
}

/// The writes of the emergency account as it is `after` it was `used`.
fn recording(org: &Name, after: &Account, used: &Use) -> Result<Vec<Operation>, ApiError> {
    let long = |e: Refused| ApiError::Internal(format!("an account is not written: {e:?}"));
    let (of, place) = used.place();
    let (use_in, use_at) = emergency_use_path(org, (of, &place));
    let (account_in, account_at) = emergency_account_path(org);
    Ok(vec![
        Operation::Put {
            key: store_key(account_in, &account_at)?,
            value: after.encode().map_err(long)?,
        },
        Operation::Put {
            key: store_key(use_in, &use_at)?,
            value: used.encode().map_err(long)?,
        },
    ])
}

/// A new challenge helps: this one is over, or of a program that has been started again.
fn ask_again() -> ApiError {
    ApiError::FailedPrecondition("this challenge is over: ask for another".into())
}

/// Nothing was told of the account of `org`. Logged at most once every few seconds.
fn unread(org: &Name, why: &dyn std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if due(&LAST) {
        tracing::error!(%org, error = %why, "an account to sign in with was not read: refused for now");
    }
    ApiError::SignInUnchecked
}

/// Where the session of the emergency account of `org` is, whatever its id.
pub(crate) fn session_key(org: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = emergency_session_path(org);
    store_key(keyspace, &path)
}

/// Whether the session `id` is that of the emergency account of `org`.
pub(super) fn is_its(id: &torngat_pki::SessionId, org: &Name) -> bool {
    *id.holder() == Holder::emergency(org)
}

/// Removes the session at `key`, while it is of the `revision`. `false`: it is not, and nothing is written.
pub(super) async fn end(state: &AppState, key: &Key, revision: u64) -> Result<bool, ApiError> {
    let record = Stamp {
        key: key.clone(),
        revision: Some(revision),
    };
    let gone = vec![Operation::Delete { key: key.clone() }];
    commit(state, conditions([&record]), gone).await
}

/// That each of `read` is as it was.
fn conditions<'a>(read: impl IntoIterator<Item = &'a Stamp>) -> Vec<Condition> {
    let read = read.into_iter();
    read.map(|s| as_it_was(s.key.clone(), s.revision)).collect()
}

/// The one write here but that of a local user's session: `writes`, while all is `as_read`. `false`:
/// something is not, and nothing is written.
async fn commit(
    state: &AppState,
    as_read: Vec<Condition>,
    writes: Vec<Operation>,
) -> Result<bool, ApiError> {
    let txn = Transaction::new(as_read, writes);
    match state.seam.transact(txn).await {
        Ok(_) => Ok(true),
        Err(StoreError::ConditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
