//! The sign-in of an organization's emergency account (#557), with a passkey: the two routes that take
//! a request of nobody known, and the account's session. The checks of the passkey and what is stored of
//! the account are `torngat-accounts`'; this reads, asks it, and writes.
//!
//! - What a stranger learns is one answer, whether there is no such organization, no account in it, one
//!   that waits for its recovery's code, or another passkey: `401`. A challenge is given for any name
//!   without a read, and names nothing but that name's hash.
//! - What a stranger costs is bounded before anything is read: only the pages of the sign-in ask, in a
//!   browser; the body is small and has its time; at most [`AT_ONCE`] such requests with their bodies are
//!   here at once, [`AT_ONCE_EACH`] from one address; and a `401` counts among the address's refusals, as
//!   any credential's. A challenge that is over, or that was not given here, costs no read of the store.
//! - A sign-in reads the organization's state, the account and its newest code in one view, and writes on
//!   the condition that all three are so still: none passes a recovery. The passkey's challenge is used
//!   up before that write, so it is tried again only while both records of the account are as they were.
//! - The session is at one fixed key, so there is never more than one: a new one takes the place of the
//!   last. It is therefore in no count of the organization's sessions, and a full organization does not
//!   keep the account out.

use axum::extract::{Extension, Path};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use torngat_accounts::{Account, Asked, CodeRecord, Passkeys, Refused, SignInAnswer, Use};
use torngat_api::Name;
use torngat_api::emergency::{EmergencyChallenge, EmergencySignInRequest};
use torngat_api::session::WEB_CLIENT;
use torngat_iam::{
    StoredSession, emergency_account_path, emergency_code_path, emergency_session_path,
    emergency_use_path,
};
use torngat_pki::Holder;
use torngat_store::{Key, Operation, ReadSet, StoreError, Transaction};
use uuid::Uuid;

use super::bounds::ReadPlace;
use super::exchange::{NewSession, TRIES, as_it_was, organization, told_once};
use super::*;
use crate::answer::Show;
use crate::crud::{invalid, retry_wait};
use crate::handlers::{body, now, store_key};
use crate::load::LOAD_WITHIN;
use crate::tenancy::{Body, read_state, state_key};
use crate::tokens::SignIn;

/// Requests of strangers here at once in one program, and from one address. Chosen, not measured.
pub(crate) const AT_ONCE: usize = 32;
pub(crate) const AT_ONCE_EACH: usize = 4;

/// The longest body of a stranger: some times that of a passkey's answer. Chosen, not measured.
const MAX_BODY: usize = 16 << 10;

/// A request of nobody known, let in to its handler.
#[derive(Debug, Clone)]
pub(crate) struct Stranger {
    state: AppState,
    by: SignIn,
    source: Option<Source>,
    /// Held until the request is over, and what it began in the store.
    _place: Arc<ReadPlace>,
}

/// The gate for a route that takes nobody known ([`Access::Stranger`]): no credential is looked at,
/// and each is taken off the request (its key by [`gate`]). `401` where nobody can sign in so: on another
/// listener than the customers' on the network, without a web interface, and for an organization of the
/// other side. The body is read before a place is taken, so that a slow one holds none.
pub(super) async fn let_in(
    gate: &Gate,
    admitted: Admitted<'_>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    drop(tokens::take_token(req.headers_mut()));
    drop(take_cookies(req.headers_mut()));
    read_params(req.uri(), gate.state.cluster)?;
    query::check(req.uri(), admitted.route.map_or(&[], |r| r.query))?;
    let network = req.extensions().get::<Listener>() == Some(&Listener::Network);
    // One whose name is written another way is of no side.
    let ours = organization_in(req.uri().path()).is_some_and(|org| {
        let side = Side::of_organization(org.as_str());
        gate.only.is_none_or(|only| only == side)
    });
    let tokens = gate.tokens.as_ref().filter(|_| network && ours);
    let tokens = tokens.ok_or(ApiError::Unauthenticated)?;
    let web = tokens.web().ok_or(ApiError::Unauthenticated)?;
    if !web.is_sign_in(req.headers()) {
        return Err(ApiError::OtherOrigin);
    }
    if admitted.place != Place::Here || admitted.check != KeyCheck::Current {
        return Err(ApiError::SignInUnchecked);
    }
    let source = req.extensions().get::<Limited>().map(|l| l.source);
    let by = tokens.asked_from(source);
    let (mut head, body) = req.into_parts();
    let (body, late) = body_time::within(body, Some(body_time::SIGN_IN_BODY_TIME));
    let body = axum::body::to_bytes(body, MAX_BODY).await;
    let body = body.map_err(|_| match late.is_late() {
        true => ApiError::BodyTooSlow,
        false => invalid("the body is too long, or was cut"),
    })?;
    let place = by.stranger().ok_or(ApiError::SignInBusy)?;
    head.extensions.insert(Stranger {
        state: gate.state.clone(),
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

/// What a challenge for the organization `org` is bound to: a hash of its name. Not its uid, which
/// whoever gets a challenge could read in it, and which one that is not there has not.
fn bound_to(org: &Name) -> Uuid {
    let digest: [u8; 32] = Sha256::digest(format!("torngat/challenge/v1\0{org}")).into();
    let (half, _) = digest.split_at(16);
    Uuid::from_slice(half).unwrap_or_default()
}

/// `POST /v1/orgs/{org}/emergency:challenge`: a challenge for a sign-in there. Nothing is read, and
/// nothing is kept of it.
pub(crate) async fn challenge(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
) -> Result<Show<EmergencyChallenge>, ApiError> {
    let asked = by.passkeys()?.begin_sign_in(bound_to(&org), now());
    let not_made = |e: &dyn std::fmt::Debug| ApiError::Internal(format!("no challenge: {e:?}"));
    let Asked { options, sealed } = asked.map_err(|e| not_made(&e))?;
    let part = |name: &str| {
        let text = options["publicKey"][name].as_str().map(str::to_owned);
        text.ok_or_else(|| not_made(&name))
    };
    Ok(Show(EmergencyChallenge {
        challenge: part("challenge")?,
        rp_id: part("rpId")?,
        sealed,
        expires_in: torngat_accounts::LIFETIME.whole_seconds().unsigned_abs(),
    }))
}

/// `POST /v1/orgs/{org}/emergency:signIn`: a session for whoever answered with a passkey of the
/// account, in the browser's cookie.
pub(crate) async fn login(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    asked: Body<EmergencySignInRequest>,
) -> Result<NewSession, ApiError> {
    let asked = body(asked)?;
    let bytes = |text: &str| {
        let read = URL_SAFE_NO_PAD.decode(text);
        read.map_err(|_| invalid("a part of the answer is not base64url text"))
    };
    let answer = SignInAnswer {
        credential_id: bytes(&asked.credential_id)?,
        client_data_json: bytes(&asked.client_data_json)?,
        authenticator_data: bytes(&asked.authenticator_data)?,
        signature: bytes(&asked.signature)?,
        user_handle: bytes(&asked.user_handle)?,
    };
    // In a task of its own: whoever goes away once their challenge is used up does not stop the write.
    let made = tokio::spawn(async move { by.login(&org, &asked.sealed, &answer).await });
    made.await
        .map_err(|e| ApiError::Internal(format!("a sign-in stopped: {e}")))?
}

/// What one try read, in one view.
struct Found {
    /// Of the organization's state, the account and its code, in this order.
    stamps: [Stamp; 3],
    /// The uid of the organization, if it is there.
    owner: Option<Uuid>,
    /// Each if it is of that organization and can be read.
    account: Option<Account>,
    code: Option<CodeRecord>,
}

impl Found {
    /// Whether the account and its code are those of `before`, of the same organization.
    fn is_as(&self, before: &Self) -> bool {
        self.owner == before.owner && self.stamps[1..] == before.stamps[1..]
    }
}

impl Stranger {
    fn passkeys(&self) -> Result<&Passkeys, ApiError> {
        let web = self.by.web().ok_or(ApiError::Unauthenticated)?;
        Ok(web.passkeys())
    }

    async fn read(&self, org: &Name) -> Result<Found, ApiError> {
        let of = organization(org);
        let ((account_in, account), (code_in, code)) =
            (emergency_account_path(org), emergency_code_path(org));
        let keys = [
            state_key(&of)?,
            store_key(account_in, &account)?,
            store_key(code_in, &code)?,
        ];
        let set = ReadSet::new(keys.to_vec(), Vec::new())?;
        let until = tokio::time::Instant::now() + LOAD_WITHIN;
        let read = self.state.seam.read_set(set, until).await;
        let mut values = read.map_err(|e| unread(org, &e))?.keys.into_iter();
        let mut found = [None, None, None];
        let stamps = std::array::from_fn(|n| {
            found[n] = values.next().flatten();
            let revision = found[n].as_ref().map(|v| v.revision);
            let key = keys[n].clone();
            Stamp { key, revision }
        });
        let [state, account, code] = found;
        let owner = state.map(|v| read_state(&of, &v)).transpose();
        let owner = owner.map_err(|_| unread(org, &"its state cannot be read"))?;
        let owner = owner.filter(|s| !matches!(s.state, Life::Gone(_)));
        let owner = owner.map(|s| s.uid);
        let of_owner = owner.zip(account);
        Ok(Found {
            stamps,
            owner,
            account: of_owner.and_then(|(uid, v)| Account::decode(uid, &v.value)),
            code: (owner.zip(code)).and_then(|(uid, v)| CodeRecord::decode(uid, &v.value)),
        })
    }

    async fn login(
        &self,
        org: &Name,
        sealed: &str,
        answer: &SignInAnswer,
    ) -> Result<NewSession, ApiError> {
        let (bound, passkeys) = (bound_to(org), self.passkeys()?);
        let asked = passkeys.is_asked(bound, sealed, now());
        asked.map_err(|why| self.refused(org, why))?;
        let mut found = self.read(org).await?;
        let at = now();
        // The same work, and the same refusals, where there is nobody.
        let account = found.account.as_ref();
        let uid = account.map_or(Uuid::nil(), Account::uid);
        let has = account.and_then(|a| a.passkeys(found.code.as_ref()).ok());
        let has = has.unwrap_or_default();
        let passkey = match passkeys.finish_sign_in(bound, sealed, answer, uid, &has, at) {
            Ok(passkey) => passkey,
            Err(why) => {
                let refused = self.refused(org, why);
                if why == Refused::CounterBack {
                    self.counter_back(org, &found, &answer.credential_id)
                        .await?;
                }
                return Err(refused);
            }
        };
        let (Some(owner), Some(account)) = (found.owner, account) else {
            return Err(ApiError::Unauthenticated);
        };
        let nobody = |_: Refused| ApiError::Unauthenticated;
        let code = account.opened_by(found.code.as_ref()).map_err(nobody)?;
        let (after, used) = account.signed_in(passkey, at).map_err(nobody)?;
        let web = Name::new(WEB_CLIENT).map_err(|e| ApiError::Internal(e.to_string()))?;
        let made = StoredSession::make_emergency(org, owner, uid, code, web, at);
        let (token, session) = made.map_err(|e| ApiError::Internal(e.to_string()))?;
        let value = session.encode()?;
        let value = value.ok_or_else(|| ApiError::Internal("a session is too long".into()))?;
        let mut writes = recording(org, &after, &used)?;
        let key = session_key(org)?;
        writes.push(Operation::Put { key, value });

        for tried in 0..TRIES {
            if tried > 0 {
                // Whoever changes what is in the organization writes its state: only that may differ.
                retry_wait(tried).await;
                let again = self.read(org).await?;
                if !again.is_as(&found) {
                    return Err(ask_again());
                }
                found = again;
            }
            if commit(&self.state, &found.stamps, writes.clone()).await? {
                let id = token.id().id();
                tracing::warn!(%org, session = id, source = ?self.source,
                    "the emergency account of an organization signed in");
                let person = session.person().ok_or(ApiError::Unauthenticated)?;
                return told_once(Principal::User(person), org, &token, &session);
            }
        }
        Err(ApiError::SignInBusy)
    }

    /// What is told of an answer that did not hold. That its challenge is over says nothing of the account:
    /// every one ends so.
    fn refused(&self, org: &Name, why: Refused) -> ApiError {
        if why == Refused::AskAgain {
            return ask_again();
        }
        let source = self.source;
        tracing::info!(%org, ?source, ?why, "a sign-in of an emergency account was refused");
        ApiError::Unauthenticated
    }

    /// Records that a passkey's counter went back, which a copy of it does. The passkey stays: it could
    /// be the last. Once: when the account changed meanwhile, what changed it is the newer word.
    async fn counter_back(&self, org: &Name, found: &Found, id: &[u8]) -> Result<(), ApiError> {
        let account = found.account.as_ref();
        if let Some((after, used)) = account.and_then(|a| a.counter_back(id, now())) {
            tracing::warn!(%org, source = ?self.source, "the counter of a passkey of an emergency \
                account went back: there may be a copy of it");
            let writes = recording(org, &after, &used)?;
            commit(&self.state, &found.stamps, writes).await?;
        }
        Ok(())
    }
}

/// The writes of the account as it is `after` it was `used`.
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
    ApiError::FailedPrecondition("this challenge is over: ask for another and sign in again".into())
}

/// Nothing was told of the account of `org`. Logged at most once every few seconds.
fn unread(org: &Name, why: &dyn std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if due(&LAST) {
        tracing::error!(%org, error = %why, "an emergency account was not read: refused for now");
    }
    ApiError::SignInUnchecked
}

/// Where the session of the emergency account of `org` is, whatever its id.
pub(super) fn session_key(org: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = emergency_session_path(org);
    store_key(keyspace, &path)
}

/// Whether the session `id` is that of the emergency account of `org`.
pub(super) fn is_its(id: &torngat_pki::SessionId, org: &Name) -> bool {
    *id.holder() == Holder::emergency(org)
}

/// Removes the session that is as in `record`. One that another took the place of, or that is gone, is
/// ended already.
pub(super) async fn end(state: &AppState, record: &Stamp) -> Result<(), ApiError> {
    let key = record.key.clone();
    let gone = vec![Operation::Delete { key }];
    commit(state, std::slice::from_ref(record), gone).await?;
    Ok(())
}

/// The one write here: `writes`, while each of `read` is as it was. `false`: one is not, and nothing is
/// written.
async fn commit(
    state: &AppState,
    read: &[Stamp],
    writes: Vec<Operation>,
) -> Result<bool, ApiError> {
    let as_read = read.iter().map(|s| as_it_was(s.key.clone(), s.revision));
    let txn = Transaction::new(as_read.collect(), writes);
    match state.seam.transact(txn).await {
        Ok(_) => Ok(true),
        Err(StoreError::ConditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
