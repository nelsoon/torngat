//! A provider's token as the credential of one request, the exchange for a session (#557, #558):
//! whose providers are asked, the checks of `torngat_oidc` against the one that vouches for it, and
//! who the person is.
//!
//! The organization that the path names says whose providers count, so a person is somebody in that
//! organization alone. Its providers are read once a second at most, and at most [`READS`] such reads
//! run at once, 4 of them for one address ([`SignIn::providers_of`]): a token that nobody signed names any organization and
//! costs no more. What was found then only refuses, or is checked again: the exchange's own read
//! finds the provider's record as it is, and when it is another one by then, the token is checked
//! again against the record of that moment ([`Presented::check`]).
//!
//! Nothing of a token is logged before its signature held, and after it only the provider's path and
//! the reason. The customers' program gives the API the keys it checks tokens with, for its
//! listener on the network alone ([`crate::customers_router`]).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Extension;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::OffsetDateTime;
use tokio::time::Instant;
use torngat_api::identity::{IdentityProvider, SignInProvider, SubjectClaim, TokenAlgorithm};
use torngat_api::session::{PROGRAM_NONCE_PREFIX, WEB_NONCE_PREFIX};
use torngat_api::tenancy::State as Life;
use torngat_api::whoami::{ActingService, WhoAmI};
use torngat_api::{Name, Scope};
use torngat_iam::{Person, PersonOwner, Principal, Subject};
use torngat_oidc::{
    Algorithm, KeySet, KeySource, ProviderKeys, Record, Refusal, Signed, Unverified,
};
use torngat_seam::Seam;
use torngat_store::{ReadSet, SetRead};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::auth::bounds::{PROVIDER_READS_EACH, READS_EACH, ReadPlace, ReadPlaces};
use crate::auth::emergency;
use crate::auth::exchange::Exchanges;
use crate::auth::session::SentToken;
use crate::auth::{Check, Peer, RefusalLimit, Source, account, session};
use crate::handlers::{last_segment, now};
use crate::identity_providers::whole_record;
use crate::load::{LOAD_WITHIN, Stamp, given_on};
use crate::local_users;
use crate::tenancy::{read_state, state_key};
use crate::web::{SignIns, WebInterface};
use crate::{ApiError, AppState};

pub(crate) mod code;

/// Reads of an organization's providers at once in one program, one for each organization. Apart from
/// the places of the decisions' reads, which only somebody whose token held takes.
pub const READS: usize = 16;
/// How long the providers of an organization are kept, once read.
pub const KEPT: Duration = Duration::from_secs(1);
/// Organizations whose providers are kept at once.
pub const MAX_KEPT: usize = 4096;

/// A bearer token. Erased once the request it came with is over; never shown.
#[derive(Clone)]
pub(crate) struct Token(Arc<Zeroizing<Vec<u8>>>);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// It as a session of Torngat's own; `None`: it is none.
    pub(crate) fn session(&self) -> Option<SentToken> {
        SentToken::parse(std::str::from_utf8(&self.0).ok()?)
    }
}

/// Takes `Authorization` off the request, whatever it holds: no handler sees it. The token, when
/// there is that header once and it is `Bearer` and one token.
pub(crate) fn take_token(headers: &mut HeaderMap) -> Option<Token> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let token = match (all.next(), all.next()) {
        (Some(one), None) => bearer(one.as_bytes()),
        _ => None,
    };
    headers.remove(header::AUTHORIZATION);
    token
}

fn bearer(value: &[u8]) -> Option<Token> {
    let (scheme, token) = value.split_at_checked(b"Bearer ".len())?;
    let one = !token.is_empty() && !token.contains(&b' ');
    (one && scheme.eq_ignore_ascii_case(b"Bearer "))
        .then(|| Token(Arc::new(Zeroizing::new(token.to_vec()))))
}

impl SignIn {
    /// Whether the provider of `record`, in the organization of this uid, takes a code with the secret
    /// of a client. `None`: its document is not held, and is fetched if it may be now.
    pub(crate) fn takes_a_secret(
        &self,
        organization: Uuid,
        record: &IdentityProvider,
    ) -> Option<bool> {
        let of = Record {
            provider: &checks(record),
            organization,
            certificate: record.spec.trusted_certificate(),
        };
        let keys = self.0.keys.keys(of, std::time::Instant::now())?;
        Some(keys.exchanges_codes())
    }
}

/// What tokens and service accounts' keys are checked with, shared by its clones, and the address that
/// asks, if its refusals are counted.
#[derive(Debug, Clone)]
pub(crate) struct SignIn(Arc<Inner>, Option<Source>);

#[derive(Debug)]
struct Inner {
    keys: ProviderKeys,
    web: Option<WebInterface>,
    /// By the organization's name.
    kept: Mutex<HashMap<Name, Arc<Slot>>>,
    reads: ReadPlaces,
    exchanges: Exchanges,
    sessions: ReadPlaces,
    account_keys: ReadPlaces,
    strangers: ReadPlaces,
    lookups: ReadPlaces,
    codes: ReadPlaces,
    /// Codes of a provider that made nobody known.
    codes_refused: RefusalLimit,
    /// Those that found nothing.
    empty: RefusalLimit,
    enrolments: ReadPlaces,
    programs: ReadPlaces,
}

/// What somebody who is not known asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrangerAsks {
    /// With a passkey.
    ToSignIn,
    /// To use a code, or to enrol a passkey without one.
    WithACode,
    /// For a program's session, with the code that its passkey gave.
    WithAProgramsCode,
    /// Which providers the organization's people sign in with.
    ForProviders,
    /// With the code that a provider gave them.
    WithAProvidersCode,
}

/// The providers of one organization, locked while they are read: the others who ask wait for it.
pub(crate) type Slot = tokio::sync::Mutex<Kept>;

#[derive(Debug, Default)]
pub(crate) struct Kept {
    /// When the last read began, and whether it was answered.
    read: Option<(Instant, bool)>,
    /// What the last read that was answered found.
    providers: Option<Arc<Providers>>,
}

impl Kept {
    /// Whether the last read began less than [`KEPT`] ago, and so none begins now.
    fn is_recent(&self) -> bool {
        self.read.is_some_and(|(at, _)| at.elapsed() < KEPT)
    }
}

/// The providers of an organization, as [`SignIn::providers_of`] has them.
#[derive(Debug)]
pub(crate) struct Known {
    pub(crate) providers: Arc<Providers>,
    /// Of longer than [`KEPT`] ago, as no read of them can begin now. They let somebody on, whose
    /// decision reads the record again, and refuse nobody.
    pub(crate) old: bool,
}

impl Known {
    /// Those that people sign in with in a browser. Of none it is only said when that is so now.
    pub(crate) fn of_the_web(&self) -> Result<Vec<SignInProvider>, ApiError> {
        let all = match &*self.providers {
            Providers::None => &[][..],
            Providers::Unreadable => return Err(ApiError::SignInUnchecked),
            Providers::Of { providers, .. } => providers,
        };
        let found: Vec<_> = all.iter().filter_map(Vouches::of_the_web).collect();
        match found.is_empty() && self.old {
            true => Err(ApiError::SignInUnchecked),
            false => Ok(found),
        }
    }
}

/// The identity providers of an organization, as read.
#[derive(Debug)]
pub(crate) enum Providers {
    /// There is no such organization.
    None,
    /// The state of the organization or the record of a provider cannot be read. Which one it is does
    /// not matter: the decision would refuse everybody of the organization too.
    Unreadable,
    Of {
        organization: Uuid,
        providers: Vec<Vouches>,
    },
}

/// A provider's record, for the checks of a token.
#[derive(Debug)]
pub(crate) struct Vouches {
    provider: torngat_oidc::Provider,
    name: Name,
    uid: Uuid,
    /// What its server's certificate is checked with, when it says.
    certificate: Option<String>,
    /// What the web interface's pages sign in with; `None`: they do not.
    web_client: Option<String>,
    scopes: Vec<String>,
    groups_are_names: bool,
    generation: u64,
    /// Whether a secret of `web_client` is recorded, of any use or not.
    has_secret: bool,
    /// The record as it was read.
    stamp: Stamp,
}

/// Who a token names, once it was checked, and by what.
#[derive(Debug)]
pub(crate) struct Checked {
    pub(crate) person: Person,
    /// The provider's record that says so.
    pub(crate) record: Stamp,
    pub(crate) vouched: Vouched,
}

/// What somebody signed in with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignedInBy {
    /// A program on their machine.
    Program,
    /// The pages of the web interface.
    Pages,
    /// Pages with a token for another client than the provider's record has for those.
    PagesOfAnotherClient,
}

impl SignedInBy {
    /// What a session of the web interface asks for, or one of any other client.
    pub(crate) fn asked(web: bool) -> Self {
        match web {
            true => Self::Pages,
            false => Self::Program,
        }
    }
}

/// What a session keeps of the token and the record it was made from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Vouched {
    /// When the provider issued the token.
    pub(crate) issued: OffsetDateTime,
    /// The `metadata.generation` of the provider's record.
    pub(crate) generation: u64,
    pub(crate) by: SignedInBy,
    /// Of a token whose `nonce` has it, the hash of the secret of the sign-in that it is of
    /// ([`PROGRAM_NONCE_PREFIX`]). A session keeps none.
    pub(crate) of_secret: Option<[u8; 32]>,
}

/// A token of somebody who calls `organization`, to be checked, and again when the record that it
/// was checked against changed.
#[derive(Debug, Clone)]
pub(crate) struct Presented {
    by: SignIn,
    token: Token,
    organization: Name,
    /// The whole `nonce` that it has to have, where the API knows it.
    nonce: Option<Arc<str>>,
}

impl Presented {
    /// Who the token names in the organization, and the record that says so. `again`: against the
    /// records as they are now, not as they were a moment ago.
    ///
    /// `401` without a reason unless a provider of the organization signed the token; `503` while
    /// that cannot be told.
    pub(crate) async fn check(&self, seam: &Seam, again: bool) -> Result<Checked, ApiError> {
        let org = &self.organization;
        // Before anything is read for it.
        self.parsed()?;
        let known = if again {
            Known {
                providers: Arc::new(read(seam, org).await?),
                old: false,
            }
        } else {
            self.by.providers_of(seam, org).await?
        };
        self.check_as_known(&known)
    }

    fn parsed(&self) -> Result<Unverified<'_>, ApiError> {
        Unverified::parse(&self.token.0).map_err(|_| ApiError::Unauthenticated)
    }

    /// The same, by the providers `known`.
    fn check_as_known(&self, known: &Known) -> Result<Checked, ApiError> {
        let checked = self.check_against(known, &self.parsed()?);
        checked.map_err(|e| match e {
            ApiError::TokenRefused(_) if known.old => ApiError::SignInRefusedForNow,
            ApiError::Unauthenticated if known.old => ApiError::SignInUnchecked,
            ApiError::TokenRefused(refusal) if refusal.public_reason().is_none() => {
                ApiError::Unauthenticated
            }
            e => e,
        })
    }

    /// [`ApiError::TokenRefused`] whenever the signature was checked, also when its sender is not to
    /// be told why.
    fn check_against(&self, known: &Known, token: &Unverified<'_>) -> Result<Checked, ApiError> {
        let org = &self.organization;
        let (organization, providers) = match &*known.providers {
            Providers::None => return Err(ApiError::Unauthenticated),
            Providers::Unreadable => return Err(ApiError::SignInUnchecked),
            Providers::Of {
                organization,
                providers,
            } => (*organization, providers),
        };
        // No two providers of an organization have one issuer.
        let vouches = |v: &&Vouches| token.vouched_by(&v.provider).is_ok();
        let by = providers.iter().find(vouches);
        let by = by.ok_or(ApiError::Unauthenticated)?;
        let record = by.record(organization);
        let (keys, asked) = (&self.by.0.keys, std::time::Instant::now());
        let known = || keys.keys(record, asked);
        let signed = verified(token, &by.provider, known, || {
            keys.unknown_key(record, asked)
        })?;
        if self.nonce.as_ref().is_some_and(|n| !signed.has_nonce(n)) {
            tracing::info!(%org, provider = %by.name, "a token of another sign-in was refused");
            return Err(ApiError::Unauthenticated);
        }
        let of_the_web = by.web_client.as_deref().is_some_and(|c| signed.is_for(c));
        let signed_in_by = match (signed.has_nonce_of(WEB_NONCE_PREFIX), of_the_web) {
            (false, _) => SignedInBy::Program,
            (true, true) => SignedInBy::Pages,
            (true, false) => SignedInBy::PagesOfAnotherClient,
        };
        let of_secret = signed.nonce_after(PROGRAM_NONCE_PREFIX);
        let of_secret =
            of_secret.and_then(|hash| URL_SAFE_NO_PAD.decode(hash).ok()?.try_into().ok());
        let identity = signed.check(now()).map_err(|refusal| {
            tracing::info!(%org, provider = %by.name, %refusal, "a token was refused");
            ApiError::TokenRefused(refusal)
        })?;
        let subject = Subject::new(identity.subject());
        let person = Person {
            // Whose providers were read, from the state read with them: nothing that the token says.
            owner: PersonOwner::Organization {
                name: org.clone(),
                uid: organization,
            },
            provider: by.name.clone(),
            provider_uid: by.uid,
            subject: subject.map_err(|_| ApiError::TokenRefused(Refusal::NoSubject))?,
            groups: identity.groups().clone(),
            groups_are_names: by.groups_are_names,
            until: identity.until(),
            emergency: false,
        };
        Ok(Checked {
            person,
            record: by.stamp.clone(),
            vouched: Vouched {
                issued: identity.issued(),
                generation: by.generation,
                by: signed_in_by,
                of_secret,
            },
        })
    }
}

/// `token`, signed by one of the keys that are `known`. `may_come`: whether one that is not may come yet; then it
/// is not refused.
pub(crate) fn verified<'a>(
    token: &'a Unverified<'_>,
    provider: &'a torngat_oidc::Provider,
    known: impl Fn() -> Option<Arc<KeySet>>,
    may_come: impl FnOnce() -> bool,
) -> Result<Signed<'a>, ApiError> {
    let verify = || {
        let known = known().ok_or(ApiError::SignInUnchecked)?;
        Ok::<_, ApiError>(token.verify(provider, &known))
    };
    let mut signed = verify()?;
    if matches!(signed, Err(Refusal::UnknownKey)) {
        if may_come() {
            return Err(ApiError::SignInUnchecked);
        }
        // The fetch that brought it may have ended since the keys were read.
        signed = verify()?;
    }
    signed.map_err(|e| match e {
        Refusal::KeysOfAnotherSource => ApiError::SignInUnchecked,
        Refusal::Signature => ApiError::TokenRefused(e),
        _ => ApiError::Unauthenticated,
    })
}

impl SignIn {
    pub(crate) fn new(with: impl Into<SignIns>) -> Self {
        let SignIns { keys, web } = with.into();
        let inner = Inner {
            keys,
            web,
            kept: Mutex::default(),
            reads: ReadPlaces::new(READS, PROVIDER_READS_EACH),
            exchanges: Exchanges::default(),
            sessions: ReadPlaces::new(session::READS, READS_EACH),
            account_keys: ReadPlaces::new(account::READS, READS_EACH),
            strangers: ReadPlaces::new(emergency::AT_ONCE, emergency::AT_ONCE_EACH),
            lookups: ReadPlaces::new(emergency::AT_ONCE, emergency::AT_ONCE_EACH),
            codes: ReadPlaces::new(emergency::AT_ONCE, emergency::AT_ONCE_EACH),
            codes_refused: RefusalLimit::default(),
            empty: emergency::providers::MAX_EMPTY.into(),
            enrolments: ReadPlaces::new(emergency::AT_ONCE, emergency::AT_ONCE_EACH),
            programs: ReadPlaces::new(emergency::AT_ONCE, emergency::AT_ONCE_EACH),
        };
        Self(Arc::new(inner), None)
    }

    /// The same, for a request from `source`: its reads are among those of that address.
    pub(crate) fn asked_from(&self, source: Option<Source>) -> Self {
        Self(self.0.clone(), source)
    }

    /// The web interface, if there is one.
    pub(crate) fn web(&self) -> Option<&WebInterface> {
        self.0.web.as_ref()
    }

    /// A place for the read of a service account's key; `None`: there is none now.
    pub(crate) fn account_key_read(&self) -> Option<ReadPlace> {
        self.0.account_keys.take(self.1)
    }

    /// A place for the read of a session; `None`: there is none now.
    pub(crate) fn session_read(&self) -> Option<ReadPlace> {
        self.0.sessions.take(self.1)
    }

    /// The place of a request of nobody known. Each kind has its own, so that sign-ins do not keep a
    /// recovery out, nor who asks for the providers either.
    pub(crate) fn stranger(&self, asks: StrangerAsks) -> Option<ReadPlace> {
        let places = match asks {
            StrangerAsks::ToSignIn => &self.0.strangers,
            StrangerAsks::WithACode => &self.0.enrolments,
            StrangerAsks::WithAProgramsCode => &self.0.programs,
            StrangerAsks::ForProviders => &self.0.lookups,
            StrangerAsks::WithAProvidersCode => &self.0.codes,
        };
        places.take(self.1)
    }

    /// Lets a question for an organization's providers in, unless its address found nothing too often;
    /// `None`: it has no address to count.
    pub(crate) fn lookup(&self) -> Result<Option<Check>, ApiError> {
        let admit = |source| self.0.empty.admit(source, std::time::Instant::now());
        self.1.map(admit).transpose()
    }

    /// Lets a provider's code in, unless too many from its address were refused, whoever waited for the
    /// answers; `None`: it has no address to count.
    pub(crate) fn code(&self) -> Result<Option<Check>, ApiError> {
        let admit = |source| (self.0.codes_refused).admit(source, std::time::Instant::now());
        self.1.map(admit).transpose()
    }

    /// The places of the exchanges at once.
    pub(crate) fn exchanges(&self) -> &Exchanges {
        &self.0.exchanges
    }

    pub(crate) fn presented(&self, token: Token, organization: Name) -> Presented {
        Presented {
            by: self.clone(),
            token,
            organization,
            nonce: None,
        }
    }

    /// The providers of `org` as they were [`KEPT`] ago at most; while [`READS`] others are being
    /// read, or the address's share of them, as they were when last read, however long ago. `503` when they never were, and when the
    /// read of the last [`KEPT`] was not answered.
    pub(crate) async fn providers_of(&self, seam: &Seam, org: &Name) -> Result<Known, ApiError> {
        let slot = self.slot(org)?;
        let within = tokio::time::timeout(LOAD_WITHIN, slot.lock_owned()).await;
        let mut kept = within.map_err(|_| ApiError::SignInUnchecked)?;
        let last = |kept: &Kept, old| {
            let providers = kept.providers.clone().ok_or(ApiError::SignInUnchecked)?;
            Ok(Known { providers, old })
        };
        if kept.is_recent() {
            return match kept.read {
                Some((_, true)) => last(&kept, false),
                _ => Err(ApiError::SignInUnchecked),
            };
        }
        let Some(place) = self.0.reads.take(self.1) else {
            return last(&kept, true);
        };
        // In a task of its own, with its place and the organization's: a caller that goes away ends
        // neither the read nor the others' wait for it, and what it finds is kept.
        let (seam, of) = (seam.clone(), org.clone());
        let reading = tokio::spawn(async move {
            let _place = place;
            let at = Instant::now();
            kept.read = Some((at, false));
            let providers = Arc::new(read(&seam, &of).await?);
            *kept = Kept {
                read: Some((at, true)),
                providers: Some(providers.clone()),
            };
            Ok::<_, ApiError>(providers)
        });
        let providers = reading.await.map_err(|e| not_read(org, e))??;
        Ok(Known {
            providers,
            old: false,
        })
    }

    #[cfg(all(test, feature = "test-util"))]
    pub(crate) fn reads(&self) -> &tokio::sync::Semaphore {
        self.0.reads.all()
    }

    #[cfg(all(test, feature = "test-util"))]
    pub(crate) fn kept(&self) -> usize {
        self.0
            .kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Where the providers of `org` are kept. Those whose time is over make room for another.
    pub(crate) fn slot(&self, org: &Name) -> Result<Arc<Slot>, ApiError> {
        let mut kept = self.0.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = kept.get(org) {
            return Ok(slot.clone());
        }
        if kept.len() >= MAX_KEPT {
            kept.retain(|_, slot| {
                Arc::strong_count(slot) > 1 || slot.try_lock().is_ok_and(|kept| kept.is_recent())
            });
        }
        if kept.len() >= MAX_KEPT {
            return Err(ApiError::SignInUnchecked);
        }
        Ok(kept.entry(org.clone()).or_default().clone())
    }
}

/// The providers of `org`, which of them have a client's secret, and its state, in one view of the store.
async fn read(seam: &Seam, org: &Name) -> Result<Providers, ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let under = vec![
        given_on(&of, "providers")?,
        given_on(&of, "providersecrets")?,
    ];
    let set = ReadSet::new(vec![state_key(&of)?], under)?;
    let read = seam.read_set(set, Instant::now() + LOAD_WITHIN).await;
    let read = read.map_err(|e| not_read(org, e))?;
    Ok(found(&of, read).unwrap_or_else(|| {
        not_read(org, "its state or a provider's record cannot be read");
        Providers::Unreadable
    }))
}

/// What a read of `of`'s state and providers found; `None`: something that cannot be used.
fn found(of: &Scope, read: SetRead) -> Option<Providers> {
    let Some(state) = read.keys.into_iter().next().flatten() else {
        return Some(Providers::None);
    };
    let state = read_state(of, &state).ok()?;
    if matches!(state.state, Life::Gone(_)) {
        return Some(Providers::None);
    }
    let mut under = read.prefixes.into_iter();
    let (rows, secrets) = (under.next()?, under.next()?);
    let has_secret = |uid: Uuid| {
        let uid = uid.hyphenated().to_string();
        secrets.iter().any(|(key, _)| last_segment(key) == uid)
    };
    let rows = rows.into_iter().map(|(key, v)| {
        let record = whole_record(of, last_segment(&key), &v.value)?;
        let revision = Some(v.revision);
        let has_secret = has_secret(record.metadata.uid);
        Some(Vouches::new(record, has_secret, Stamp { key, revision }))
    });
    Some(Providers::Of {
        organization: state.uid,
        providers: rows.collect::<Option<_>>()?,
    })
}

/// The providers of `org` were not read. Logged at most once every few seconds: every token of the
/// organization finds it so while it lasts.
fn not_read(org: &Name, why: impl fmt::Display) -> ApiError {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    if crate::auth::due(&LAST) {
        tracing::error!(%org, error = %why, "no token can be checked for an organization: refused");
    }
    ApiError::SignInUnchecked
}

impl Vouches {
    fn new(record: IdentityProvider, has_secret: bool, stamp: Stamp) -> Self {
        let provider = checks(&record);
        Self {
            provider,
            name: record.metadata.name,
            uid: record.metadata.uid,
            certificate: record.spec.trusted_certificate().map(str::to_owned),
            web_client: record.spec.web_client_id,
            scopes: record.spec.scopes,
            groups_are_names: record.spec.groups_are_names,
            generation: record.metadata.generation,
            has_secret,
            stamp,
        }
    }

    /// For the fetch of its keys, and a request to it.
    fn record(&self, organization: Uuid) -> Record<'_> {
        Record {
            provider: &self.provider,
            organization,
            certificate: self.certificate.as_deref(),
        }
    }

    /// What a page is told of it; `None`: nobody signs in with it in a browser.
    fn of_the_web(&self) -> Option<SignInProvider> {
        Some(SignInProvider {
            client_id: self
                .web_client
                .clone()
                .filter(|_| !self.provider.disabled)?,
            name: self.name.clone(),
            issuer: self.provider.issuer.clone(),
            scopes: self.scopes.clone(),
            server_finishes: self.has_secret,
        })
    }
}

/// What the checks of a token go by, from a provider's record.
pub(crate) fn checks(record: &IdentityProvider) -> torngat_oidc::Provider {
    let spec = &record.spec;
    let algorithm = |a: &TokenAlgorithm| match a {
        TokenAlgorithm::Es256 => Algorithm::Es256,
        TokenAlgorithm::Rs256 => Algorithm::Rs256,
        TokenAlgorithm::MlDsa44 => Algorithm::MlDsa44,
        TokenAlgorithm::MlDsa65 => Algorithm::MlDsa65,
        TokenAlgorithm::MlDsa87 => Algorithm::MlDsa87,
    };
    torngat_oidc::Provider {
        key_source: KeySource::new(record.metadata.uid, record.status.keys_generation),
        issuer: spec.issuer.clone(),
        audiences: spec.audiences.clone(),
        algorithms: spec.algorithms.iter().map(algorithm).collect(),
        subject_claim: match spec.subject_claim {
            SubjectClaim::Sub => torngat_oidc::SubjectClaim::Sub,
            SubjectClaim::Oid => torngat_oidc::SubjectClaim::Oid,
        },
        groups_claim: Some(spec.groups_claim.clone()).filter(|claim| !claim.is_empty()),
        max_token_age: time::Duration::seconds(spec.max_token_age_seconds.into()),
        tokens_not_before: spec.tokens_not_before,
        disabled: spec.disabled,
    }
}

/// `GET /v1/orgs/{org}/whoami`: who the request is made as. It needs no role; `404` for an
/// administrator's key where there is no such organization. A local user is told the name that they have,
/// also at another organization than theirs; when it cannot be read, the rest is told all the same.
pub(crate) async fn whoami(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    from: Option<Extension<Peer>>,
) -> Result<Show<WhoAmI>, ApiError> {
    let Some(org) = authorized.there()?.org() else {
        return Err(ApiError::Internal(
            "nobody is asked who they are there".into(),
        ));
    };
    let mut is = who(authorized.principal().clone(), org);
    match &mut is {
        WhoAmI::ServiceAccount { source, .. } => {
            *source = from.map(|Extension(Peer(address))| address);
        }
        WhoAmI::User {
            organization: Some(home),
            user_name,
            ..
        } => *user_name = local_users::name_of(&st, home, &authorized.who()).await,
        WhoAmI::User { .. } | WhoAmI::AdminKey { .. } => {}
    }
    Ok(Show(is))
}

/// What a caller is told of itself, at the organization `at`.
pub(crate) fn who(by: Principal, at: &Name) -> WhoAmI {
    match by {
        // Support is refused before: it belongs to no organization.
        Principal::AdminKey { name, .. } | Principal::Support { name, .. } => {
            WhoAmI::AdminKey { name }
        }
        Principal::ServiceAccount { account, .. } => WhoAmI::ServiceAccount {
            name: account.owner.full_name(&account.name),
            uid: account.uid,
            acting_for: account.acting_for.map(|by| ActingService {
                organization: by.organization,
                account: by.account,
            }),
            source: None,
        },
        Principal::User(person) => WhoAmI::User {
            guest: matches!(&person.owner, PersonOwner::Organization { name, .. } if name != at),
            organization: match person.owner {
                PersonOwner::Platform => None,
                PersonOwner::Organization { name, .. } => Some(name),
            },
            provider: person.provider,
            provider_uid: person.provider_uid,
            subject: person.subject.as_str().to_owned(),
            user_name: None,
            groups: person.groups,
            groups_are_names: person.groups_are_names,
            until: person.until,
        },
    }
}
