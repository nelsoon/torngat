//! A person's sign-in, kept between commands: `~/.config/torngat/sessions/<name>.json`.
//!
//! Whoever reads the file is that person until the sign-in ends, so it is a key file: 0600 in a
//! 0700 directory, refused if wider or another user's, replaced in one step, and what it holds is
//! never printed.
//!
//! The provider's token is handed to the API once, for a session of the API's own, whose token every
//! other request carries. The provider's is never written down.
//!
//! The API says for how long it takes the session, in seconds, so a clock that is wrong does no harm
//! while its error stays the same; one that was behind at the sign-in and is then set right has the
//! person sign in again early. A little before that time the session is renewed: a new token from the
//! provider, for which the API takes the same session for longer, up to an end that it set at the
//! sign-in ([`Session::ends`]). After that the person signs in again. Two commands at once renew once:
//! whoever changes or removes the file holds `<name>.lock` and reads the file again first. A provider
//! may take each refresh token only once, and may end the whole sign-in at a second use. So the file
//! says that one is sent before it is, a new one is stored before anything else is asked, and one that
//! may have been used is not sent again.
//!
//! A switch, the session of a guest at another organization ([`switch`]), is made of a session at the
//! person's own, whose name its file holds, and is over when that one is. So nothing else renews it: that
//! one is renewed if it must be, and another switch is made of it.
//!
//! A switch of a service account ([`ByKey`]) is made of its key instead, and used beside it alone. Its file
//! says where the key's file is and which key it was made with, and holds nothing secret of the key.
//!
//! Which one a command acts with, when it names none, may have been said before ([`current`]).
//!
//! A session is of one cluster, whose CA certificate it holds: with another cluster's address and CA,
//! nothing is sent, neither to its API nor to the provider.

use std::fs::{File, TryLockError};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::Method;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use torngat_api::external::ExternalId;
use torngat_api::session::{ImpersonateRequest, SwitchSessionRequest};
use zeroize::Zeroizing;

use crate::Cli;
use crate::common::{
    config_file, key_file, make_folder_of, parse, print, print_json, write_new_private,
};
use crate::http::{ApiError, Client, ClusterCa, KeyFile, TIMEOUT, customer_in, local, settled};
use crate::issuer::{self, NotRenewed, Renewed};
use crate::login_file::LoginFile;
use crate::output::{self, FileArg};
use crate::service_account::AccountName;

mod current;

pub(crate) use current::{Current, current, follow, not_the_platform, refuse_the_platform, switch};

/// The file's format.
const VERSION: u32 = 3;
/// Largest file.
const MAX_FILE: usize = 64 << 10;
/// How long before its end a session is renewed.
const EARLY: Duration = Duration::from_secs(60);
/// The longest wait for the API where the command can go on without its answer.
const SHORT: Duration = Duration::from_secs(5);
/// The longest wait for another command that renews the same session, when this one has ended.
const LOCK_WAIT: Duration = Duration::from_secs(120);
/// The longest wait for the API where the command needs it, all tries included.
const LONG: Duration = Duration::from_secs(30);
/// The longest wait between two tries while the API is busy, but for its random part.
const MAX_BUSY_WAIT: Duration = Duration::from_secs(8);

/// A token, erased when dropped and never shown. Two are compared only to see whether this person's
/// own file changed, so not in constant time: nobody else can choose or time it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

/// What the file holds.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    version: u32,
    /// The certificate (PEM) of the cluster's CA, which the API is verified against.
    ca: String,
    /// Its fingerprint, which names the cluster.
    #[serde(skip)]
    pub cluster: String,
    /// The key's file has another key than it was made with ([`Place::read_for`]): it is not used.
    #[serde(skip)]
    of_another_key: bool,
    /// The API's addresses at the sign-in: used when none is given.
    pub apis: Vec<String>,
    organization: Name,
    whose: Whose,
    /// The API's token of the session.
    token: Secret,
    /// Until when the API takes it, by this machine's clock.
    #[serde(with = "time::serde::rfc3339")]
    until: OffsetDateTime,
    /// Until when it can be renewed, by the same clock: no renewal moves that. Absent: it cannot.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    ends: Option<OffsetDateTime>,
    /// What it is renewed with; absent: it ends at `until`.
    pub refresh: Option<Refresh>,
    /// Of a person's switch, what it was made of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    home: Option<Home>,
}

/// Who signed in. Its `kind` is the file's: another way to sign in adds one, and no format. A client
/// that does not know it refuses the file.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Whose {
    /// A person, at an identity provider.
    Provider(AtProvider),
    /// The organization's super admin.
    #[serde(rename = "emergency")]
    SuperAdmin {},
    /// A local user of the organization, by their uid.
    LocalUser {
        uid: String,
        /// The user's name at the sign-in, for the person.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_name: Option<String>,
    },
    /// A service account of another organization, on a switch.
    ServiceAccount(ByKey),
}

impl Whose {
    const KINDS: [&str; 4] = ["provider", "emergency", "local_user", "service_account"];

    /// Whether both are one person: a subject names one at one issuer only. Or one service as one account,
    /// with whatever reference and file of its key.
    fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Provider(a), Self::Provider(b)) => {
                a.issuer == b.issuer && a.subject == b.subject
            }
            (Self::SuperAdmin {}, Self::SuperAdmin {}) => true,
            (Self::LocalUser { uid: a, .. }, Self::LocalUser { uid: b, .. }) => a == b,
            (Self::ServiceAccount(a), Self::ServiceAccount(b)) => {
                a.organization == b.organization && a.act_as.account == b.act_as.account
            }
            _ => false,
        }
    }
}

/// Who signed in at which identity provider.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtProvider {
    pub issuer: String,
    pub client_id: String,
    /// The `sub` of the provider's token. A person's identifier: in no error.
    pub subject: String,
}

/// The service account of another organization that one acts as, as the session's file keeps it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActAs {
    account: Name,
    reference: ExternalId,
}

/// A service account of `organization`, by its key, and whom it acts as.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ByKey {
    /// Where each command reads the key. With another one put there later, another switch is made.
    key_file: PathBuf,
    /// The fingerprint of the key that the session was made with, which is public.
    key: String,
    organization: Name,
    act_as: ActAs,
}

impl ByKey {
    /// A session at `to`, by the key that `c` proves. `need` as in [`exchange`].
    async fn switched_to(&self, c: &Client, to: &Name, need: bool) -> Result<Made, ApiError> {
        let (path, body) = switch_request(&self.organization, to, Some(self.act_as.clone()))?;
        ask(c, &path, &body, None, None, need).await
    }
}

/// The path and the body that ask `home` for a session at `to`: a switch, or with `act_as` an
/// impersonation.
fn switch_request(
    home: &Name,
    to: &Name,
    act_as: Option<ActAs>,
) -> Result<(String, Bytes), ApiError> {
    let organization = to.clone();
    let (verb, body) = match act_as {
        None => (
            "switch",
            serde_json::to_vec(&SwitchSessionRequest { organization }),
        ),
        Some(ActAs { account, reference }) => (
            "impersonate",
            serde_json::to_vec(&ImpersonateRequest {
                organization,
                service_account: account,
                external_id: reference,
            }),
        ),
    };
    let body = body.map_err(|e| settled(e.to_string()))?;
    Ok((format!("/v1/orgs/{home}/sessions:{verb}"), body.into()))
}

/// A session at a person's own organization, kept beside.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Home {
    session: Name,
    organization: Name,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refresh {
    pub token: Secret,
    /// It is being sent: found in a file, what came of it was not stored.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sent: bool,
    pub token_endpoint: String,
    pub scopes: Vec<String>,
    /// The client's secret, for a provider that wants one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<Secret>,
    /// The one certificate (PEM) trusted for the provider, in place of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_ca: Option<String>,
}

/// A sign-in to keep.
pub struct SignedIn {
    pub organization: Name,
    pub provider: AtProvider,
    pub refresh: Option<Refresh>,
}

/// Whose passkey lets this command in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Account {
    /// The organization's super admin.
    SuperAdmin,
    /// A local user of the organization: who, their passkey says.
    User,
}

/// Why no session was kept for a code of a passkey.
pub enum NotSignedIn {
    /// Another code may give one.
    ByThis(String),
    /// No code will.
    ByAny(String),
}

/// Whose session was kept, and until when, for the person.
pub struct Told {
    pub subject: String,
    /// Until when the API takes it.
    pub until: String,
    /// Until when it is renewed, if it is.
    pub renewed: Option<String>,
}

/// What a session is asked with, besides a token of the provider.
#[derive(Serialize)]
#[serde(tag = "grant", rename_all = "snake_case")]
enum Grant<'a> {
    /// A new one, with the secret whose hash is in the sign-in's `nonce`.
    ProviderToken {
        client: &'static str,
        secret: &'a Secret,
    },
    /// This one, for longer.
    Renewal { session: &'a Secret },
}

/// The API's answer that makes or renews a session: what is used of it.
#[derive(Deserialize)]
struct Answer {
    /// Not of a renewal.
    token: Option<Secret>,
    session: Lasts,
    who: Value,
}

/// A session that the API made or renewed, with the times of [`Session`].
struct Made {
    token: Secret,
    until: OffsetDateTime,
    ends: Option<OffsetDateTime>,
    answer: Answer,
}

#[derive(Deserialize)]
struct Lasts {
    #[serde(with = "time::serde::rfc3339")]
    expire_time: OffsetDateTime,
    /// The same, in seconds from the answer on.
    expires_in: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    renewable_until: Option<OffsetDateTime>,
    renewable_for: Option<u32>,
}

impl Made {
    /// What to say of the session `s` that is kept of it.
    fn told(&self, s: &Session) -> Result<Told, String> {
        let text = |t: OffsetDateTime| t.format(&Rfc3339).map_err(|e| e.to_string());
        let Answer { session, who, .. } = &self.answer;
        let renewed = session.renewable_until.filter(|_| s.refresh.is_some());
        // A local user has a name beside the uid, and a service account one alone.
        let called = who["user_name"].as_str().or(who["subject"].as_str());
        let subject = called.or(who["name"].as_str());
        Ok(Told {
            subject: subject.unwrap_or("?").into(),
            until: text(session.expire_time)?,
            renewed: renewed.map(text).transpose()?,
        })
    }
}

/// The format of the file that holds `bytes`, if it is a session's.
fn format_of(bytes: &[u8]) -> Option<u32> {
    #[derive(Deserialize)]
    struct Format {
        version: u32,
    }
    let format: Format = serde_json::from_slice(bytes).ok()?;
    Some(format.version)
}

/// Whether the file that holds `bytes` names a kind of person that is not known here.
fn is_of_unknown_kind(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Kind {
        kind: String,
    }
    #[derive(Deserialize)]
    struct Of {
        whose: Kind,
    }
    serde_json::from_slice(bytes).is_ok_and(|of: Of| !Whose::KINDS.contains(&&*of.whose.kind))
}

impl Session {
    /// The one that the API of `c` `made` at a sign-in.
    fn of(
        c: &Client,
        organization: Name,
        whose: Whose,
        refresh: Option<Refresh>,
        made: &Made,
    ) -> Self {
        let mut s = Self {
            version: VERSION,
            ca: c.ca().pem().to_owned(),
            cluster: c.ca().cluster().to_string(),
            of_another_key: false,
            apis: c.addresses(),
            organization,
            whose,
            token: made.token.clone(),
            until: made.until,
            ends: None,
            refresh,
            home: None,
        };
        s.is_now(made);
        s
    }

    /// `bytes` as a session. An error never shows them.
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        const BAD: &str = "is not a session file: sign in again";
        let bad = |_| BAD;
        let version = format_of(bytes).ok_or(BAD)?;
        if version != VERSION {
            return Err(format!(
                "has format {version}, and this torngat reads {VERSION}: sign in again"
            ));
        }
        if is_of_unknown_kind(bytes) {
            return Err(
                "is of a kind of sign-in that this torngat does not know: sign in again".into(),
            );
        }
        let mut read: Self = serde_json::from_slice(bytes).map_err(bad)?;
        let ca = ClusterCa::of(read.ca.as_bytes(), FileArg::default(PathBuf::new()));
        read.cluster = ca.map_err(|_| BAD)?.cluster().to_string();
        Ok(read)
    }

    /// Whether it was made with all that a person is shown of `file`.
    pub fn was_made_with(&self, file: &LoginFile) -> bool {
        self.home.is_none()
            && self.cluster == file.ca_fingerprint
            && self.apis == file.apis
            && self.organization == file.organization
            && self
                .at_provider()
                .is_some_and(|at| at.issuer == file.issuer && at.client_id == file.client_id)
    }

    /// At which provider they signed in, if at one.
    pub fn at_provider(&self) -> Option<&AtProvider> {
        match &self.whose {
            Whose::Provider(at) => Some(at),
            Whose::SuperAdmin {} | Whose::LocalUser { .. } | Whose::ServiceAccount(_) => None,
        }
    }

    fn by_key(&self) -> Option<&ByKey> {
        match &self.whose {
            Whose::ServiceAccount(by) => Some(by),
            Whose::Provider(_) | Whose::SuperAdmin {} | Whose::LocalUser { .. } => None,
        }
    }

    /// The key in the file that it names, if it is a service account's; `advice` where there is none.
    fn key(&self, advice: &str) -> Result<Option<KeyFile>, String> {
        let by = self.by_key();
        by.map(|by| KeyFile::read_or(&FileArg::default(by.key_file.clone()), advice))
            .transpose()
    }

    /// Whether `c` proves the key that it was made with; of a person's, that it proves none.
    fn goes_with(&self, c: &Client) -> bool {
        self.by_key().map(|by| by.key.as_str()) == c.key()
    }

    /// Ends it at the API, `within` that time. A person's that the API does not know has ended. Of a service
    /// account's a `401` says no such thing: its key may be what is refused. It is not asked with another key.
    async fn end(&self, c: &Client, within: Duration) -> Result<(), ApiError> {
        if !self.goes_with(c) {
            let why = "it is used with the key it was made with alone, which is not the one there is \
                       now, so the API was not asked";
            return Err(local(why.into()));
        }
        let path = format!("/v1/orgs/{}/sessions/current", self.organization);
        let answer = c.rounds(&Method::DELETE, &path, None, SHORT, Some(&self.token));
        match tokio::time::timeout(within, answer).await {
            Err(_) => Err(local(LATE.into())),
            Ok(Err(e)) if e.status != 401 || self.by_key().is_some() => Err(e),
            Ok(_) => Ok(()),
        }
    }

    /// For how long who has a copy of the file can use it, for a person; `None`: it has ended.
    fn still_good(&self) -> Option<String> {
        let time = time_to(self.copy_lasts())?;
        let key = self.by_key().map_or("", |_| " and the key");
        let refresh = if self.refresh.is_some() {
            ", as it is renewed with your sign-in at your identity provider: end that one there"
        } else {
            ""
        };
        Some(format!(
            "Whoever has a copy of its file{key} can use it for {time}{refresh}"
        ))
    }

    /// Ends it, which was just made and is not kept: `why`, with how long it lasts where it was not ended.
    async fn given_up(&self, c: &Client, why: String) -> String {
        match (self.end(c, SHORT).await, time_to(self.until)) {
            (Err(e), Some(time)) => format!(
                "{why}. The new session was not ended: {}. It ends by itself in {time}. This command keeps \
                 nothing of it, so there is nothing for you to do",
                output::one_line(&e.text)
            ),
            _ => why,
        }
    }

    /// Whether it is at another organization than its holder's own: another one takes its place, and
    /// nothing makes it longer.
    fn is_switch(&self) -> bool {
        self.home.is_some() || self.by_key().is_some()
    }

    fn shown(&self) -> Shown {
        Shown {
            token: self.token.clone(),
            until: self.until,
        }
    }

    /// Whether `shown` is this session, not renewed since.
    fn is_shown(&self, shown: &Shown) -> bool {
        self.token == shown.token && self.until == shown.until
    }

    /// Whether the API takes the token for longer than `ahead`, and has not `refused` it.
    fn lasts(&self, ahead: Duration, refused: Option<&Shown>) -> bool {
        !self.of_another_key
            && !refused.is_some_and(|r| self.is_shown(r))
            && OffsetDateTime::now_utc() + ahead < self.until
    }

    /// Whether the end that the API set at the sign-in is past.
    fn is_over(&self) -> bool {
        self.ends
            .is_some_and(|ends| ends <= OffsetDateTime::now_utc())
    }

    /// Whether a renewal can make it last longer. A switch is renewed by another one.
    fn can_be_renewed(&self) -> bool {
        let ahead = |ends| ends > self.until && !self.is_over();
        self.is_switch() || (self.refresh.is_some() && self.ends.is_some_and(ahead))
    }

    /// Takes over what the API answered. What renews it goes when nothing is left to renew.
    fn is_now(&mut self, made: &Made) {
        self.token = made.token.clone();
        self.until = made.until;
        self.ends = made.ends;
        if !self.can_be_renewed() {
            self.refresh = None;
        }
    }

    /// Its end, where the provider's renewals take it there.
    fn renewed_until(&self) -> Option<OffsetDateTime> {
        self.ends.filter(|_| self.can_be_renewed())
    }

    /// Until when whoever has a copy of the file can use it.
    fn copy_lasts(&self) -> OffsetDateTime {
        self.renewed_until().unwrap_or(self.until)
    }
}

/// How long it is until `end`, for a person; `None`: it is past.
fn time_to(end: OffsetDateTime) -> Option<String> {
    let left = (end - OffsetDateTime::now_utc()).whole_seconds();
    let minutes = left / 60 + 1;
    let plural = if minutes == 1 { "" } else { "s" };
    (left > 0).then(|| format!("{minutes} more minute{plural}"))
}

/// What a request is sent with. A renewal leaves the token and moves the time: both tell whether the
/// file has changed since.
#[derive(Clone)]
pub struct Shown {
    pub token: Secret,
    until: OffsetDateTime,
}

/// Whether `path` is one of `organization`'s. One with a `.` or `..` in it, plain or encoded, is
/// not: a server that resolves them would take it for another organization's.
fn is_below(organization: &Name, path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let plain = path.to_ascii_lowercase().replace("%2e", ".");
    let plain = plain.replace("%2f", "/").replace("%5c", "/");
    if plain.split(['/', '\\']).any(|s| s == "." || s == "..") {
        return false;
    }
    path.strip_prefix(&format!("/v1/orgs/{organization}"))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// How long to wait before the next try, after `tries` of them that found the API busy: what it said
/// (`after`, taken as a second at least), doubled each time, and a `random` part of as much again, so that the many clients whose
/// sessions ended together do not come back together. `None` if that is not shorter than what is `left`.
fn busy_wait(after: Duration, tries: u32, random: u8, left: Duration) -> Option<Duration> {
    let after = after.max(Duration::from_secs(1));
    let doubled = after.saturating_mul(1 << tries.min(8)).min(MAX_BUSY_WAIT);
    let wait = doubled + doubled * u32::from(random) / 255;
    (wait < left).then_some(wait)
}

/// How long a renewal that failed keeps a command from the next one, after `before` that failed in a
/// row: a second, then twice as long each time, a minute at most.
fn renewal_pause(before: u32) -> Duration {
    Duration::from_secs((1 << before.min(6)).min(60))
}

/// The renewal that failed last, for a reason that may pass.
#[derive(Debug)]
struct Failed {
    /// How many failed in a row before it.
    before: u32,
    /// No other before this.
    until: tokio::time::Instant,
    why: String,
}

/// Why there is no session to go on with, and what the person can do, if this client knows.
struct Ended {
    why: String,
    advice: Option<&'static str>,
    /// A later try may give one, without the person.
    may_pass: bool,
    /// Of a switch: the session that it was made of gives none.
    home_is_over: bool,
}

/// Hands the provider's token `id` to the API for the session that `grant` asks. It takes [`LONG`] at most,
/// in which a busy API is asked again; or [`SHORT`] and one
/// try, if the caller does not `need` it now. An answer that cannot be read is an error with the status
/// [`MADE`].
async fn exchange(
    c: &Client,
    organization: &Name,
    id: &Secret,
    grant: &Grant<'_>,
    need: bool,
) -> Result<Made, ApiError> {
    let path = format!("/v1/orgs/{organization}/sessions");
    // It holds a secret: erased, and with room for all of it, so that no part is left behind.
    let mut body = Zeroizing::new(Vec::with_capacity(1 << 10));
    serde_json::to_writer(&mut *body, grant).map_err(|e| local(e.to_string()))?;
    let kept = match grant {
        Grant::Renewal { session } => Some(*session),
        Grant::ProviderToken { .. } => None,
    };
    ask(c, &path, &Bytes::from_owner(body), Some(id), kept, need).await
}

/// Asks for a session with `body` at `path`, with the token `shown` if one is wanted, and by the key that `c`
/// proves if it has one, in the time that [`exchange`] says. An answer without a token is of the session whose
/// token is `kept`.
async fn ask(
    c: &Client,
    path: &str,
    body: &Bytes,
    shown: Option<&Secret>,
    kept: Option<&Secret>,
    need: bool,
) -> Result<Made, ApiError> {
    let deadline = tokio::time::Instant::now() + if need { LONG } else { SHORT };
    let mut tries = 0;
    loop {
        let asked = OffsetDateTime::now_utc();
        let answer = async {
            let answer = c.round(&Method::POST, path, Some(body), TIMEOUT, shown);
            let made = answer.await?.bytes().await;
            made.map_err(|e| (ApiError { status: MADE, ..e }, None))
        };
        let answer = tokio::time::timeout_at(deadline, answer).await;
        let late = |_| Err((local(LATE.into()), None));
        let (e, after) = match answer.unwrap_or_else(late) {
            Ok(made) => {
                let bad = || ApiError {
                    status: MADE,
                    ..local("the API's answer is not a session".into())
                };
                let answer: Answer = serde_json::from_slice(&made).map_err(|_| bad())?;
                let after = |s: u32| asked.saturating_add(time::Duration::seconds(s.into()));
                return Ok(Made {
                    token: answer.token.as_ref().or(kept).ok_or_else(bad)?.clone(),
                    until: after(answer.session.expires_in),
                    ends: answer.session.renewable_for.map(after),
                    answer,
                });
            }
            Err(failed) => failed,
        };
        let is_busy = after.is_some() || (e.status != 0 && e.may_pass());
        if !need || !is_busy {
            return Err(e);
        }
        let mut random = [u8::MAX];
        // Without a random number, the longest wait.
        let _ = torngat_pki::tls::provider().secure_random.fill(&mut random);
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Some(wait) = busy_wait(after.unwrap_or_default(), tries, random[0], left) else {
            return Err(e);
        };
        tokio::time::sleep(wait).await;
        tries += 1;
    }
}

/// The API made or renewed a session, whatever became of its answer.
const MADE: u16 = 201;

/// Where a code for a passkey of the `account` is handed in.
fn redeem_path(organization: &Name, account: Account) -> String {
    let of = match account {
        Account::SuperAdmin => "",
        Account::User => "?account=user",
    };
    format!("/v1/orgs/{organization}/passkeys:redeem{of}")
}

/// Refuses where the API takes no such code, and where nothing answers. Asked with no code: where one is
/// taken, that is a `400`, which counts against nobody.
pub async fn takes_codes(c: &Client, organization: &Name, account: Account) -> Result<(), String> {
    let path = redeem_path(organization, account);
    match c.request("POST", &path, Some(b"{}".to_vec())).await {
        Err(e) if e.status == 0 => Err(format!("the API cannot be used: {e}")),
        Err(e) if e.status == 401 => Err(format!(
            "the API at {} lets no command in with a passkey. Its address on a controller itself does \
             not: give the one on the network, --api https://<controller>:8443. If you gave that one, \
             the platform has no web interface, so nobody signs in with a passkey",
            c.addresses().join(", ")
        )),
        _ => Ok(()),
    }
}

/// Whether an exchange that failed so can work later.
fn is_for_later(e: &ApiError) -> bool {
    e.may_pass() || e.status == MADE
}

/// The answers that a command loses at most: at another organization each made a session.
const MOST_LOST: u32 = 3;
const LATE: &str = "the API did not answer in time";

pub(crate) fn whoami_path(organization: &Name) -> String {
    format!("/v1/orgs/{organization}/whoami")
}

/// Where a session is kept. The file is read again for each request, so that what another command
/// renewed or removed is seen.
#[derive(Debug)]
pub struct Place {
    dir: PathBuf,
    name: Name,
    /// It is used because it is the current one: what is said when it is over names what to do.
    is_current: bool,
    /// A renewal gave nothing: this command asks for no other while the session lasts.
    gave_up: AtomicBool,
    /// This command renewed a session that the API refused: it does that once.
    renewed_refused: AtomicBool,
    /// A token of the provider that the API was too busy to take: this command asks for no other.
    unspent: Mutex<Option<Secret>>,
    /// What keeps this command from the next renewal for a while.
    failed: Mutex<Option<Failed>>,
    /// How many of those answers this command did not get.
    lost: AtomicU32,
    /// Where the session is kept that the switch here is made of: one for the whole command, as what that one's
    /// renewals came to holds for the next try too.
    home: Mutex<Option<Arc<Self>>>,
    /// What this command goes on with, as it could not be written.
    unwritten: Mutex<Option<Unwritten>>,
}

struct Unwritten {
    /// What the file has: once that is another one, or there is no file, the file counts.
    file: Shown,
    session: Session,
    /// Why, for the person.
    why: String,
    /// The file has no refresh token that can still be sent.
    refresh_lost: bool,
}

impl std::fmt::Debug for Unwritten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unwritten(<redacted>)")
    }
}

fn locked<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Place {
    pub fn new(dir: PathBuf, name: Name) -> Self {
        Self {
            dir,
            name,
            is_current: false,
            gave_up: AtomicBool::new(false),
            renewed_refused: AtomicBool::new(false),
            unspent: Mutex::new(None),
            failed: Mutex::new(None),
            lost: AtomicU32::new(0),
            home: Mutex::new(None),
            unwritten: Mutex::new(None),
        }
    }

    /// Its file `<name>.<kind>`: `json`, `lock`, or `new` while it is written. A name has no dot.
    fn file(&self, kind: &str) -> FileArg {
        FileArg::default(self.dir.join(format!("{}.{kind}", self.name)))
    }

    fn missing(&self) -> String {
        format!("there is no session {}: sign in first", self.name)
    }

    /// Whether the folder is there; an error if others can open it.
    fn has_folder(&self) -> Result<bool, String> {
        let folder = FileArg::default(self.dir.clone());
        match std::fs::metadata(folder.path()) {
            Ok(about) => private(&folder, &about, "0700").map(|()| true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("cannot read {folder}: {e}")),
        }
    }

    fn read(&self) -> Result<Session, String> {
        if !self.has_folder()? {
            return Err(self.missing());
        }
        self.parse(&self.bytes_if(|file, about| private(file, about, "0600"))?)
    }

    /// The session, if there is a file of it: one that cannot be read is an error, so that it is not taken for
    /// a name that is free.
    fn read_if_there(&self) -> Result<Option<Session>, String> {
        match std::fs::symlink_metadata(self.file("json").path()) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            _ => self.read().map(Some),
        }
    }

    /// Whether it is one at another organization than whose it is. Not where it cannot be read.
    pub(crate) fn is_switch(&self) -> bool {
        self.read().is_ok_and(|session| session.is_switch())
    }

    fn parse(&self, bytes: &[u8]) -> Result<Session, String> {
        Session::parse(bytes).map_err(|e| format!("{} {e}", self.file("json")))
    }

    /// What the session's file holds, if the file is `right`.
    fn bytes_if(
        &self,
        right: impl Fn(&FileArg, &std::fs::Metadata) -> Result<(), String>,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let file = self.file("json");
        let failed = |file: &FileArg, e: std::io::Error| match e.kind() {
            ErrorKind::NotFound => self.missing(),
            _ => format!("cannot read {file}: {e}"),
        };
        let open = File::open(file.path()).map_err(|e| failed(&file, e))?;
        right(&file, &open.metadata().map_err(|e| failed(&file, e))?)?;
        // Its whole size at once: a buffer that grows leaves copies behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
        open.take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| failed(&file, e))?;
        if bytes.len() > MAX_FILE {
            return Err(format!("{file} is too large for a session: sign in again"));
        }
        Ok(bytes)
    }

    /// Waits until no other command changes the session ([`lock_file`]).
    async fn lock(&self, wait: Duration) -> Result<Option<File>, String> {
        lock_file(&self.file("lock"), wait).await
    }

    fn in_use(&self) -> String {
        format!(
            "another torngat command is renewing the session {}: try again",
            self.name
        )
    }

    /// Replaces the file, in one step, with the lock held.
    fn write(&self, _lock: &File, session: &Session) -> Result<(), String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE));
        serde_json::to_writer(&mut *bytes, session).map_err(|_| "cannot write the session")?;
        if bytes.len() > MAX_FILE {
            return Err("the session is too large to be kept".into());
        }
        replace_file(&self.file("json"), &self.file("new"), &bytes)
    }

    /// Writes `session` over the one that is `file`. Where that fails, this command alone goes
    /// on with it; `refresh_lost` if the file then has no refresh token that can be sent.
    fn store(&self, lock: &File, session: &Session, file: &Shown, refresh_lost: bool) {
        let failed = self.write(lock, session).err();
        let mut unwritten = locked(&self.unwritten);
        let before = unwritten.take();
        *unwritten = failed.map(|mut why| {
            let refresh_lost = refresh_lost || before.as_ref().is_some_and(|b| b.refresh_lost);
            if refresh_lost {
                why.push_str(". You will have to sign in again after this command");
            }
            Unwritten {
                file: before.map_or_else(|| file.clone(), |b| b.file),
                session: session.clone(),
                why,
                refresh_lost,
            }
        });
    }

    /// What to send a request for `path` with: the session held, renewed first when the API takes
    /// it for less than [`EARLY`] or has `refused` it. While the API takes it, a renewal that
    /// would have to wait, or that fails, stops nothing: it is used as it is. The error says whether a
    /// later try may give one ([`ApiError::may_pass`]).
    pub async fn token(
        &self,
        c: &Client,
        path: &str,
        refused: Option<&Shown>,
    ) -> Result<Shown, ApiError> {
        let s = self.read_for(c, path).map_err(settled)?;
        if s.lasts(EARLY, refused) {
            return Ok(s.shown());
        }
        let lasts = s.lasts(Duration::ZERO, refused);
        // One try in a command, until it needs it.
        let tried = self.gave_up.load(Ordering::Relaxed) || self.has_unspent();
        if lasts && (tried || !s.can_be_renewed()) {
            return Ok(s.shown());
        }
        let now = tokio::time::Instant::now();
        // Past its end there is nothing to wait for.
        let failed = |f: &&Failed| now < f.until && !s.is_over();
        if let Some(failed) = locked(&self.failed).as_ref().filter(failed) {
            return Err(local(failed.why.clone()));
        }
        let wait = if lasts { Duration::ZERO } else { LOCK_WAIT };
        let lock = match self.lock(wait).await {
            Ok(Some(lock)) => lock,
            Ok(None) if lasts => return Ok(s.shown()),
            Ok(None) => return Err(local(self.in_use())),
            Err(e) if lasts => return Ok(self.not_renewed(&s, &e)),
            Err(e) => return Err(settled(e)),
        };
        // Another command may have renewed it meanwhile, or put another session there.
        let mut s = self.read_for(c, path).map_err(settled)?;
        let mut ended = Ended {
            why: format!("the session {} has ended", self.name),
            // Nobody signs in with a key: the API's own text says what helps.
            advice: s.by_key().is_none().then_some("sign in again"),
            may_pass: false,
            home_is_over: false,
        };
        if s.until <= OffsetDateTime::now_utc() {
            ended.why.push_str(" by this machine's clock");
        }
        if !s.lasts(EARLY, refused)
            && (!refused.is_some_and(|r| s.is_shown(r))
                || !self.renewed_refused.swap(true, Ordering::Relaxed))
        {
            if let Err(e) = self.renew(c, &lock, &mut s, refused, &mut ended).await {
                return if s.lasts(Duration::ZERO, refused) {
                    Ok(self.not_renewed(&s, &e))
                } else {
                    // Of a switch, the session that it was made of is gone.
                    Err(settled(e + &self.when_over(&s, true)))
                };
            }
            if ended.may_pass {
                self.renewed_refused.store(false, Ordering::Relaxed);
            }
            let may = s.lasts(EARLY, refused) || self.has_unspent();
            self.gave_up.store(!may, Ordering::Relaxed);
            if let Some(unwritten) = &*locked(&self.unwritten) {
                eprintln!(
                    "note: the renewed session {} is not kept: {}",
                    self.name, unwritten.why
                );
                if unwritten.refresh_lost {
                    ended.advice = Some("sign in again");
                }
            }
        }
        let mut failed = locked(&self.failed);
        let before = failed.take().map_or(0, |f| f.before + 1);
        if s.lasts(Duration::ZERO, refused) {
            return Ok(s.shown());
        }
        if !ended.may_pass && self.is_current {
            return Err(settled(ended.why + &self.when_over(&s, ended.home_is_over)));
        }
        let why = match ended.advice {
            Some(advice) => format!("{}: {advice}", ended.why),
            None => ended.why,
        };
        if !ended.may_pass {
            return Err(settled(why));
        }
        *failed = Some(Failed {
            before,
            until: tokio::time::Instant::now() + renewal_pause(before),
            why: why.clone(),
        });
        Err(local(why))
    }

    /// `s`, which still lasts and cannot be renewed: this command does not try again while it does.
    fn not_renewed(&self, s: &Session, why: &str) -> Shown {
        self.gave_up.store(true, Ordering::Relaxed);
        eprintln!("note: the session {} is not renewed: {why}", self.name);
        s.shown()
    }

    /// The session, if it may be used for `path` at the API of `c`.
    fn read_for(&self, c: &Client, path: &str) -> Result<Session, String> {
        let mut s = self.read()?;
        if let Some(unwritten) = &*locked(&self.unwritten)
            && s.is_shown(&unwritten.file)
        {
            s = unwritten.session.clone();
        }
        if s.cluster != c.ca().cluster().to_string() {
            return Err(format!(
                "the session {} is of another cluster: its CA is not the one given. Nothing was \
                 sent. Leave --ca-file out, and unset TORNGAT_CA_FILE if it is set: the session \
                 has the certificate of its own cluster",
                self.name
            ));
        }
        if !is_below(&s.organization, path) {
            if self.is_current && customer_in(path).is_none() {
                return Err(not_the_platform(&self.name));
            }
            let what_does = match customer_in(path) {
                Some(_) => {
                    "for another organization, sign in there with `torngat login`, or make a session \
                     there from this one with `torngat org switch`, and give its name with --session"
                }
                None => "this needs an administrator's key (--key-file, without --session)",
            };
            return Err(format!(
                "the session {} is of the organization {} and reaches nothing else: {what_does}",
                self.name, s.organization
            ));
        }
        if !s.goes_with(c) {
            // Of the key that is there now, not of one that was replaced while this command ran.
            let now = self.key_of(&s)?.map(|key| key.fingerprint()).transpose()?;
            if now.is_none_or(|key| Some(key.to_string().as_str()) != c.key()) {
                return Err(format!(
                    "the session {} or its key was replaced while this command ran: run it again",
                    self.name
                ));
            }
            s.of_another_key = true;
        }
        Ok(s)
    }

    /// The key that `s`, kept here, is used beside.
    fn key_of(&self, s: &Session) -> Result<Option<KeyFile>, String> {
        s.key(&format!(
            "the session {} is used with that key: put it back, or make the session again with \
             `torngat service-account impersonate` and the key's new place",
            self.name
        ))
    }

    fn has_unspent(&self) -> bool {
        locked(&self.unspent).is_some()
    }

    /// Asks the provider for a new token of `s`, and stores what `s` is renewed with next. Without a
    /// token, says why in `ended`. The file is written before the provider is asked: where it cannot be, nobody
    /// is asked, and that is the error. A command that is stopped before the provider's answer is stored leaves a refresh token
    /// that may be used up: the person signs in again when the session ends.
    async fn new_token(
        &self,
        lock: &File,
        s: &mut Session,
        ended: &mut Ended,
    ) -> Result<Option<Secret>, String> {
        let can_be = s.can_be_renewed();
        let Some(refresh) = &mut s.refresh else {
            return Ok(None);
        };
        if refresh.sent || !can_be {
            if can_be {
                ended.why = "a renewal of the session was cut short, and cannot be repeated".into();
            }
            s.refresh = None;
            // Where that fails, the next command finds the same.
            let _ = self.write(lock, s);
            return Ok(None);
        }
        refresh.sent = true;
        self.write(lock, s)?;
        let (new, text) = match issuer::renew(s).await {
            Ok(new) => {
                let text = "the identity provider gave no new token for this session";
                (Some(new), text.into())
            }
            Err(NotRenewed::Failed { why, may_pass }) => {
                if may_pass {
                    ended.advice = Some("try again later, or sign in again");
                    ended.may_pass = true;
                }
                (Some(Renewed::default()), why)
            }
            Err(NotRenewed::Unknown(text)) => (None, text),
            Err(NotRenewed::Refused) => {
                let text = "the identity provider does not renew this session any more";
                (None, text.into())
            }
        };
        ended.why = text;
        let mut id = None;
        if let (Some(new), Some(refresh)) = (new, &mut s.refresh) {
            refresh.sent = false;
            // Some providers give none: the one there is stays.
            if let Some(next) = new.refresh_token {
                refresh.token = next;
            }
            id = new.id_token;
        } else {
            s.refresh = None;
        }
        self.store(lock, s, &s.shown(), true);
        Ok(id)
    }

    /// A session at `to` for the one kept here, which is the person's own. `need` as in [`exchange`].
    async fn switched_to(&self, c: &Client, to: &Name, need: bool) -> Result<Made, ApiError> {
        let of = self.read().map_err(settled)?.organization;
        let (path, body) = switch_request(&of, to, None)?;
        let shown = self.token(c, &path, None).await?;
        match ask(c, &path, &body, Some(&shown.token), None, need).await {
            // Refused before its time: renewed once, as for any request.
            Err(e) if e.status == 401 => {
                let shown = self.token(c, &path, Some(&shown)).await?;
                ask(c, &path, &body, Some(&shown.token), None, need).await
            }
            answer => answer,
        }
    }

    /// The session that the switch `s` is made of, if it is still the same person's at the same organization.
    fn home_of(&self, s: &Session, home: &Home) -> Result<Arc<Self>, String> {
        let place = {
            let mut place = locked(&self.home);
            let kept = place.take().filter(|kept| kept.name == home.session);
            let new = || Self::new(self.dir.clone(), home.session.clone());
            place
                .insert(kept.unwrap_or_else(|| Arc::new(new())))
                .clone()
        };
        let of = place.read()?;
        if of.home.is_some()
            || of.organization != home.organization
            || of.cluster != s.cluster
            || !of.whose.is(&s.whose)
        {
            return Err(format!(
                "the session {} was made of the session {}, which is another one now: remove it \
                 (`torngat --session {} logout`) and go there again",
                self.name, home.session, self.name
            ));
        }
        Ok(place)
    }

    /// Has the API take the session for longer, for a new token of the provider; or makes another switch, of what
    /// this one was made of, and ends the old one. What came of it is stored. Without that, `s`
    /// stays as it was, and says why in `ended`.
    async fn renew(
        &self,
        c: &Client,
        lock: &File,
        s: &mut Session,
        refused: Option<&Shown>,
        ended: &mut Ended,
    ) -> Result<(), String> {
        let lasted = s.lasts(Duration::ZERO, refused);
        let mut id = None;
        if !s.is_switch() {
            let unspent = locked(&self.unspent).take();
            id = unspent.filter(|id| !s.is_over() && issuer::is_ours(s, id));
        }
        let mut kept = id.is_some();
        let made = loop {
            let asked = if let Some(home) = &s.home {
                let home = self.home_of(s, home)?;
                // Boxed: it renews that session by this same function.
                Box::pin(home.switched_to(c, &s.organization, !lasted)).await
            } else if let Some(by) = s.by_key() {
                by.switched_to(c, &s.organization, !lasted).await
            } else {
                if id.is_none() {
                    id = self.new_token(lock, s, ended).await?;
                }
                let Some(token) = &id else {
                    return Ok(());
                };
                let grant = Grant::Renewal { session: &s.token };
                exchange(c, &s.organization, token, &grant, !lasted).await
            };
            let e = match asked {
                Ok(made) => break made,
                Err(e) => e,
            };
            // One that was kept may have ended since, or be older than another command's. No token
            // renews a session that is over.
            if matches!(e.status, 400 | 401) && !e.settled && std::mem::take(&mut kept) {
                id = None;
                continue;
            }
            let what = if s.is_switch() {
                "gives no new session"
            } else {
                "does not renew the session"
            };
            ended.why = format!("the API {what} ({e})");
            // Said here, not by the API.
            ended.home_is_over = s.home.is_some() && e.settled && e.status == 0;
            let lost = u32::from(e.status == MADE);
            let lost = lost + self.lost.fetch_add(lost, Ordering::Relaxed);
            if is_for_later(&e) {
                // The next command can renew the session.
                ended.advice = Some("try again later");
                ended.may_pass = lost < MOST_LOST;
                *locked(&self.unspent) = id;
            } else if e.status != 401 {
                // Only the API's own text says what helps.
                ended.advice = None;
            } else if e.settled && s.refresh.take().is_some() {
                // Where that fails, the next command finds the same.
                let _ = self.write(lock, s);
            }
            return Ok(());
        };
        let old = s.clone();
        s.is_now(&made);
        if let (Whose::ServiceAccount(by), Some(key)) = (&mut s.whose, c.key()) {
            by.key = key.to_owned();
            s.of_another_key = false;
        }
        self.store(lock, s, &old.shown(), false);
        // Not one that the file still holds.
        if lasted && s.token != old.token && locked(&self.unwritten).is_none() {
            // Where that fails, it ends by itself within a minute.
            let _ = old.end(c, SHORT).await;
        }
        Ok(())
    }

    /// Refuses a sign-in at a provider to `organization` at the API of `c` where a session of another one, of
    /// another cluster, or that a passkey gave, is kept. A file that cannot be used is no reason: the sign-in
    /// replaces it. A folder that others can open is one: nothing is kept there.
    /// A session of the cluster `replaced` is one that the person agreed to replace.
    pub fn is_free_for(
        &self,
        c: &Client,
        organization: &Name,
        replaced: Option<&str>,
    ) -> Result<(), String> {
        self.has_folder()?;
        self.is_free(c, organization, replaced, None)?;
        match self.read().map(|s| s.whose) {
            Ok(Whose::LocalUser { .. }) => Err(self.taken("of a local user")),
            Ok(Whose::SuperAdmin {}) => Err(self.taken("of the super admin")),
            _ => Ok(()),
        }
    }

    /// With the sign-in to keep, also where the session kept is another person's.
    fn is_free(
        &self,
        c: &Client,
        organization: &Name,
        replaced: Option<&str>,
        new: Option<&Whose>,
    ) -> Result<(), String> {
        let other = match self.read() {
            Ok(s)
                if s.cluster != c.ca().cluster().to_string()
                    && replaced != Some(s.cluster.as_str()) =>
            {
                "of another cluster".to_owned()
            }
            Ok(s) if s.organization != *organization => {
                format!("of the organization {}", s.organization)
            }
            Ok(s) if s.by_key().is_some() => "of a service account".into(),
            Ok(s) if new.is_some_and(|new| !s.whose.is(new)) => match new {
                Some(Whose::SuperAdmin {}) => "that is not the super admin's".into(),
                _ => "of another person than the one who signed in now".into(),
            },
            _ => return Ok(()),
        };
        Err(self.taken(&other))
    }

    /// Where the session was made: the API's addresses and the cluster's CA. And the key that it is used
    /// beside, of a service account's.
    pub fn api(&self) -> Result<(Vec<String>, ClusterCa, Option<KeyFile>), String> {
        let s = self.read()?;
        let ca = ClusterCa::of(s.ca.as_bytes(), self.file("json"))?;
        let key = self.key_of(&s)?;
        Ok((s.apis, ca, key))
    }

    /// The session kept, if it can be used. Refused where a sign-in with `file` could never take its
    /// place, so that the person is not sent to the file's provider for nothing, or for a forger.
    pub fn kept_for(&self, file: &LoginFile) -> Result<Option<Session>, String> {
        let Ok(s) = self.read() else {
            return Ok(None);
        };
        if s.organization != file.organization {
            return Err(self.taken(&format!("of the organization {}", s.organization)));
        }
        if s.at_provider().is_none_or(|at| at.issuer != file.issuer) {
            return Err(self.taken("of another identity provider"));
        }
        Ok(Some(s))
    }

    /// Why a sign-in cannot have this name.
    fn taken(&self, other: &str) -> String {
        self.taken_by(other, "--session")
    }

    /// The same, where `option` gives the name.
    fn taken_by(&self, other: &str, option: &str) -> String {
        format!(
            "there is a session {} {other}: give this one another name with {option}, or remove \
             that one first with `torngat --session {} logout`",
            self.name, self.name
        )
    }

    /// Hands the provider's token `id` and the sign-in's `secret` to the API and keeps the session made for
    /// them, in place of the one there was ([`Place::is_free_for`]), which is ended. Else nothing is kept, and
    /// the API's reason is the error.
    pub async fn keep(
        &self,
        c: &Client,
        new: SignedIn,
        (id, secret): (&Secret, &Secret),
        replaced: Option<&str>,
    ) -> Result<Told, String> {
        make_folder_of(&self.file("json"))?;
        self.has_folder()?;
        let lock = self.lock(LOCK_WAIT).await?.ok_or_else(|| self.in_use())?;
        let whose = Whose::Provider(new.provider);
        self.is_free(c, &new.organization, replaced, Some(&whose))?;
        let grant = Grant::ProviderToken {
            client: "cli",
            secret,
        };
        let made = exchange(c, &new.organization, id, &grant, true).await;
        let made = made.map_err(|e| {
            if is_for_later(&e) {
                format!("this sign-in is not kept: {e}: try again later")
            } else {
                format!("this sign-in is not kept, the API does not take it: {e}")
            }
        })?;
        let s = Session::of(c, new.organization, whose, new.refresh, &made);
        self.put(c, &lock, &s).await?;
        made.told(&s)
    }

    /// Refuses a sign-in as the `account` of `organization` at the API of `c` where another session is kept, as
    /// [`Place::is_free_for`]. Which local user signs in is known only once they did.
    pub fn is_free_for_account(
        &self,
        c: &Client,
        organization: &Name,
        account: Account,
    ) -> Result<(), String> {
        self.has_folder()?;
        match account {
            Account::SuperAdmin => self.is_free(c, organization, None, Some(&Whose::SuperAdmin {})),
            Account::User => {
                self.is_free(c, organization, None, None)?;
                match self.read() {
                    Ok(s) if !matches!(s.whose, Whose::LocalUser { .. }) => {
                        Err(self.taken("that is not a local user's"))
                    }
                    _ => Ok(()),
                }
            }
        }
    }

    /// Hands the `code` for a passkey of the `account` and the `secret` that it was asked with to the API, and
    /// keeps the session made for them, as [`Place::keep`].
    pub async fn keep_by_passkey(
        &self,
        c: &Client,
        (organization, account): (&Name, Account),
        code: &Secret,
        secret: &Secret,
    ) -> Result<Told, NotSignedIn> {
        #[derive(Serialize)]
        struct Redeem<'a> {
            code: &'a Secret,
            secret: &'a Secret,
        }
        let no = NotSignedIn::ByAny;
        make_folder_of(&self.file("json")).map_err(no)?;
        self.has_folder().map_err(no)?;
        let lock = self.lock(LOCK_WAIT).await.map_err(no)?;
        let lock = lock.ok_or_else(|| no(self.in_use()))?;
        self.is_free_for_account(c, organization, account)
            .map_err(no)?;
        let path = redeem_path(organization, account);
        // With room for the longest code that is waited for, so that no part is left behind.
        let mut body = Zeroizing::new(Vec::with_capacity(16 << 10));
        serde_json::to_writer(&mut *body, &Redeem { code, secret })
            .map_err(|e| no(e.to_string()))?;
        let made = ask(c, &path, &Bytes::from_owner(body), None, None, true).await;
        let made = made.map_err(|e| {
            let why = format!("no session was given for this passkey: {e}");
            // Anybody on this machine can send a code that does not hold.
            if is_for_later(&e) || matches!(e.status, 400 | 401) {
                NotSignedIn::ByThis(why)
            } else {
                no(why)
            }
        })?;
        let whose = match account {
            Account::SuperAdmin => Whose::SuperAdmin {},
            Account::User => Whose::LocalUser {
                uid: made.answer.who["subject"].as_str().unwrap_or("").into(),
                user_name: made.answer.who["user_name"].as_str().map(Into::into),
            },
        };
        let s = Session::of(c, organization.clone(), whose, None, &made);
        // Another local user than the one whose session is here. Theirs, just made, is not left behind.
        let is_free = match &s.whose {
            Whose::LocalUser { uid, .. } if uid.is_empty() => {
                Err("the API's answer does not say which user signed in".into())
            }
            whose => self.is_free(c, organization, None, Some(whose)),
        };
        if let Err(why) = is_free {
            return Err(no(s.given_up(c, why).await));
        }
        self.put(c, &lock, &s).await.map_err(no)?;
        made.told(&s).map_err(no)
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Whether the session kept is a super admin's.
    fn is_the_super_admin_s(&self) -> bool {
        self.read()
            .is_ok_and(|s| matches!(s.whose, Whose::SuperAdmin {}))
    }

    /// Says so where the session is a super admin's: it can do everything, and is no person's.
    pub fn say_if_super_admin(&self) -> Result<(), String> {
        let s = self.read()?;
        if matches!(s.whose, Whose::SuperAdmin {}) {
            let until = s.until.to_offset(time::UtcOffset::UTC);
            eprintln!(
                "as the super admin of {}, until {:02}:{:02} UTC",
                s.organization,
                until.hour(),
                until.minute()
            );
        }
        Ok(())
    }

    /// Goes to the organization `to` with the session `home`, and keeps the session made there, in place of
    /// an earlier one of the same: for whom and until when.
    async fn keep_switch(&self, c: &Client, home: &Self, to: &Name) -> Result<Told, String> {
        let of = home.read()?;
        if of.is_switch() {
            return Err(format!(
                "the session {} is at another organization than your own already, and no other is \
                 reached from there: choose the one at your own with --session",
                home.name
            ));
        }
        // Before the lock: this command takes that of `home` too.
        if self.name == home.name {
            return Err(self.taken_by("that you go from", "--as"));
        }
        let lock = self.lock(LOCK_WAIT).await?.ok_or_else(|| self.in_use())?;
        let from = Home {
            session: home.name.clone(),
            organization: of.organization.clone(),
        };
        if let Some(there) = self.read_if_there()? {
            if there.cluster != of.cluster {
                return Err(self.taken_by(&there.of_another_cluster(), "--as"));
            }
            if there.organization != *to || there.home.as_ref() != Some(&from) {
                return Err(self.taken_by("that is not one of these", "--as"));
            }
        }
        let made = home.switched_to(c, to, true).await;
        let made = made.map_err(|e| format!("no session at {to}: {e}"))?;
        let s = Session {
            organization: to.clone(),
            token: made.token.clone(),
            until: made.until,
            ends: None,
            refresh: None,
            home: Some(from),
            ..of
        };
        self.put(c, &lock, &s).await?;
        made.told(&s)
    }

    /// Goes to the organization `to` as `by` says, whose key `c` proves, and keeps the session made there, in
    /// place of an earlier one of the same: for whom and until when.
    async fn keep_switch_by_key(&self, c: &Client, by: ByKey, to: &Name) -> Result<Told, String> {
        make_folder_of(&self.file("json"))?;
        self.has_folder()?;
        let lock = self.lock(LOCK_WAIT).await?.ok_or_else(|| self.in_use())?;
        let cluster = c.ca().cluster().to_string();
        let whose = Whose::ServiceAccount(by.clone());
        if let Some(there) = self.read_if_there()?
            && (there.organization != *to || !there.whose.is(&whose) || there.cluster != cluster)
        {
            return Err(self.taken_by("that is not one of these", "--as"));
        }
        let made = by.switched_to(c, to, true).await;
        let made = made.map_err(|e| format!("no session at {to}: {e}"))?;
        let s = Session {
            version: VERSION,
            ca: c.ca().pem().to_owned(),
            cluster,
            of_another_key: false,
            apis: c.addresses(),
            organization: to.clone(),
            whose,
            token: made.token.clone(),
            until: made.until,
            ends: None,
            refresh: None,
            home: None,
        };
        self.put(c, &lock, &s).await?;
        made.told(&s)
    }

    /// Writes the new session `s`, and ends the one there was, at the same cluster. One that cannot be written
    /// is ended itself.
    async fn put(&self, c: &Client, lock: &File, s: &Session) -> Result<(), String> {
        // Also from a file that others can open: somebody may have its token. Another cluster gets none.
        let old = self.bytes_if(own).and_then(|bytes| self.parse(&bytes));
        let old = old.ok().filter(|old| old.cluster == s.cluster);
        if let Err(why) = self.write(lock, s) {
            // What was written of it.
            let _ = remove(&self.file("new"));
            return Err(s.given_up(c, why).await);
        }
        if let Some(old) = old
            && let Err(e) = old.end(c, SHORT).await
            && let Some(good) = old.still_good()
        {
            eprintln!(
                "note: the API did not end the session {} that there was before: {}. {good}",
                self.name,
                output::one_line(&e.text)
            );
        }
        Ok(())
    }

    /// Removes the session, whatever its file holds, and what a command cut short left of it. What it
    /// was: also from a file that others can open, as somebody may have. One that cannot be read is
    /// removed too, and is an error: a session may live on. Another command that changes it is waited for as long as `wait`.
    async fn remove(&self, wait: Duration) -> Result<Option<Session>, String> {
        let has = |kind| self.file(kind).path().exists();
        if !has("json") && !has("new") {
            return Err(self.missing());
        }
        // A renewal that runs now would write the file again.
        let there = |e| format!("{e}. The session's file is still there");
        let lock = self.lock(wait).await.map_err(there)?;
        let _lock = lock.ok_or_else(|| there(self.in_use()))?;
        let (held_one, bytes) = (has("json"), self.bytes_if(own));
        remove(&self.file("new"))?;
        remove(&self.file("json"))?;
        // Format 1 is from before there were sessions at the API.
        if bytes.as_ref().is_ok_and(|b| format_of(b) == Some(1)) {
            return Ok(None);
        }
        match bytes.and_then(|bytes| self.parse(&bytes)) {
            Ok(held) => Ok(Some(held)),
            Err(_) if held_one => Err(format!(
                "the session {} is removed from this machine, but its file could not be read: \
                 nothing was ended at the API",
                self.name
            )),
            Err(_) => Ok(None),
        }
    }

    /// Ends `s`, whose file is removed, at the API: at the addresses `given`, or its own.
    async fn sign_out(&self, s: Session, given: Option<&[String]>) -> Result<(), String> {
        let ca = ClusterCa::of(s.ca.as_bytes(), self.file("json"))?;
        let apis = given.unwrap_or(&s.apis);
        let key = s.key("the session could be ended only with it");
        let ended = match key.and_then(|key| Client::anonymous(apis, key, ca)) {
            Ok(c) => s.end(&c, LONG).await,
            Err(e) => Err(local(e)),
        };
        let Some(good) = s.still_good() else {
            if let Err(e) = ended
                && e.status == 0
            {
                eprintln!(
                    "note: the session {} has ended by this machine's clock, and the API was \
                     not reached to end it: {e}",
                    self.name
                );
            }
            return Ok(());
        };
        ended.map_err(|e| {
            format!(
                "the session {} is removed from this machine, but the API did not end it: {e}. {good}",
                self.name
            )
        })
    }
}

/// Has the lock `file`; `None` if another command still has it after `wait`. The lock's file stays: one that is
/// removed could be held by one command and made again by the next.
async fn lock_file(file: &FileArg, wait: Duration) -> Result<Option<File>, String> {
    let failed = |e| format!("cannot lock {file}: {e}");
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(file.path())
        .map_err(failed)?;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(Some(lock)),
            Err(TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(failed(e)),
        }
    }
}

/// Puts `bytes` in `file` in one step, by way of `new` beside it. Its lock is held.
fn replace_file(file: &FileArg, new: &FileArg, bytes: &[u8]) -> Result<(), String> {
    // One that a command cut short left there.
    remove(new)?;
    write_new_private(new, bytes)?;
    let folder = file.path().parent().unwrap_or(file.path());
    std::fs::rename(new.path(), file.path())
        .and_then(|()| File::open(folder)?.sync_all())
        .map_err(|e| format!("cannot write {file}: {e}"))
}

/// Removes `file` if it is there.
fn remove(file: &FileArg) -> Result<(), String> {
    match std::fs::remove_file(file.path()) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("cannot remove {file}: {e}")),
        _ => Ok(()),
    }
}

/// Refuses what another user owns.
fn own(file: &FileArg, m: &std::fs::Metadata) -> Result<(), String> {
    if m.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("{file} belongs to another user: not used"));
    }
    Ok(())
}

/// Refuses what another user owns or may open.
fn private(file: &FileArg, m: &std::fs::Metadata, mode: &str) -> Result<(), String> {
    own(file, m)?;
    if m.mode() & 0o077 != 0 {
        return Err(format!(
            "{file} is open to other users: not used. Someone may have read the session: remove \
             it (`torngat logout`), set the mode to {mode} and sign in again"
        ));
    }
    Ok(())
}

/// Every session of `dir`, by its name.
fn places(dir: &std::path::Path) -> Result<Vec<Place>, String> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(|e| format!("cannot read {}: {e}", dir.display()))?,
    };
    let mut places: Vec<Place> = entries
        .filter_map(|e| {
            let file = e.ok()?.file_name();
            Name::new(file.to_str()?.strip_suffix(".json")?).ok()
        })
        .map(|name| Place::new(dir.to_owned(), name))
        .collect();
    places.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(places)
}

/// The one session of `dir`; `None` if there is none. A super admin's counts only where there is no other:
/// a person's commands go on as that person.
fn only(dir: &std::path::Path) -> Result<Option<Place>, String> {
    let mut places = places(dir)?;
    let names: Vec<_> = places.iter().map(|p| p.name.to_string()).collect();
    if places.len() > 1 {
        let of_people = |p: &Place| !p.is_the_super_admin_s();
        if places.iter().any(of_people) {
            places.retain(of_people);
        }
    }
    if places.len() > 1 {
        return Err(format!(
            "there are several sessions ({}): choose one with --session or TORNGAT_SESSION",
            names.join(", ")
        ));
    }
    Ok(places.pop())
}

/// Where the session of the `account` of `organization` is kept: by the name given, or the organization's as
/// that of any person, and the super admin's by one that no person's session has.
pub(crate) fn of_account(
    cli: &Cli,
    organization: &Name,
    account: Account,
) -> Result<Place, String> {
    let name = match (&cli.session, account) {
        (Some(name), _) => name.clone(),
        (None, Account::User) => organization.clone(),
        (None, Account::SuperAdmin) => Name::new(format!("{organization}-super-admin")).map_err(|_| {
            format!("the name of {organization} is too long to name the session after: give --session NAME")
        })?,
    };
    Ok(Place::new(config_file("sessions")?, name))
}

/// Who acts.
pub(crate) enum Chosen {
    Session(Box<Place>),
    /// The current one, for its own organization; for another one, a session that goes with it.
    Current(Box<Place>, Name),
    /// Whose key is in the file given, or in the one of the default place, which is not there.
    KeyFile,
    /// The one of the default place: for the operators' API.
    AdministratorKey,
}

/// Who acts: the session or the key file given, of both the one of the option before the one of the
/// variable; else the current session, else the administrator's key of the default place, else the only session.
pub(crate) fn chosen(cli: &Cli) -> Result<Chosen, String> {
    let key = match (&cli.session, &cli.key_file) {
        (Some(_), Some(_)) => match (cli.session_option, cli.key_option) {
            (true, true) => return Err("give --session or --key-file, not both".into()),
            (false, false) => {
                let why = "TORNGAT_SESSION and TORNGAT_KEY_FILE are both set: unset one, or give \
                           --session or --key-file";
                return Err(why.into());
            }
            (_, key) => key,
        },
        (Some(_), None) => false,
        (None, Some(_)) => true,
        (None, None) if let Some(current) = cli.acts_with() => {
            let current = current.clone()?;
            let place = Box::new(current.place()?);
            return Ok(Chosen::Current(place, current.organization));
        }
        (None, None) if config_file("admin.pem")?.exists() => return Ok(Chosen::AdministratorKey),
        (None, None) => false,
    };
    if key {
        return Ok(Chosen::KeyFile);
    }
    let session = named_or_only(cli)?;
    Ok(session.map_or(Chosen::KeyFile, |s| Chosen::Session(Box::new(s))))
}

/// The session that asks the customers' API beside an administrator's key.
pub(crate) fn the_only() -> Result<Place, String> {
    only(&config_file("sessions")?)?.ok_or_else(|| {
        "an administrator's key does nothing in a customer's organization, and there is no session: \
         sign in with `torngat login`, or give a service account's key with --key-file. Nothing was \
         sent"
            .into()
    })
}

fn named_or_only(cli: &Cli) -> Result<Option<Place>, String> {
    let dir = config_file("sessions")?;
    match &cli.session {
        Some(name) => Ok(Some(Place::new(dir, name.clone()))),
        None => only(&dir),
    }
}

/// Removes the session's file, whatever the API says, and ends the session there. Of the current session
/// what says that it is stays, so that no other one takes its place by itself.
pub(crate) async fn logout(cli: &Cli) -> Result<(), String> {
    let (current, place) = match (&cli.session, &cli.current) {
        (None, Some(current)) => {
            let current = current.as_ref().map_err(Clone::clone)?;
            (Some(current), current.place_to_remove()?)
        }
        (_, current) => {
            let place = named_or_only(cli)?.ok_or("there is no session")?;
            let current = current.as_ref().and_then(|c| c.as_ref().ok());
            (current.filter(|c| c.is_kept_in(&place)), place)
        }
    };
    let removed = place.remove(LOCK_WAIT).await;
    if let Some(current) = current
        && !place.file("json").path().exists()
    {
        current.say_removed();
    }
    if let Some(s) = removed? {
        let given = cli.api_given.then_some(&cli.api[..]);
        place.sign_out(s, given).await?;
    }
    print(&format!("session {} removed\n", place.name));
    Ok(())
}

#[derive(clap::Args, Debug)]
pub(crate) struct SwitchArgs {
    /// The organization to switch to
    #[arg(value_name = "ORG", value_parser = crate::common::parse_name, required_unless_present = "none")]
    organization: Option<Name>,
    /// The name to keep the session there by, which is made anew. Default: the organization's
    #[arg(long = "as", value_name = "NAME", value_parser = crate::common::parse_name)]
    name: Option<Name>,
    /// Have no current session: commands choose one as before the first switch
    #[arg(long, conflicts_with_all = ["organization", "name"])]
    none: bool,
}

#[derive(clap::Args, Debug)]
pub(crate) struct ImpersonateArgs {
    /// The service account of the other organization to act as, which trusts the key's: ORG/ACCOUNT
    #[arg(value_name = "ORG/ACCOUNT", value_parser = crate::service_account::parse_account)]
    target: AccountName,
    /// The organization that the key's service account is of
    #[arg(long, value_name = "ORG", value_parser = crate::common::parse_name)]
    from: Name,
    /// The external ID that your organization has for the other one (`torngat service-account
    /// external-org show`)
    #[arg(long, value_parser = crate::service_account::parse_external_id)]
    external_id: ExternalId,
    /// The name to keep the session there by. Default: the organization's
    #[arg(long = "as", value_name = "NAME", value_parser = crate::common::parse_name)]
    name: Option<Name>,
}

/// Where the session at `to` is kept.
fn kept_at(to: &Name, name: Option<&Name>) -> Result<Place, String> {
    Ok(Place::new(
        config_file("sessions")?,
        name.unwrap_or(to).clone(),
    ))
}

fn say_made(to: &Name, place: &Place, told: Told, with: &str) {
    let Told { subject, until, .. } = told;
    let text = format!(
        "at {to} as {subject}, session {}, until {until}, then renewed with {with}\n",
        place.name
    );
    print(&output::sanitize(text.as_bytes()));
}

/// `torngat service-account impersonate`: a session as a service account of another organization, for the
/// service account whose key is chosen.
pub(crate) async fn impersonate(c: &Client, cli: &Cli, a: &ImpersonateArgs) -> Result<(), String> {
    const BY_KEY: &str = "this needs the key of a service account (--key-file), not a session";
    let c = c.customer()?;
    if c.session().is_some() {
        return Err(BY_KEY.into());
    }
    let (to, account) = (&a.target.org, &a.target.account);
    let place = kept_at(to, a.name.as_ref())?;
    let file = std::path::absolute(key_file(cli)?.path());
    let by = ByKey {
        key_file: file.map_err(|e| format!("cannot tell where the key file is: {e}"))?,
        key: c.key().ok_or(BY_KEY)?.to_owned(),
        organization: a.from.clone(),
        act_as: ActAs {
            account: account.clone(),
            reference: a.external_id.clone(),
        },
    };
    let told = place.keep_switch_by_key(c, by, to).await?;
    say_made(to, &place, told, "the key file, which stays where it is");
    Ok(())
}

pub(crate) async fn whoami(c: &Client, organization: Option<&Name>) -> Result<(), String> {
    let is_operators =
        organization.is_some_and(|o| torngat_api::tenancy::is_on_operators_side(o.as_str()));
    let c = if is_operators { c } else { c.customer()? };
    let path = match (organization, c.session()) {
        (Some(organization), _) => whoami_path(organization),
        (None, Some(session)) => whoami_path(&session.read()?.organization),
        (None, None) => return Err("with a key file, give --organization".into()),
    };
    print_json(&parse(&c.request("GET", &path, None).await?)?);
    // What the API answers is the end of the provider's token, which is not when they sign in again.
    if let (None, Some(session)) = (organization, c.session())
        && let Some(ends) = session.read()?.renewed_until()
    {
        let ends = ends.format(&Rfc3339).map_err(|e| e.to_string())?;
        eprintln!("note: the session {} is renewed until {ends}", session.name);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_not_in_debug() {
        let secret: Secret = serde_json::from_str(r#""hidden""#).unwrap();
        assert_eq!(secret.expose(), "hidden");
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
    }

    #[test]
    fn the_waits_for_a_busy_api_double_to_a_bound_with_a_random_part() {
        let second = Duration::from_secs(1);
        let wait = |tries, random| busy_wait(second, tries, random, LONG).unwrap();
        for (tries, least) in [(0, 1), (1, 2), (2, 4), (3, 8), (4, 8), (u32::MAX, 8)] {
            assert_eq!(wait(tries, 0), least * second);
            assert_eq!(wait(tries, 255), 2 * least * second);
        }
        assert_eq!(busy_wait(second, 1, 0, second), None);
        assert_eq!(busy_wait(Duration::MAX, 9, 0, LONG), Some(MAX_BUSY_WAIT));
        assert_eq!(busy_wait(Duration::ZERO, 0, 0, LONG), Some(second));
        assert_eq!(busy_wait(Duration::ZERO, 0, 0, Duration::ZERO), None);
    }

    #[test]
    fn the_pauses_between_renewals_grow_to_a_minute() {
        let pauses = [0, 1, 2, 5, 6, u32::MAX].map(|n| renewal_pause(n).as_secs());
        assert_eq!(pauses, [1, 2, 4, 32, 60, 60]);
    }

    #[tokio::test]
    async fn logout_says_that_the_file_is_there_when_another_command_holds_it() {
        let dir = tempfile::tempdir().unwrap();
        let place = Place::new(dir.path().to_owned(), Name::new("acme").unwrap());
        let file = place.file("json");
        std::fs::write(file.path(), "{}").unwrap();
        let _lock = place.lock(Duration::ZERO).await.unwrap().unwrap();
        let e = place.remove(Duration::ZERO).await.err().unwrap();
        assert!(e.contains("another torngat command"), "{e}");
        assert!(e.ends_with("is still there"), "{e}");
        assert!(file.path().exists());
    }

    /// Another command that renews an ended session may be done a little later; a session that is not
    /// there stays so.
    #[tokio::test(start_paused = true)]
    async fn a_renewal_by_another_command_may_pass() {
        let ca = torngat_pki::Ca::generate().unwrap();
        let ca = ClusterCa::of(ca.cert_pem().as_bytes(), FileArg::default("ca".into())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(dir.path(), private).unwrap();
        let place = || Place::new(dir.path().to_owned(), Name::new("acme").unwrap());
        let apis = ["https://127.0.0.1:1".to_owned()];
        let held = Session {
            version: VERSION,
            ca: ca.pem().into(),
            cluster: String::new(),
            of_another_key: false,
            apis: apis.to_vec(),
            organization: Name::new("acme").unwrap(),
            whose: Whose::Provider(AtProvider {
                issuer: "https://idp.test".into(),
                client_id: "torngat-cli".into(),
                subject: "ada".into(),
            }),
            token: Secret::new("t".into()),
            until: OffsetDateTime::UNIX_EPOCH,
            ends: Some(OffsetDateTime::now_utc() + time::Duration::HOUR),
            refresh: None,
            home: None,
        };
        let lock = place().lock(Duration::ZERO).await.unwrap().unwrap();
        place().write(&lock, &held).unwrap();
        let c = Client::signed_in((&apis, &[]), place(), None, ca).unwrap();
        let asked = async || {
            let answer = c.request("GET", "/v1/orgs/acme/projects", None).await;
            answer.unwrap_err()
        };
        let e = asked().await;
        assert!(e.may_pass() && e.text.contains("is renewing"), "{e}");

        // A provider that is not reached: asked less and less often, once a minute in the end.
        let refresh = Refresh {
            token: Secret::new("r".into()),
            sent: false,
            token_endpoint: "https://127.0.0.1:1/token".into(),
            scopes: Vec::new(),
            client_secret: None,
            issuer_ca: Some(held.ca.clone()),
        };
        let renewed = Session {
            refresh: Some(refresh),
            ..held.clone()
        };
        place().write(&lock, &renewed).unwrap();
        drop(lock);
        let begun = tokio::time::Instant::now();
        while begun.elapsed() < Duration::from_secs(600) {
            let e = asked().await;
            assert!(e.may_pass() && e.text.contains("try again later"), "{e}");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let failed = |p: &Place| locked(&p.failed).as_ref().map(|f| f.before + 1);
        let tries = failed(c.session().unwrap()).unwrap();
        assert!((12..=18).contains(&tries), "{tries}");

        // Past the end that the sign-in had, a pause is not waited out.
        let over = Session {
            ends: Some(OffsetDateTime::now_utc() - time::Duration::SECOND),
            ..renewed
        };
        let lock = place().lock(Duration::ZERO).await.unwrap().unwrap();
        place().write(&lock, &over).unwrap();
        drop(lock);
        let until = tokio::time::Instant::now() + Duration::from_secs(60);
        locked(&c.session().unwrap().failed).as_mut().unwrap().until = until;
        let e = asked().await;
        assert!(!e.may_pass() && e.text.contains("sign in again"), "{e}");

        // The person signed in without a renewal, long ago.
        let lock = place().lock(Duration::ZERO).await.unwrap().unwrap();
        place().write(&lock, &held).unwrap();
        drop(lock);
        tokio::time::sleep(Duration::from_secs(60)).await;
        let e = asked().await;
        assert!(!e.may_pass() && e.text.contains("sign in again"), "{e}");
        std::fs::remove_file(place().file("json").path()).unwrap();
        let e = asked().await;
        assert!(!e.may_pass() && e.text.contains("sign in first"), "{e}");
    }

    #[test]
    fn a_path_with_dots_is_not_of_the_organization() {
        let acme = Name::new("acme").unwrap();
        for path in [
            "/v1/orgs/acme",
            "/v1/orgs/acme?a=/../b",
            "/v1/orgs/acme/projects/a..b/x.y",
        ] {
            assert!(is_below(&acme, path), "{path}");
        }
        for path in [
            "/v1/orgs/acme2",
            "/v1/orgs/acme/../other/projects",
            "/v1/orgs/acme/./projects",
            "/v1/orgs/acme/%2e%2E/other",
            "/v1/orgs/acme/.%2e",
            "/v1/orgs/acme/x%2F..%2fother",
            "/v1/orgs/acme/..%5cother",
            "/v1/orgs/acme/..\\other",
        ] {
            assert!(!is_below(&acme, path), "{path}");
        }
    }
}
