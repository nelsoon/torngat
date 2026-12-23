//! A person's sign-in, kept between commands: `~/.config/torngat/sessions/<name>.json`.
//!
//! Whoever reads the file is that person until the sign-in ends, so it is a key file: 0600 in a
//! 0700 directory, refused if wider or another user's, replaced in one step, and what it holds is
//! never printed.
//!
//! The API alone knows until when it takes a token (its age limit, its clock), and says so
//! (`whoami`). The token is renewed a little before that, whatever its own end says. Two commands
//! at once renew it once: whoever changes or removes the file holds `<name>.lock` and reads the
//! file again first. A provider may take each refresh token only once, so a new one is stored
//! before anything else is asked.
//!
//! A session is of one cluster, whose CA certificate it holds: with another cluster's address and CA,
//! nothing is sent, neither to its API nor to the provider.

use std::fs::{File, TryLockError};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use torngat_oidc::Unverified;
use zeroize::Zeroizing;

use crate::Cli;
use crate::common::{config_file, make_folder_of, parse, print, print_json, write_new_private};
use crate::http::{ApiError, Client, ClusterCa, TIMEOUT, local};
use crate::issuer::{self, NotRenewed};
use crate::login_file::LoginFile;
use crate::output::FileArg;

/// The file's format.
const VERSION: u32 = 1;
/// Largest file: a token has at most 16 KiB.
const MAX_FILE: usize = 64 << 10;
/// How long before its end a token is renewed.
const EARLY: Duration = Duration::from_secs(60);
/// The longest wait for another command that renews the same session.
const LOCK_WAIT: Duration = Duration::from_secs(60);

/// A token, erased when dropped and never shown. Two are compared only to see whether this person's
/// own file changed, so not in constant time: nobody else can choose or time it.
#[derive(PartialEq, Eq)]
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
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    version: u32,
    /// The certificate (PEM) of the cluster's CA, which the API is verified against.
    ca: String,
    /// Its fingerprint, which names the cluster.
    #[serde(skip)]
    pub cluster: String,
    /// The API's addresses at the sign-in: used when none is given.
    pub apis: Vec<String>,
    organization: Name,
    pub issuer: String,
    pub client_id: String,
    /// The provider's ID token: what the API takes.
    pub token: Secret,
    /// Until when the API takes it, as it said; `null` until it was asked.
    #[serde(with = "time::serde::rfc3339::option")]
    until: Option<OffsetDateTime>,
    /// What a new token is asked with; absent: the session ends with its token.
    refresh: Option<Refresh>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refresh {
    pub token: Secret,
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
    pub issuer: String,
    pub client_id: String,
    pub token: Secret,
    pub refresh: Option<Refresh>,
}

impl Session {
    /// `bytes` as a session. An error never shows them.
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Format {
            version: u32,
        }
        const BAD: &str = "is not a session file: sign in again";
        let bad = |_| BAD;
        let Format { version } = serde_json::from_slice(bytes).map_err(bad)?;
        if version != VERSION {
            return Err(format!(
                "has format {version}, and this torngat reads {VERSION}: sign in again"
            ));
        }
        let mut read: Self = serde_json::from_slice(bytes).map_err(bad)?;
        let ca = ClusterCa::of(read.ca.as_bytes(), FileArg::default(PathBuf::new()));
        read.cluster = ca.map_err(|_| BAD)?.cluster().to_string();
        Ok(read)
    }

    /// Whether it was made with all that a person is shown of `file`.
    pub fn was_made_with(&self, file: &LoginFile) -> bool {
        self.cluster == file.ca_fingerprint
            && self.apis == file.apis
            && self.organization == file.organization
            && self.issuer == file.issuer
            && self.client_id == file.client_id
    }

    /// Whether the API takes the token for longer than `ahead`, and has not `refused` it.
    fn lasts(&self, ahead: Duration, refused: Option<&Secret>) -> bool {
        refused != Some(&self.token)
            && self
                .until
                .is_some_and(|until| OffsetDateTime::now_utc() + ahead < until)
    }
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

/// Who the API takes the bearer of `token` for, and until when.
async fn ask_api(
    c: &Client,
    organization: &Name,
    token: &Secret,
) -> Result<(Value, OffsetDateTime), ApiError> {
    let path = whoami_path(organization);
    let get = http::Method::GET;
    let answer = c.rounds(&get, &path, None, TIMEOUT, Some(token)).await?;
    let who = parse(&answer.bytes().await?).map_err(local)?;
    let until = who["until"]
        .as_str()
        .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        .ok_or_else(|| local("the API did not say until when it takes the token".into()))?;
    Ok((who, until))
}

fn whoami_path(organization: &Name) -> String {
    format!("/v1/orgs/{organization}/whoami")
}

/// Where a session is kept. The file is read again for each request, so that what another command
/// renewed or removed is seen.
#[derive(Debug)]
pub struct Place {
    dir: PathBuf,
    name: Name,
    /// A renewal gave nothing: this command asks for no other.
    gave_up: AtomicBool,
    /// This command renewed a token that the API refused: it does that once.
    renewed_refused: AtomicBool,
    /// A token that the API just took, of which this machine's clock says that it has ended: the
    /// clock is wrong, and the token is sent until the API refuses it.
    taken: Mutex<Option<Secret>>,
}

impl Place {
    pub fn new(dir: PathBuf, name: Name) -> Self {
        Self {
            dir,
            name,
            gave_up: AtomicBool::new(false),
            renewed_refused: AtomicBool::new(false),
            taken: Mutex::new(None),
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
        let file = self.file("json");
        let failed = |file: &FileArg, e: std::io::Error| match e.kind() {
            ErrorKind::NotFound => self.missing(),
            _ => format!("cannot read {file}: {e}"),
        };
        if !self.has_folder()? {
            return Err(self.missing());
        }
        let open = File::open(file.path()).map_err(|e| failed(&file, e))?;
        private(
            &file,
            &open.metadata().map_err(|e| failed(&file, e))?,
            "0600",
        )?;
        // Its whole size at once: a buffer that grows leaves copies behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE + 1));
        open.take(MAX_FILE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| failed(&file, e))?;
        if bytes.len() > MAX_FILE {
            return Err(format!("{file} is too large for a session: sign in again"));
        }
        Session::parse(&bytes).map_err(|e| format!("{file} {e}"))
    }

    /// Waits until no other command changes the session. The lock's file stays: one that is removed
    /// could be held by one command and made again by the next.
    async fn lock(&self) -> Result<File, String> {
        let file = self.file("lock");
        let failed = |e| format!("cannot lock {file}: {e}");
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(file.path())
            .map_err(failed)?;
        let deadline = tokio::time::Instant::now() + LOCK_WAIT;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(lock),
                Err(TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(format!(
                        "another torngat command is renewing the session {}: try again",
                        self.name
                    ));
                }
                Err(TryLockError::Error(e)) => return Err(failed(e)),
            }
        }
    }

    /// Replaces the file, in one step, with the lock held.
    fn write(&self, _lock: &File, session: &Session) -> Result<(), String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FILE));
        serde_json::to_writer(&mut *bytes, session).map_err(|_| "cannot write the session")?;
        if bytes.len() > MAX_FILE {
            return Err("the session is too large to be kept".into());
        }
        let (file, new) = (self.file("json"), self.file("new"));
        // One that a command cut short left there.
        remove(&new)?;
        write_new_private(&new, &bytes)?;
        std::fs::rename(new.path(), file.path())
            .and_then(|()| File::open(&self.dir)?.sync_all())
            .map_err(|e| format!("cannot write {file}: {e}"))
    }

    /// The token to send a request for `path` with: the one held, or a new one when the API takes
    /// it for less than [`EARLY`] or has `refused` it.
    pub async fn token(
        &self,
        c: &Client,
        path: &str,
        refused: Option<&Secret>,
    ) -> Result<Secret, String> {
        let usable = |s: &Session, ahead| s.lasts(ahead, refused) || self.is_taken(s, refused);
        let s = self.read_for(c, path)?;
        if usable(&s, EARLY) {
            return Ok(s.token);
        }
        let lock = self.lock().await?;
        // Another command may have renewed it meanwhile, or put another session there.
        let mut s = self.read_for(c, path)?;
        let mut why = format!("the session {} has ended", self.name);
        if s.until
            .is_some_and(|until| until <= OffsetDateTime::now_utc())
        {
            why.push_str(" by this machine's clock");
        }
        // With a wrong clock, only the API can say whether another command's token still lasts: two
        // commands would else renew each other's for each request.
        let ask = s.until.is_none() || (self.clock_is_wrong() && !usable(&s, EARLY));
        if ask && refused != Some(&s.token) {
            self.ask_until(c, &lock, &mut s, &mut why).await?;
        }
        if !usable(&s, EARLY)
            && !self.gave_up.load(Ordering::Relaxed)
            && (refused != Some(&s.token) || !self.renewed_refused.swap(true, Ordering::Relaxed))
        {
            self.renew(c, &lock, &mut s, &mut why).await?;
            self.gave_up.store(!usable(&s, EARLY), Ordering::Relaxed);
        }
        if usable(&s, Duration::ZERO) {
            return Ok(s.token);
        }
        Err(format!("{why}: sign in again"))
    }

    /// The session, if it may be used for `path` at the API of `c`.
    fn read_for(&self, c: &Client, path: &str) -> Result<Session, String> {
        let s = self.read()?;
        if s.cluster != c.ca().cluster().to_string() {
            return Err(format!(
                "the session {} is of another cluster: its CA is not the one given. Nothing was \
                 sent. Leave --ca-file out, and unset TORNGAT_CA_FILE if it is set: the session \
                 has the certificate of its own cluster",
                self.name
            ));
        }
        if !is_below(&s.organization, path) {
            return Err(format!(
                "the session {} is of the organization {} and reaches nothing else: this needs \
                 the administrator's key (--key-file, without --session)",
                self.name, s.organization
            ));
        }
        Ok(s)
    }

    /// Whether the API took a token in this command that had ended by this machine's clock.
    fn clock_is_wrong(&self) -> bool {
        let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        taken.is_some()
    }

    fn is_taken(&self, s: &Session, refused: Option<&Secret>) -> bool {
        let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        refused != Some(&s.token) && taken.as_ref() == Some(&s.token)
    }

    /// Asks the API until when it takes the token of `s`, and stores it. A token that it refuses
    /// gets no `until`, and says `why`.
    async fn ask_until(
        &self,
        c: &Client,
        lock: &File,
        s: &mut Session,
        why: &mut String,
    ) -> Result<(), String> {
        let (_, until) = match ask_api(c, &s.organization, &s.token).await {
            Err(e) if e.status == 401 => {
                *why = format!("the API refuses the session's token ({e})");
                return Ok(());
            }
            answer => answer?,
        };
        s.until = Some(until);
        if !s.lasts(Duration::ZERO, None) {
            if !self.clock_is_wrong() {
                eprintln!(
                    "note: this machine's clock seems to be ahead: the API takes the session now, \
                     and the clock says that it has ended. Set the clock"
                );
            }
            let token = Secret(s.token.0.clone());
            *self.taken.lock().unwrap_or_else(PoisonError::into_inner) = Some(token);
        }
        self.write(lock, s)
    }

    /// Asks the provider for a new token and stores it. Without one, `s` keeps the token it has,
    /// and says `why`. The session is written once before: where it cannot be, the provider is not
    /// asked, as it may then take the old refresh token no more. A machine that stops between the
    /// provider's answer and the second write still loses the session.
    async fn renew(
        &self,
        c: &Client,
        lock: &File,
        s: &mut Session,
        why: &mut String,
    ) -> Result<(), String> {
        let Some(refresh) = &s.refresh else {
            return Ok(());
        };
        if let Err(text) = self.write(lock, s) {
            *why = text;
            return Ok(());
        }
        match issuer::renew(s, refresh).await {
            Ok(new) => {
                if let (Some(next), Some(refresh)) = (new.refresh_token, &mut s.refresh) {
                    refresh.token = next;
                }
                let renewed = new.id_token.is_some();
                if let Some(token) = new.id_token {
                    s.token = token;
                    s.until = None;
                }
                self.write(lock, s)?;
                if renewed {
                    return self.ask_until(c, lock, s, why).await;
                }
                *why = "the identity provider gave no new token for this session".into();
                Ok(())
            }
            Err(NotRenewed::Refused) => {
                *why = "the identity provider does not renew this session any more".into();
                s.refresh = None;
                self.write(lock, s)
            }
            Err(NotRenewed::Failed(text)) => {
                *why = text;
                Ok(())
            }
        }
    }

    /// Refuses a sign-in to `organization` at the API of `c` where a session of another one, or of
    /// another cluster, is kept. A file that cannot be used is no reason: the sign-in replaces it.
    /// A folder that others can open is one: nothing is kept there.
    /// A session of the cluster `replaced` is one that the person agreed to replace.
    pub fn is_free_for(
        &self,
        c: &Client,
        organization: &Name,
        replaced: Option<&str>,
    ) -> Result<(), String> {
        self.has_folder()?;
        self.is_free(c, organization, replaced, None)
    }

    /// With the sign-in to keep, also where the session kept is another person's.
    fn is_free(
        &self,
        c: &Client,
        organization: &Name,
        replaced: Option<&str>,
        new: Option<&SignedIn>,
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
            Ok(s) if new.is_some_and(|new| is_of_another(&s, new)) => {
                "of another person than the one who signed in now".into()
            }
            _ => return Ok(()),
        };
        Err(self.taken(&other))
    }

    /// Where the session was made: the API's addresses and the cluster's CA.
    pub fn api(&self) -> Result<(Vec<String>, ClusterCa), String> {
        let s = self.read()?;
        let ca = ClusterCa::of(s.ca.as_bytes(), self.file("json"))?;
        Ok((s.apis, ca))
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
        if s.issuer != file.issuer {
            return Err(self.taken("of another identity provider"));
        }
        Ok(Some(s))
    }

    /// Why a sign-in cannot have this name.
    fn taken(&self, other: &str) -> String {
        format!(
            "there is a session {} {other}: give this one another name with --session, or remove \
             that one first with `torngat --session {} logout`",
            self.name, self.name
        )
    }

    /// Keeps `new`, in place of the session there was ([`Place::is_free_for`]), if the API takes its token: for whom (its
    /// `subject`) and until when. Else nothing is kept, and the API's reason is the error.
    pub async fn keep(
        &self,
        c: &Client,
        new: SignedIn,
        replaced: Option<&str>,
    ) -> Result<(String, String), String> {
        let (who, until) = ask_api(c, &new.organization, &new.token)
            .await
            .map_err(|e| match e.status {
                0 => format!("this sign-in is not kept: {e}"),
                _ => format!("this sign-in is not kept, the API does not take it: {e}"),
            })?;
        make_folder_of(&self.file("json"))?;
        self.has_folder()?;
        let lock = self.lock().await?;
        self.is_free(c, &new.organization, replaced, Some(&new))?;
        let s = Session {
            version: VERSION,
            ca: c.ca().pem().to_owned(),
            cluster: c.ca().cluster().to_string(),
            apis: c.addresses(),
            organization: new.organization,
            issuer: new.issuer,
            client_id: new.client_id,
            token: new.token,
            until: Some(until),
            refresh: new.refresh,
        };
        self.write(&lock, &s)?;
        let until = until.format(&Rfc3339).map_err(|e| e.to_string())?;
        Ok((who["subject"].as_str().unwrap_or("?").into(), until))
    }

    /// Removes the session, whatever its file holds, and what a command cut short left of it.
    async fn remove(&self) -> Result<(), String> {
        let has = |kind| self.file(kind).path().exists();
        if !has("json") && !has("new") {
            return Err(self.missing());
        }
        // A renewal that runs now would write the file again.
        let _lock = self.lock().await?;
        remove(&self.file("new"))?;
        remove(&self.file("json"))
    }
}

/// Whether `new` is of another person than `kept`: a subject names one person at one issuer only. A
/// kept token that cannot be read is of nobody.
fn is_of_another(kept: &Session, new: &SignedIn) -> bool {
    let tokens = [&kept.token, &new.token];
    let [old, now] = tokens.map(|token| Unverified::parse(token.expose().as_bytes()));
    kept.issuer != new.issuer || matches!((old, now), (Ok(old), Ok(now)) if !now.same_subject(&old))
}

/// Removes `file` if it is there.
fn remove(file: &FileArg) -> Result<(), String> {
    match std::fs::remove_file(file.path()) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("cannot remove {file}: {e}")),
        _ => Ok(()),
    }
}

/// Refuses what another user owns or may open.
fn private(file: &FileArg, m: &std::fs::Metadata, mode: &str) -> Result<(), String> {
    if m.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("{file} belongs to another user: not used"));
    }
    if m.mode() & 0o077 != 0 {
        return Err(format!(
            "{file} is open to other users: not used. Someone may have read the session: remove \
             it (`torngat logout`), set the mode to {mode} and sign in again"
        ));
    }
    Ok(())
}

/// The one session of `dir`; `None` if there is none.
fn only(dir: PathBuf) -> Result<Option<Place>, String> {
    let entries = match std::fs::read_dir(&dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        entries => entries.map_err(|e| format!("cannot read {}: {e}", dir.display()))?,
    };
    let mut names: Vec<Name> = entries
        .filter_map(|e| {
            let file = e.ok()?.file_name();
            Name::new(file.to_str()?.strip_suffix(".json")?).ok()
        })
        .collect();
    if names.len() > 1 {
        names.sort();
        let names: Vec<_> = names.iter().map(ToString::to_string).collect();
        return Err(format!(
            "there are several sessions ({}): choose one with --session or TORNGAT_SESSION",
            names.join(", ")
        ));
    }
    Ok(names.pop().map(|name| Place::new(dir, name)))
}

/// The session to act with: the one named, else none if there is a key file, else the only one. Of
/// a session and a key file both given, the option goes before the variable.
pub(crate) fn chosen(cli: &Cli) -> Result<Option<Place>, String> {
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
        (None, None) => config_file("admin.pem")?.exists(),
    };
    if key { Ok(None) } else { named_or_only(cli) }
}

fn named_or_only(cli: &Cli) -> Result<Option<Place>, String> {
    let dir = config_file("sessions")?;
    match &cli.session {
        Some(name) => Ok(Some(Place::new(dir, name.clone()))),
        None => only(dir),
    }
}

pub(crate) async fn logout(cli: &Cli) -> Result<(), String> {
    let place = named_or_only(cli)?.ok_or("there is no session")?;
    place.remove().await?;
    print(&format!("session {} removed\n", place.name));
    Ok(())
}

pub(crate) async fn whoami(c: &Client, organization: Option<&Name>) -> Result<(), String> {
    let path = match (organization, c.session()) {
        (Some(organization), _) => whoami_path(organization),
        (None, Some(session)) => whoami_path(&session.read()?.organization),
        (None, None) => return Err("with the administrator's key, give --organization".into()),
    };
    print_json(&parse(&c.request("GET", &path, None).await?)?);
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
