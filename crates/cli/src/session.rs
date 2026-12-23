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

use std::fs::{File, TryLockError};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use zeroize::Zeroizing;

use crate::Cli;
use crate::common::{config_file, parse, print, print_json, write_new_private};
use crate::http::{Client, TIMEOUT};
use crate::issuer::{self, NotRenewed};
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
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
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
    organization: Name,
    pub issuer: String,
    pub client_id: String,
    /// The provider's ID token: what the API takes.
    token: Secret,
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
}

impl Session {
    /// `bytes` as a session. An error never shows them.
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Format {
            version: u32,
        }
        let bad = |_| "is not a session file: sign in again";
        let Format { version } = serde_json::from_slice(bytes).map_err(bad)?;
        if version != VERSION {
            return Err(format!(
                "has format {version}, and this torngat reads {VERSION}: sign in again"
            ));
        }
        Ok(serde_json::from_slice(bytes).map_err(bad)?)
    }

    /// Whether the API takes the token for longer than `ahead`, and has not `refused` it.
    fn lasts(&self, ahead: Duration, refused: Option<&Secret>) -> bool {
        refused != Some(&self.token)
            && self
                .until
                .is_some_and(|until| OffsetDateTime::now_utc() + ahead < until)
    }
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
}

impl Place {
    fn new(dir: PathBuf, name: Name) -> Self {
        Self {
            dir,
            name,
            gave_up: AtomicBool::new(false),
        }
    }

    /// Its file `<name>.<kind>`: `json`, `lock`, or `new` while it is written. A name has no dot.
    fn file(&self, kind: &str) -> FileArg {
        FileArg::default(self.dir.join(format!("{}.{kind}", self.name)))
    }

    fn missing(&self) -> String {
        format!("there is no session {}: sign in first", self.name)
    }

    fn read(&self) -> Result<Session, String> {
        let dir = FileArg::default(self.dir.clone());
        let file = self.file("json");
        let failed = |file: &FileArg, e: std::io::Error| match e.kind() {
            ErrorKind::NotFound => self.missing(),
            _ => format!("cannot read {file}: {e}"),
        };
        let folder = std::fs::metadata(dir.path()).map_err(|e| failed(&dir, e))?;
        private(&dir, &folder, "0700")?;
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
        let s = self.read()?;
        let own = format!("/v1/orgs/{}", s.organization);
        let below = path.split('?').next().and_then(|p| p.strip_prefix(&own));
        if !below.is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
            return Err(format!(
                "the session {} is of the organization {} and reaches nothing else: this needs \
                 the administrator's key (--key-file, without --session)",
                self.name, s.organization
            ));
        }
        if s.lasts(EARLY, refused) {
            return Ok(s.token);
        }
        let lock = self.lock().await?;
        // Another command may have renewed it meanwhile.
        let mut s = self.read()?;
        let mut why = format!("the session {} has ended", self.name);
        if s.until.is_none() && refused != Some(&s.token) {
            self.ask_until(c, &lock, &mut s, &mut why).await?;
        }
        if !s.lasts(EARLY, refused) && !self.gave_up.load(Ordering::Relaxed) {
            self.renew(c, &lock, &mut s, &mut why).await?;
            self.gave_up
                .store(!s.lasts(EARLY, refused), Ordering::Relaxed);
        }
        if s.lasts(Duration::ZERO, refused) {
            return Ok(s.token);
        }
        Err(format!("{why}: sign in again"))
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
        let path = whoami_path(&s.organization);
        let get = http::Method::GET;
        let answer = match c.rounds(&get, &path, None, TIMEOUT, Some(&s.token)).await {
            Err(e) if e.status == 401 => {
                *why = format!("the API refuses the session's token ({e})");
                return Ok(());
            }
            answer => parse(&answer?.bytes().await?)?,
        };
        let until = answer["until"]
            .as_str()
            .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
            .ok_or("the API did not say until when it takes the session's token")?;
        s.until = Some(until);
        self.write(lock, s)
    }

    /// Asks the provider for a new token and stores it. Without one, `s` keeps the token it has,
    /// and says `why`.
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

    /// Removes the session, whatever its file holds.
    async fn remove(&self) -> Result<(), String> {
        if !self.file("json").path().exists() {
            return Err(self.missing());
        }
        // A renewal that runs now would write the file again.
        let _lock = self.lock().await?;
        remove(&self.file("new"))?;
        remove(&self.file("json"))
    }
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

/// The session to act with: the one named, else none if there is a key file, else the only one.
pub(crate) fn chosen(cli: &Cli) -> Result<Option<Place>, String> {
    if cli.session.is_none() && (cli.key_file.is_some() || config_file("admin.pem")?.exists()) {
        return Ok(None);
    }
    named_or_only(cli)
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
}
