//! The current session: the one that commands act with when none is named, `~/.config/torngat/current`.
//!
//! `torngat org switch` makes the file, and `--none` removes it. A sign-in changes it where it is there.
//! Without it, and so for whoever never switches, the session is found as it always was ([`super::chosen`]).
//!
//! The file names the session, and of which organization, cluster and person it was: another session that has
//! the name since is not used. Where the current session is over, gone or another one, the command fails: no
//! other session and no key file takes its place by itself.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use super::*;

const POINTER_VERSION: u32 = 1;
/// What the person can do about a current session that cannot be used.
const CHOOSE: &str = "`torngat org switch ORG`, or `torngat org switch --none`";

/// Which session is current. It holds no secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Current {
    version: u32,
    session: Name,
    pub(crate) organization: Name,
    /// The fingerprint of its CA.
    cluster: String,
    /// Who signed in ([`Session::user`]).
    user: String,
}

fn pointer() -> Result<FileArg, String> {
    config_file("current").map(FileArg::default)
}

/// Which session is current, if one is; an error if the file does not say.
pub(crate) fn current() -> Option<Result<Current, String>> {
    // Without a HOME there is no file of this person.
    let file = pointer().ok()?;
    // A link to nothing is no file that is not there.
    if let Err(e) = std::fs::symlink_metadata(file.path())
        && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
    {
        return None;
    }
    let read = File::open(file.path())
        .map_err(|e| e.to_string())
        .and_then(|open| {
            let about = open.metadata().map_err(|e| e.to_string())?;
            if about.uid() != rustix::process::geteuid().as_raw() || about.mode() & 0o022 != 0 {
                return Err("other users can change it".into());
            }
            let mut bytes = Vec::new();
            open.take(MAX_FILE as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            match serde_json::from_slice::<Current>(&bytes) {
                Ok(current) if current.version == POINTER_VERSION => Ok(current),
                _ => Err("it is not of this torngat's format".into()),
            }
        });
    Some(read.map_err(|why| {
        format!(
            "{file} does not say which session is the current one ({why}): `torngat --session NAME org \
             switch ORG`, or `torngat org switch --none`"
        )
    }))
}

impl Current {
    /// `session`, kept in `place`, as the current one.
    fn of(place: &Place, session: &Session) -> Result<Self, String> {
        Ok(Self {
            version: POINTER_VERSION,
            session: place.name.clone(),
            organization: session.organization.clone(),
            cluster: session.cluster.clone(),
            user: session.user()?,
        })
    }

    /// Where the session is kept, if it is still the one that was made the current one.
    pub(crate) fn place(&self) -> Result<Place, String> {
        let place = self.place_to_remove()?;
        place.read()?;
        Ok(place)
    }

    /// The same, also where its file cannot be read.
    pub(super) fn place_to_remove(&self) -> Result<Place, String> {
        let mut place = Place::new(config_file("sessions")?, self.session.clone());
        place.is_current = true;
        let is_it = match place.read() {
            Ok(s) => Self::of(&place, &s).as_ref() == Ok(self),
            Err(_) => place.file("json").path().exists(),
        };
        if !is_it {
            return Err(format!(
                "the current session {} is gone: {CHOOSE}",
                self.session
            ));
        }
        Ok(place)
    }

    /// Whether `place` has it.
    pub(super) fn is_kept_in(&self, place: &Place) -> bool {
        self.session == place.name && self.place_to_remove().is_ok()
    }

    /// The session of the person at their own organization that it is, or is made of.
    fn home(&self) -> Result<(Place, Session), String> {
        let place = self.place()?;
        let session = place.read()?;
        let Some(home) = &session.home else {
            return Ok((place, session));
        };
        place.home_of(&session, home)?;
        let home = Place::new(place.dir.clone(), home.session.clone());
        let session = home.read()?;
        Ok((home, session))
    }

    /// Said when its file is removed.
    pub(super) fn say_removed(&self) {
        eprintln!(
            "note: {} was the current session, and no other takes its place: {CHOOSE}",
            self.session
        );
    }
}

impl Session {
    /// Who signed in, for the file that says which session is current: a local user's uid, and of a person of a
    /// provider a hash, as nothing reads who it is. Refused for one that is used by its name alone, so that a
    /// script, or a sign-in for an emergency, does not move a person's commands.
    fn user(&self) -> Result<String, String> {
        let whose = match &self.whose {
            Whose::LocalUser { uid, .. } => return Ok(format!("uid:{uid}")),
            Whose::Provider(at) => {
                // As a list, no two pairs are the same text.
                let both = serde_json::to_vec(&(&at.issuer, &at.subject));
                let hash = Sha256::digest(both.map_err(|e| e.to_string())?);
                return Ok(format!("sha256:{}", URL_SAFE_NO_PAD.encode(hash)));
            }
            Whose::SuperAdmin {} => "the super admin",
            Whose::ServiceAccount(_) => "a service account",
        };
        Err(format!(
            "a session of {whose} never is the current one: give --session with each command that needs it"
        ))
    }

    /// Who signed in, as the person knows it.
    fn called(&self) -> &str {
        match &self.whose {
            Whose::Provider(at) => &at.subject,
            Whose::LocalUser { uid, user_name } => user_name.as_deref().unwrap_or(uid),
            Whose::SuperAdmin {} => "the super admin",
            Whose::ServiceAccount(by) => by.act_as.account.as_str(),
        }
    }

    /// Why it is not taken for one of the cluster that is meant.
    pub(super) fn of_another_cluster(&self) -> String {
        let api = self.apis.first().map_or("?", String::as_str);
        format!("of another cluster ({api})")
    }
}

/// Makes `new` the current session, or none. With `follows`, only where one is current already. Whether that
/// changed something.
async fn set(new: Option<&Current>, follows: bool) -> Result<bool, String> {
    if follows && current().is_none() {
        return Ok(false);
    }
    let file = pointer()?;
    make_folder_of(&file)?;
    let beside = |kind| -> Result<FileArg, String> {
        Ok(file.with_path(config_file(&format!("current.{kind}"))?))
    };
    let lock = lock_file(&beside("lock")?, LOCK_WAIT).await?;
    let _lock = lock.ok_or("another torngat command is switching: try again")?;
    // Another command may have removed it meanwhile.
    let there = current();
    if follows && there.is_none() {
        return Ok(false);
    }
    let Some(new) = new else {
        remove(&file)?;
        return Ok(there.is_some());
    };
    if there.is_some_and(|there| there.as_ref() == Ok(new)) {
        return Ok(false);
    }
    let bytes = serde_json::to_vec(new).map_err(|e| e.to_string())?;
    replace_file(&file, &beside("new")?, &bytes)?;
    Ok(true)
}

/// After a sign-in, whose session `place` has: it is the current one from now on, if one is. Not where the
/// name comes from `TORNGAT_SESSION`: that terminal is apart from the others.
pub(crate) async fn follow(cli: &Cli, place: &Place) {
    if cli.session.is_some() && !cli.session_option {
        return;
    }
    let moved = async {
        let session = place.read()?;
        set(Some(&Current::of(place, &session)?), true).await
    };
    match moved.await {
        Ok(false) => {}
        Ok(true) => eprintln!(
            "note: {} is the current session now, in every terminal of this user",
            place.name
        ),
        Err(e) => eprintln!("note: {} is not the current session: {e}", place.name),
    }
}

/// The sessions of `dir`. One that cannot be read is left out, but not where it has the `name` that another is
/// to have.
fn readable(dir: &std::path::Path, name: &Name) -> Result<Vec<(Place, Session)>, String> {
    let mut found = Vec::new();
    for place in places(dir)? {
        match place.read() {
            Ok(session) => found.push((place, session)),
            Err(e) if place.name == *name => return Err(e),
            Err(_) => {}
        }
    }
    Ok(found)
}

/// The one of `found`; `None` without one. Of several the person says which.
fn one_of(found: Vec<(Place, Session)>) -> Result<Option<(Place, Session)>, String> {
    if found.len() > 1 {
        let names: Vec<_> = found.iter().map(|(p, _)| p.name.to_string()).collect();
        return Err(format!(
            "there are several sessions ({}): say which one with --session",
            names.join(", ")
        ));
    }
    Ok(found.into_iter().next())
}

/// Which session `org switch` goes on with.
enum Found {
    /// It is at the organization already.
    There(Place),
    /// Another one is made of it there.
    From(Place),
}

/// The session at `to` that there is, or the one that another is made of, to have the name `kept`. `make`:
/// another one is made whatever there is.
fn found(cli: &Cli, to: &Name, kept: &Name, make: bool) -> Result<Found, String> {
    let dir = config_file("sessions")?;
    if let Some(name) = &cli.session {
        let place = Place::new(dir, name.clone());
        let session = place.read()?;
        session.user()?;
        return Ok(if session.organization == *to && !make {
            Found::There(place)
        } else {
            Found::From(place)
        });
    }
    let mut own = readable(&dir, kept)?;
    own.retain(|(_, s)| !s.is_switch() && s.user().is_ok());
    let is_there = |(_, s): &(Place, Session)| !make && s.organization == *to;
    let Some(current) = &cli.current else {
        let (there, elsewhere) = own.into_iter().partition(is_there);
        return Ok(match one_of(there)? {
            Some((place, _)) => Found::There(place),
            None => Found::From(match one_of(elsewhere)? {
                Some((place, _)) => place,
                None => the_only_to_go_from(&dir)?,
            }),
        });
    };
    let current = current.as_ref().map_err(Clone::clone)?;
    // Where it cannot be used, no other sign-in takes its place: what is there of the same person can, and a
    // session is made only of one that is named.
    let home = current.home();
    let home = match home {
        Ok(home) if is_there(&home) => return Ok(Found::There(home.0)),
        home => home,
    };
    let (there, elsewhere): (Vec<_>, Vec<_>) = own
        .into_iter()
        .filter(is_there)
        .partition(|(_, s)| s.cluster == current.cluster);
    let (same, others): (Vec<_>, Vec<_>) = there
        .into_iter()
        .partition(|(_, s)| s.user().as_ref() == Ok(&current.user));
    if let Some((place, _)) = one_of(same)? {
        return Ok(Found::There(place));
    }
    let name_it = |name: &str| format!("`torngat --session {name} org switch {to}`");
    if let Some((place, _)) = others.first() {
        return Err(format!(
            "the session {} at {to} is of another person than the current one: to switch to it, {}; to have \
             one of your own made there, `torngat org switch {to} --as NAME`. Nothing was changed",
            place.name,
            name_it(place.name.as_str())
        ));
    }
    home.map(|(place, _)| Found::From(place)).map_err(|e| {
        let other = elsewhere.first().map(|(place, session)| {
            format!(
                ". The session {} at {to} is {}",
                place.name,
                session.of_another_cluster()
            )
        });
        format!(
            "{e}{}. No other session is used by itself: say which one to go from, or to, with {}. Nothing was \
             changed",
            other.unwrap_or_default(),
            name_it("NAME")
        )
    })
}

/// The one session of `dir`, where no person has one at their own organization.
fn the_only_to_go_from(dir: &std::path::Path) -> Result<Place, String> {
    let place = only(dir)?.ok_or("there is no session: sign in first, with `torngat login`")?;
    place.read()?.user()?;
    Ok(place)
}

/// `torngat org switch`: later commands act in another organization, with the session that is kept there: the
/// person's own, or one made of it. Which one is current is written last.
pub(crate) async fn switch(cli: &Cli, a: &SwitchArgs) -> Result<(), String> {
    let Some(to) = &a.organization else {
        let was = set(None, false).await?;
        print(match was {
            true => "no session is the current one now\n",
            false => "no session was the current one\n",
        });
        return Ok(());
    };
    for name in ["TORNGAT_SESSION", "TORNGAT_KEY_FILE"] {
        if std::env::var_os(name).is_some() {
            return Err(format!(
                "{name} is set, and goes before the current session: later commands would not go to {to}. \
                 Unset it first. Nothing was changed"
            ));
        }
    }
    if cli.key_file.is_some() {
        return Err("this needs your session (--session), not a key file".into());
    }
    let kept = kept_at(to, a.name.as_ref())?;
    let (place, how) = match found(cli, to, &kept.name, a.name.is_some())? {
        Found::There(place) => (place, String::new()),
        Found::From(home) => {
            let c = crate::with_session(cli)(home)?;
            let home = c.session().ok_or("this needs your session (--session)")?;
            let told = kept.keep_switch(&c, home, to).await?;
            let how = format!(
                ", until {}, then renewed with the session {}",
                told.until, home.name
            );
            (kept, how)
        }
    };
    let name = &place.name;
    let session = place.read()?;
    let made = set(Some(&Current::of(&place, &session)?), false).await;
    made.map_err(|e| format!("the session {name} is kept, and is not the current one: {e}"))?;
    let mut text = format!(
        "now in {to} as {}{how} (session {name}), in every terminal of this user. To keep one terminal \
         elsewhere: TORNGAT_SESSION=NAME\n",
        session.called()
    );
    if let Some(key) = administrator_key() {
        text.push_str(&format!(
            "The administrator's key in {} is not used by itself now: give --key-file for the platform\n",
            key.display()
        ));
    }
    print(&output::sanitize(text.as_bytes()));
    Ok(())
}

/// The administrator's key file at its default place, if it is there.
fn administrator_key() -> Option<PathBuf> {
    config_file("admin.pem").ok().filter(|key| key.exists())
}

/// Why nothing of the platform is reached with the current session `name`.
pub(crate) fn not_the_platform(name: &Name) -> String {
    let file = administrator_key().map_or("FILE".into(), |key| key.display().to_string());
    format!(
        "the current session {name} is of a customer organization and reaches no platform command: use the \
         administrator's key with `--key-file {file}`. Nothing was sent"
    )
}

/// Refuses what is the platform's while a current session is what commands act with.
pub(crate) fn refuse_the_platform(cli: &Cli) -> Result<(), String> {
    match cli.acts_with() {
        None => Ok(()),
        Some(current) => Err(not_the_platform(&current.clone()?.session)),
    }
}

impl Place {
    /// The same place, for another client of this command.
    pub(crate) fn again(&self) -> Self {
        Self::new(self.dir.clone(), self.name.clone())
    }

    /// What to do about the current session `s`, which gives no token; empty for another one. `home_is_over`:
    /// of a switch, because of the session that it was made of.
    pub(super) fn when_over(&self, s: &Session, home_is_over: bool) -> String {
        let again = |session: &Name, organization: &Name| {
            let name = match session == organization {
                true => String::new(),
                false => format!("--session {session} "),
            };
            let user = match s.whose {
                Whose::LocalUser { .. } => " --user",
                _ => "",
            };
            format!(
                "`torngat {name}login --organization {organization}{user}`, with the options of the first time"
            )
        };
        match &s.home {
            _ if !self.is_current => String::new(),
            None => format!(
                "; the current session {} is over: {}",
                self.name,
                again(&self.name, &s.organization)
            ),
            Some(home) if home_is_over => format!(
                "; the current session {} was made of your sign-in at {}, which is over: {}, then `torngat \
                 org switch {}`",
                self.name,
                home.organization,
                again(&home.session, &home.organization),
                s.organization
            ),
            Some(home) => format!("; `torngat org switch {}` to go back", home.organization),
        }
    }

    /// The session at `to` that goes with the current one, kept here: what it was made of, or another switch
    /// that was made of the same.
    pub(crate) fn linked(&self, to: &Name) -> Result<Self, String> {
        let current = self.read()?;
        let own = Home {
            session: self.name.clone(),
            organization: current.organization.clone(),
        };
        let home = current.home.as_ref().unwrap_or(&own);
        let mut found = readable(&self.dir, to)?;
        found.retain(|(place, s)| {
            let same_sign_in = match &s.home {
                None => place.name == home.session,
                Some(of) => of == home,
            };
            same_sign_in
                && s.organization == *to
                && s.cluster == current.cluster
                && s.whose.is(&current.whose)
        });
        match found.len() {
            1 => Ok(found.remove(0).0),
            0 => Err(format!(
                "the current session {} is of the organization {}, and no session at {to} goes with it: \
                 `torngat org switch {to}`, or give the name of another one with --session. Nothing was sent",
                self.name, current.organization
            )),
            _ => Err(format!(
                "several sessions at {to} go with the current one: give the name of one with --session. \
                 Nothing was sent"
            )),
        }
    }
}
