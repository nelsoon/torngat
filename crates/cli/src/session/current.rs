//! The current session: the one that commands act with when none is named, `~/.config/torngat/current`.
//!
//! `torngat org switch` makes the file, and `--none` removes it. A sign-in changes it where it is there.
//! Without it, and so for whoever never switches, the session is found as it always was ([`super::chosen`]).
//!
//! The file names the session, and which organization and cluster it was of: another session that has the
//! name since is not used. Where the current session is over, gone or another one, the command fails: no
//! other session and no key file takes its place by itself.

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
}

fn pointer() -> Result<FileArg, String> {
    config_file("current").map(FileArg::default)
}

/// Which session is current, if one is; an error if the file does not say.
pub(crate) fn current() -> Option<Result<Current, String>> {
    // Without a HOME there is no file of this person.
    let file = pointer().ok()?;
    let open = match File::open(file.path()) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return None;
        }
        open => open,
    };
    let read = open.map_err(|e| e.to_string()).and_then(|open| {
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
        format!("{file} does not say which session is the current one ({why}): {CHOOSE}")
    }))
}

impl Current {
    /// `session`, kept in `place`, as the current one.
    fn of(place: &Place, session: &Session) -> Self {
        Self {
            version: POINTER_VERSION,
            session: place.name.clone(),
            organization: session.organization.clone(),
            cluster: session.cluster.clone(),
        }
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
            Ok(s) => Self::of(&place, &s) == *self && s.may_be_current().is_ok(),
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

    /// Said when its file is removed.
    pub(super) fn say_removed(&self) {
        eprintln!(
            "note: {} was the current session, and no other takes its place: {CHOOSE}",
            self.session
        );
    }
}

impl Session {
    /// Refuses one that is used by its name alone, so that a script, or a sign-in for an emergency, does not
    /// move a person's commands.
    fn may_be_current(&self) -> Result<(), String> {
        let whose = match self.whose {
            Whose::Provider(_) | Whose::LocalUser { .. } => return Ok(()),
            Whose::SuperAdmin {} => "the super admin",
            Whose::ServiceAccount(_) => "a service account",
        };
        Err(format!(
            "a session of {whose} never is the current one: give --session with each command that needs it"
        ))
    }
}

/// Makes `new` the current session, or none. With `follows`, only where one is current already. Whether that
/// changed something.
async fn set(new: Option<&Current>, follows: bool) -> Result<bool, String> {
    let file = pointer()?;
    make_folder_of(&file)?;
    let beside = |kind| -> Result<FileArg, String> {
        Ok(file.with_path(config_file(&format!("current.{kind}"))?))
    };
    let lock = lock_file(&beside("lock")?, LOCK_WAIT).await?;
    let _lock = lock.ok_or("another torngat command is switching: try again")?;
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
        set(Some(&Current::of(place, &session)), true).await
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

/// The sessions of people at their own organizations.
fn own_sessions() -> Result<Vec<(Place, Session)>, String> {
    let places = places(&config_file("sessions")?)?.into_iter();
    let own = |s: &Session| !s.is_switch() && s.may_be_current().is_ok();
    let read = places.filter_map(|p| p.read().ok().filter(own).map(|s| (p, s)));
    Ok(read.collect())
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

/// The session of a person at their own organization that the current one is, or is made of.
fn home_of_current(cli: &Cli) -> Option<(Place, Session)> {
    let place = cli.current.as_ref()?.as_ref().ok()?.place().ok()?;
    let session = place.read().ok()?;
    let Some(home) = &session.home else {
        return Some((place, session));
    };
    place.home_of(&session, home).ok()?;
    let home = Place::new(place.dir.clone(), home.session.clone());
    let session = home.read().ok()?;
    Some((home, session))
}

/// Which session `org switch` goes on with.
enum Found {
    /// It is at the organization already.
    There(Place),
    /// Another one is made of it there.
    From(Place),
}

/// The session at `to` that there is, or the one that another is made of.
fn found(cli: &Cli, to: &Name, make: bool) -> Result<Found, String> {
    if let Some(name) = &cli.session {
        let place = Place::new(config_file("sessions")?, name.clone());
        let session = place.read()?;
        session.may_be_current()?;
        return Ok(if session.organization == *to && !make {
            Found::There(place)
        } else {
            Found::From(place)
        });
    }
    let home = home_of_current(cli);
    let own = own_sessions()?;
    if !make {
        if let Some((place, session)) = home {
            if session.organization == *to {
                return Ok(Found::There(place));
            }
            let there =
                |(_, s): &(Place, Session)| s.organization == *to && s.cluster == session.cluster;
            return Ok(match one_of(own.into_iter().filter(there).collect())? {
                Some((place, _)) => Found::There(place),
                None => Found::From(place),
            });
        }
        let (there, elsewhere) = own.into_iter().partition(|(_, s)| s.organization == *to);
        if let Some((place, _)) = one_of(there)? {
            return Ok(Found::There(place));
        }
        return from(elsewhere);
    }
    match home {
        Some((home, _)) => Ok(Found::From(home)),
        None => from(own),
    }
}

/// Of the one session of `own`.
fn from(own: Vec<(Place, Session)>) -> Result<Found, String> {
    Ok(Found::From(match one_of(own)? {
        Some((place, _)) => place,
        None => the_only()?,
    }))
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
    let (place, how) = match found(cli, to, a.name.is_some())? {
        Found::There(place) => (place, String::new()),
        Found::From(home) => {
            let place = kept_at(to, a.name.as_ref())?;
            let c = crate::with_session(cli)(home)?;
            let home = c.session().ok_or("this needs your session (--session)")?;
            let told = place.keep_switch(&c, home, to).await?;
            let how = format!(
                " as {}, until {}, then renewed with the session {}",
                told.subject, told.until, home.name
            );
            (place, how)
        }
    };
    let name = &place.name;
    let session = place.read()?;
    let made = set(Some(&Current::of(&place, &session)), false).await;
    made.map_err(|e| format!("the session {name} is kept, and is not the current one: {e}"))?;
    let mut text = format!(
        "now in {to}{how} (session {name}), in every terminal of this user. To keep one terminal elsewhere: \
         TORNGAT_SESSION=NAME\n"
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
        let is_linked = |place: &Self| {
            place.read().is_ok_and(|s| {
                let same_sign_in = match &s.home {
                    None => place.name == home.session,
                    Some(of) => of == home,
                };
                same_sign_in
                    && s.organization == *to
                    && s.cluster == current.cluster
                    && s.whose.is(&current.whose)
            })
        };
        let mut found = places(&self.dir)?;
        found.retain(is_linked);
        match found.len() {
            1 => Ok(found.remove(0)),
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
