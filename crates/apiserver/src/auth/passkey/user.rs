//! What differs for an organization's local user (#557) in the sign-in, the enrolment and a program's code of
//! [`super`]: which account it is, and the session.
//!
//! - A sign-in finds the user by the uid that the device gives back; a code of an administrator by the name
//!   that comes with it; what is sealed says it of the rest. The user's record is read with the account and its code, in
//!   one view, and what is written rests on all three: a delete, a disable or a reset between the two is
//!   not overwritten, and what was checked before it counts for nothing.
//! - A user who is not there, is disabled, cannot be read or has another name by now is told as an account that is
//!   not there, by the same answer after the same reads. What a stranger does counts against their address and
//!   never against the user, so nobody is kept out by the attempts of another.
//! - The session is one as anybody's of the organization: counted, so many of each person, as long as the
//!   organization says, and over when the user's generation is another. Signing in passes a suspension, as it
//!   does for everybody else, and gives there what the gate lets through.

use torngat_accounts::{Enrolling, User};
use torngat_api::identity::Groups;
use torngat_iam::{
    LOCAL_PROVIDER, MAX_SESSION_LIFE, Person, PersonOwner, SignIn as SignedInBy, Subject,
};
use torngat_store::Versioned;

use super::super::exchange::{At, MADE_WITHIN, Stored};
use super::*;
use crate::local_users::{refuse_without, user_key};
use crate::tenancy::record_key;
use crate::users::{account_key, code_key, name_key};

/// Whose account it is.
pub(super) struct Record {
    pub(super) uid: Uuid,
    pub(super) stamp: Stamp,
    /// If they may sign in.
    pub(super) active: Option<User>,
}

impl Record {
    /// What is `stored` at the `key` of the user `uid` of the organization `org`, which has the uid `of`.
    pub(super) fn read(
        (org, of): (&Name, Uuid),
        uid: Uuid,
        key: Key,
        stored: Option<&Versioned>,
    ) -> Self {
        let user = stored.and_then(|v| User::decode(of, uid, &v.value));
        // Whoever asks is told what everybody is; one line for each such refusal, as for the others.
        if stored.is_some() && user.is_none() && !of.is_nil() {
            tracing::warn!(%org, user = %uid, "the record of a local user cannot be read: they cannot sign in");
        }
        let active = user.filter(|u| !u.is_disabled() && refuse_without(org).is_ok());
        let revision = stored.map(|v| v.revision);
        let stamp = Stamp { key, revision };
        Self { uid, stamp, active }
    }
}

impl Found {
    /// That of the local user whose account it is, if it is one's who may sign in.
    fn user(&self) -> Option<&User> {
        self.user.as_ref()?.active.as_ref()
    }

    pub(super) fn generation(&self) -> Option<u64> {
        self.user().map(User::generation)
    }

    /// Who `enrols`, with the generation of the user whose account it is.
    pub(super) fn enrolling(
        &self,
        enrols: Result<Enrolling, Refused>,
    ) -> Result<Enrolling, Refused> {
        let generation = self.generation();
        enrols.map(|who| Enrolling { generation, ..who })
    }

    /// What a device shows of the account.
    pub(super) fn shown_as(&self, org: &Name) -> String {
        match self.user() {
            None => format!("{org} super admin"),
            Some(user) => format!("{}@{org}", user.name()),
        }
    }
}

/// Reads the account of the user `uid` of `org`.
pub(super) async fn read(state: &AppState, org: &Name, uid: Uuid) -> Result<Found, ApiError> {
    let at = [account_key(org, uid)?, code_key(org, uid)?];
    read_at(state, org, at, Some((uid, user_key(org, uid)?))).await
}

/// Reads the account of the user of `org` who has this `name`. Of a name that nobody has the same is read, of
/// nobody.
pub(super) async fn read_named(
    state: &AppState,
    org: &Name,
    name: &Name,
) -> Result<Found, ApiError> {
    let set = ReadSet::new(vec![name_key(org, name)?], Vec::new())?;
    let until = tokio::time::Instant::now() + LOAD_WITHIN;
    let at_name = state.seam.read_set(set, until).await;
    let at_name = at_name.map_err(|e| unread(org, &e))?.keys;
    let uid = at_name.into_iter().flatten().next();
    let uid = uid.and_then(|v| User::uid_at_name(&v.value));
    let mut found = read(state, org, uid.unwrap_or_default()).await?;
    if found
        .user()
        .is_some_and(|user| user.name() != name.as_str())
    {
        // Another's by now.
        (found.account, found.code) = (torngat_accounts::Found::Nothing, None);
    }
    Ok(found)
}

/// The write of the account of the user `uid`.
pub(super) fn account(org: &Name, uid: Uuid, after: &Account) -> Result<Operation, ApiError> {
    let long = |e: Refused| ApiError::Internal(format!("an account is not written: {e:?}"));
    let (key, value) = (account_key(org, uid)?, after.encode().map_err(long)?);
    Ok(Operation::Put { key, value })
}

impl Stranger {
    /// A session for the `client` of the user whose passkey was `shown`, in one write with their account.
    pub(super) async fn user_s_session(
        &self,
        org: &Name,
        shown: Shown,
        client: &str,
    ) -> Result<NewSession, ApiError> {
        // Once the passkey held: who has none takes no place of the organization's.
        let _place = self.by.exchanges().made.take(org)?;
        let made = Box::pin(self.user_s_session_tried(org, shown, client));
        let made = tokio::time::timeout(MADE_WITHIN, made);
        made.await.unwrap_or(Err(ApiError::SignInBusy))
    }

    async fn user_s_session_tried(
        &self,
        org: &Name,
        shown: Shown,
        client: &str,
    ) -> Result<NewSession, ApiError> {
        let Shown {
            found, after, at, ..
        } = shown;
        let not = || ApiError::Unauthenticated;
        let (uid, user) = (
            found.owner().ok_or_else(not)?,
            found.user().ok_or_else(not)?,
        );
        let internal = |e: &dyn std::fmt::Display| ApiError::Internal(e.to_string());
        let subject = Subject::new(&user.uid().to_string()).map_err(|e| internal(&e))?;
        let person = Person {
            owner: PersonOwner::Organization {
                name: org.clone(),
                uid,
            },
            provider: Name::new(LOCAL_PROVIDER).map_err(|e| internal(&e))?,
            provider_uid: uid,
            groups: Groups::Stated(user.groups().iter().map(Uuid::to_string).collect()),
            groups_are_names: false,
            until: at + MAX_SESSION_LIFE,
            super_admin: false,
            subject,
        };
        let holder = Holder::person(uid, person.subject.as_str());
        let here = At {
            org,
            uid,
            switches: None,
        };
        let account = account(org, user.uid(), &after)?;
        let stored = Stored::of_user(&self.gate.state, here, account);
        let says_how_long = record_key(&organization(org))?;
        let records: Vec<&Stamp> = found.records().collect();
        let client = Name::new(client).map_err(|e| internal(&e))?;
        let principal = Principal::User(person.clone());
        for tried in 0..TRIES {
            if tried > 0 {
                retry_wait(tried).await;
            }
            let mut rests: Vec<_> = records.iter().map(|r| r.key.clone()).collect();
            rests.push(says_how_long.clone());
            let own = vec![here.of_person(&holder)?];
            let (now_there, own) = stored.read(rests, own).await?;
            // The challenge is used up: whoever still may signs in with another.
            if !now_there.is_of(org, uid) || !records.iter().all(|r| now_there.has(r)) {
                return Err(ask_again());
            }
            let web = client.as_str() == WEB_CLIENT;
            let lasts = now_there.session_length(&says_how_long, (org, uid), web)?;
            let from = SignedInBy {
                person: &person,
                token_iat: at,
                provider_generation: user.generation(),
                lasts: Some(lasts),
                renewable: false,
            };
            let (there, who) = ((&now_there, own), (&principal, None));
            let made = stored
                .add_one(&self.gate, there, who, &from, &client)
                .await?;
            if let Some((token, session, offer)) = made {
                let (id, source) = (token.id().id(), self.source);
                tracing::info!(person = %principal.name(), session = id, %client, ?source,
                    "signed in with a passkey: a session was made");
                let told = told_once(principal, org, (id, token.encode()), &session, offer)?;
                return Ok(told.named(user.name()));
            }
        }
        Err(ApiError::SignInBusy)
    }
}
