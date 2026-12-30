//! What an organization says of others: whose people it lets in, and to whom it lets its own out
//! (#559). A decision about a guest reads it ([`agreed_since`]), and so does what makes a switch.
//!
//! In the keyspace `iam`, `orgs/<org>/outside/<other>` ([`StoredAgreement`]), one record on each side,
//! each written by its own organization alone. Two agree when one lets in and the other lets out.
//! Every write puts the organization's state key again, on the condition that it is the one that was
//! read before the records were ([`write_on`]): so the bounds are exact, and what a decision is to
//! read of it changes with it.
//!
//! Of the other organization an answer says only whether it agrees, and `waiting` for every other
//! case: it does not (yet), its record cannot be read, it is being deleted, was deleted or never was.
//! Nothing else is said, by a refusal neither: any name is taken, but the organization's own and that
//! of the platform's.
//!
//! A record that cannot be read lets nobody in or out. It is listed as that, and is replaced or
//! deleted by its name.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Extension, Path, State};
use tokio::time::Instant;
use torngat_api::external::{
    AgreementState, ExternalAgreement, ExternalError, MAX_INBOUND, MAX_OUTBOUND,
    PutExternalAgreementRequest,
};
use torngat_api::identity::IdentityProvider;
use torngat_api::tenancy::State as Life;
use torngat_api::view::Empty;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{Format, Outside, Principal, Provider, StoredAgreement, Suspended};
use torngat_store::{
    Condition, Key, MAX_SET_KEYS, Operation, Prefix, ReadSet, StoreError, Versioned,
};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::{Authorized, switch};
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, in_own_task, last_segment, name, now, page, query,
    store_key,
};
use crate::identity_providers::{no_such_provider, uid_to_name, whole_record};
use crate::local_users::{self, is_local};
use crate::merge::Flat;
use crate::pages::MAX_PAGE;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{still_there, write_on};
use crate::tenancy::{
    Body, changed, log_change, path, read_state, resolved, state_key, unreadable,
};
use crate::{ApiError, AppState};

impl From<ExternalError> for ApiError {
    fn from(e: ExternalError) -> Self {
        invalid(e)
    }
}

const KIND: &str = "agreement";

/// What `org` says of `other`, as a path names it.
struct Named {
    org: Name,
    other: Name,
}

impl Named {
    fn parse(org: &str, other: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            other: name("other organization", other)?,
        })
    }

    fn path(&self) -> String {
        format!("orgs/{}/externalOrganizations/{}", self.org, self.other)
    }

    fn stored_at(&self) -> Result<Key, ApiError> {
        stored_at(&self.org, &self.other)
    }
}

/// Where what `org` says of `other` is. Written out from the keyspace on, for the scan of what a
/// program may touch (`crates/torngatd/tests/store_sides.rs`).
fn stored_at(org: &Name, other: &Name) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "outside", other.as_str()])
}

/// Where what lets the people of `home` in at `at` is: what `at` says of `home`, and the reverse.
pub(crate) fn both(at: &Name, home: &Name) -> Result<[Key; 2], ApiError> {
    Ok([stored_at(at, home)?, stored_at(home, at)?])
}

/// Since when the people of `home` may come to `at`, by what is stored at the keys of [`both`]: the
/// newer revision of the two records. `None`: they may not. A record that cannot be read, or is of
/// another organization than its key's, lets nobody in or out.
///
/// A switch made before that is over, though they agree again: nothing else says that the agreement had
/// ended in between.
pub(crate) fn agreed_since(
    (at, inbound_access): (&Name, Option<&Versioned>),
    (home, outbound_access): (&Name, Option<&Versioned>),
) -> Option<u64> {
    let says = |of: &Name, v: &Versioned| StoredAgreement::decode(of.as_str(), &v.value).ok();
    let (inbound_access, outbound_access) = (inbound_access?, outbound_access?);
    let agreed = says(home, inbound_access)?.lets_in && says(at, outbound_access)?.lets_out;
    agreed.then_some(inbound_access.revision.max(outbound_access.revision))
}

/// Another organization whose people may come to the one that names some of them, in a role binding or a
/// deny rule: as read in one view with that both agreed to it, and with those of its providers that are
/// named.
pub(crate) struct Agreed {
    name: Name,
    uid: Uuid,
    /// That its state key is as it was read. It is put again by whoever changes one of its providers or
    /// its half of the agreement, and by its delete. So what is written on this alone names nothing of it
    /// that is over.
    at: Condition,
    /// Those that are there. `None`: the record cannot be read, or was not.
    providers: BTreeMap<Name, Option<IdentityProvider>>,
}

/// The organizations that are named, each with the providers of it that are.
pub(crate) type Others = BTreeMap<Name, BTreeSet<Name>>;

impl Agreed {
    pub(crate) fn uid(&self) -> Uuid {
        self.uid
    }

    pub(crate) fn as_read(&self) -> Condition {
        self.at.clone()
    }

    /// Whether the record of one of its named providers cannot be read.
    pub(crate) fn has_unread(&self) -> bool {
        self.providers.values().any(Option::is_none)
    }

    /// The uid of its provider `name`, for something new to name it, as of one of the organization's own.
    /// Of one of its local users: whether they are there is not looked at ([`crate::local_users`]).
    pub(crate) fn provider(&self, name: &Name) -> Result<Uuid, ApiError> {
        if is_local(name) {
            return Ok(self.uid);
        }
        let what = format!("{name} of orgs/{}", self.name);
        let found = self.providers.get(name);
        let found = found.ok_or_else(|| no_such_provider(&what))?;
        uid_to_name(&what, found.as_ref())
    }

    /// For what is said of a role binding. Whether the operator suspended it is not read: a role binding
    /// gives its role then too.
    pub(crate) fn outside(&self) -> Outside {
        let read = self.providers.values().flatten();
        let providers = read.map(|p| Provider {
            uid: p.metadata.uid,
            disabled: p.spec.disabled,
        });
        Outside {
            name: self.name.clone(),
            uid: self.uid,
            providers: providers.chain([local_users::provider(self.uid)]).collect(),
            suspended: Suspended::No,
        }
    }
}

/// Those of `others` whose people may come to `at` now, read by `by`, all of it. One that is not among them
/// is so for any reason there can be, and nobody is told which ([`not_agreed`]). Each is one view, and a
/// few are in one read. Of one of them no more providers are read than fit beside what was agreed, which is
/// more than it can have: the others count as ones that cannot be read.
pub(crate) async fn agreed_with(
    st: &AppState,
    at: &Name,
    others: &Others,
    by: Instant,
) -> Result<BTreeMap<Name, Agreed>, ApiError> {
    /// Its state, and what each says of the other.
    const EACH: usize = 3;
    const MOST: usize = MAX_SET_KEYS - EACH;
    let mut agreed = BTreeMap::new();
    let asked: Vec<_> = others.iter().collect();
    let mut left = asked.as_slice();
    while !left.is_empty() {
        let mut keys = Vec::with_capacity(MAX_SET_KEYS);
        let mut taken = 0;
        for (home, providers) in left {
            if keys.len() + EACH + providers.len().min(MOST) > MAX_SET_KEYS {
                break;
            }
            keys.push(state_key(&of(home))?);
            keys.extend(both(at, home)?);
            for name in providers.iter().take(MOST) {
                keys.push(store_key(
                    "iam",
                    &["orgs", home.as_str(), "providers", name.as_str()],
                )?);
            }
            taken += 1;
        }
        let (these, later) = left.split_at(taken);
        left = later;
        let set = ReadSet::new(keys.clone(), Vec::new())?;
        let read = match st.seam.read_set(set, by).await {
            // As only records that this server did not write are: nobody comes by them.
            Err(e @ StoreError::SetTooLarge(_)) => {
                unreadable("what other organizations agreed to", e);
                continue;
            }
            read => read?.keys,
        };
        let mut read = keys.into_iter().zip(read);
        for (home, providers) in these {
            let its = EACH + providers.len().min(MOST);
            let its: Vec<_> = read.by_ref().take(its).collect();
            let [
                (key, state),
                (_, inbound_access),
                (_, outbound_access),
                records @ ..,
            ] = its.as_slice()
            else {
                return Err(ApiError::Internal("a read without its keys".into()));
            };
            let since = agreed_since(
                (at, inbound_access.as_ref()),
                (home, outbound_access.as_ref()),
            );
            let (Some(state), Some(_)) = (state, since) else {
                continue;
            };
            let Ok(now) = read_state(&of(home), state) else {
                continue;
            };
            if now.state != Life::Active {
                continue;
            }
            let records = providers.iter().zip(records).filter_map(|(name, (_, v))| {
                let record = whole_record(&of(home), name.as_str(), &v.as_ref()?.value);
                Some((name.clone(), record))
            });
            let beyond = providers.iter().skip(MOST).map(|name| (name.clone(), None));
            let one = Agreed {
                name: (*home).clone(),
                uid: now.uid,
                at: Condition::Revision {
                    key: key.clone(),
                    revision: state.revision,
                },
                providers: records.chain(beyond).collect(),
            };
            agreed.insert((*home).clone(), one);
        }
    }
    Ok(agreed)
}

fn of(org: &Name) -> Scope {
    Scope::Organization { org: org.clone() }
}

/// Refuses to name somebody of `home` in `at`: one answer, whether `at` said nothing, or `home`, or there is
/// no such organization.
pub(crate) fn not_agreed(at: &Name, home: &Name) -> ApiError {
    ApiError::FailedPrecondition(format!(
        "orgs/{at} and orgs/{home} have not both agreed that the people of orgs/{home} may come to \
         orgs/{at}: each says it of the other in its externalOrganizations"
    ))
}

fn all_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "outside"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// What each of `others` says of `org`, in their order. `None`: nothing that counts, whatever the
/// reason. The same keys are read of each. A page is many reads: each has a time of its own.
async fn said_of(
    st: &AppState,
    org: &Name,
    others: &[Name],
) -> Result<Vec<Option<StoredAgreement>>, ApiError> {
    let mut said = Vec::with_capacity(others.len());
    for some in others.chunks(MAX_SET_KEYS / 2) {
        let mut keys = Vec::with_capacity(MAX_SET_KEYS);
        for other in some {
            keys.extend([state_key(&of(other))?, stored_at(other, org)?]);
        }
        let set = ReadSet::new(keys, Vec::new())?;
        let read = st.seam.read_set(set, st.loads.by()).await?.keys;
        said.extend(some.iter().zip(read.chunks(2)).map(|(other, read)| {
            let [Some(state), Some(record)] = read else {
                return None;
            };
            let state = read_state(&of(other), state).ok()?;
            let record = StoredAgreement::decode(org.as_str(), &record.value).ok()?;
            (state.state == Life::Active).then_some(record)
        }));
    }
    Ok(said)
}

/// What is stored in `v` of `name`, which itself says `theirs`, as whoever may list it reads it: not
/// who said it, which can name an administrator.
fn shown(
    st: &AppState,
    name: Name,
    v: &Versioned,
    theirs: Option<&StoredAgreement>,
) -> ExternalAgreement {
    let read = StoredAgreement::decode(name.as_str(), &v.value).ok();
    let state = |says: Option<bool>, agrees: Option<bool>| {
        (says == Some(true)).then_some(match agrees {
            Some(true) => AgreementState::Agreed,
            _ => AgreementState::Waiting,
        })
    };
    let inbound_access = read.as_ref().map(|r| r.lets_in);
    let outbound_access = read.as_ref().map(|r| r.lets_out);
    ExternalAgreement {
        name,
        inbound_access,
        outbound_access,
        inbound_state: state(inbound_access, theirs.map(|t| t.lets_out)),
        outbound_state: state(outbound_access, theirs.map(|t| t.lets_in)),
        etag: etag(st.cluster, v.revision),
        update_time: read.as_ref().map(|r| r.update_time),
        unreadable: read.is_none(),
    }
}

/// [`shown`] of one, with what the other says now.
async fn show(st: &AppState, named: &Named, v: &Versioned) -> Result<ExternalAgreement, ApiError> {
    let others = std::slice::from_ref(&named.other);
    let theirs = said_of(st, &named.org, others).await?.pop().flatten();
    Ok(shown(st, named.other.clone(), v, theirs.as_ref()))
}

// ---------- the routes ----------

pub async fn list_external_organizations(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<ExternalAgreement>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let key = |other: &Name| stored_at(&org, other);
    let found = page(&st, q, &all_of(&org)?, key).await?;
    let names = found.items().iter();
    let names = names.map(|(key, _)| name(KIND, last_segment(key)));
    let names = names.collect::<Result<Vec<_>, _>>()?;
    let mut said = said_of(&st, &org, &names).await?.into_iter().zip(names);
    let found = found.filter_map(|(_, v)| {
        let said = said.next();
        Ok(said.map(|(theirs, name)| shown(&st, name, &v, theirs.as_ref())))
    })?;
    Ok(Show(found.page()))
}

pub async fn get_external_organization(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, other)): Path<(String, String)>,
) -> Result<Show<ExternalAgreement>, ApiError> {
    let named = Named::parse(&org, &other)?;
    authorized.there()?;
    let found = st.seam.get(&named.stored_at()?).await?;
    let found = found.ok_or_else(|| ApiError::NotFound(named.path()))?;
    Ok(Show(show(&st, &named, &found).await?))
}

/// What a request makes of the record of the other organization.
enum Change {
    /// It says this from then on, whatever it said before.
    Put {
        asked: Flat<PutExternalAgreementRequest, ExternalAgreement>,
        /// Whether what the server sets was sent too, to be compared.
        compares: bool,
    },
    Delete {
        etag: Option<Etag>,
    },
}

pub async fn put_external_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, other)): Path<(String, String)>,
    b: Body<Flat<PutExternalAgreementRequest, ExternalAgreement>>,
) -> Result<Show<ExternalAgreement>, ApiError> {
    let named = Named::parse(&org, &other)?;
    let asked = body(b)?;
    asked.change.validate_between(&named.org, &named.other)?;
    let compares = asked.compares(&authorized).await?;
    in_own_task(async move {
        let put = Change::Put { asked, compares };
        let made = change(&st, &by, &authorized, &named, put).await?;
        let made = made.ok_or_else(|| ApiError::Internal("nothing was stored".into()))?;
        Ok(Show(show(&st, &named, &made).await?))
    })
    .await
}

/// What the organization said of the other is gone: its half of the agreement, both ways.
pub async fn delete_external_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, other)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let named = Named::parse(&org, &other)?;
    let etag = query(q)?.etag.map(Etag);
    in_own_task(async move {
        let delete = Change::Delete { etag };
        change(&st, &by, &authorized, &named, delete).await?;
        Ok(Show(Empty {}))
    })
    .await
}

/// Makes `change`, if the record is the one that the request's etag is of; what is stored from then on.
/// What is said again as it is is not written: a switch is to rest on the record's revision, so that an
/// agreement ended and made again does not bring one back.
async fn change(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    named: &Named,
    change: Change,
) -> Result<Option<Versioned>, ApiError> {
    let on = authorized.node()?;
    let within = authorized.within()?;
    let key = named.stored_at()?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let uid = resolved(&on.of, Some(at.0))?;
        // Before the record is read, and told after what is wrong with the request itself.
        let room = match &change {
            Change::Put { asked, .. } => has_room(st, named, &asked.change).await,
            Change::Delete { .. } => Ok(()),
        };
        let old = st.seam.get(&key).await?;
        let (value, how) = match (&change, &old) {
            (Change::Delete { .. }, None) => return Err(ApiError::NotFound(named.path())),
            (Change::Delete { etag }, Some(old)) => {
                check_etag(st.cluster, etag.as_ref(), old)?;
                (None, "deleted".to_owned())
            }
            (Change::Put { asked, compares }, old) => {
                let new = &asked.change;
                match old {
                    Some(old) => {
                        check_etag(st.cluster, new.etag.as_ref(), old)?;
                        if *compares {
                            asked.compare(&show(st, named, old).await?)?;
                        }
                        let says = StoredAgreement::decode(named.other.as_str(), &old.value);
                        let as_asked = |r: StoredAgreement| {
                            r.lets_in == new.inbound_access && r.lets_out == new.outbound_access
                        };
                        if says.is_ok_and(as_asked) {
                            return Ok(Some(old.clone()));
                        }
                    }
                    None if *compares || new.etag.is_some() => {
                        let gone = format!("{} is not there now: read it again", named.path());
                        return Err(ApiError::Aborted(gone));
                    }
                    None => {}
                }
                room?;
                let record = StoredAgreement {
                    v: Format,
                    organization: named.other.clone(),
                    lets_in: new.inbound_access,
                    lets_out: new.outbound_access,
                    update_time: now(),
                    updated_by: by.author(),
                };
                let how = format!(
                    "set: inbound_access {}, outbound_access {}",
                    new.inbound_access, new.outbound_access
                );
                let value = record.encode();
                (
                    Some(value.map_err(|e| ApiError::Internal(e.to_string()))?),
                    how,
                )
            }
        };
        let key = key.clone();
        let was = match old {
            Some(Versioned { revision, .. }) => Condition::Revision {
                key: key.clone(),
                revision,
            },
            None => Condition::Absent { key: key.clone() },
        };
        let write = match value.clone() {
            Some(value) => Operation::Put { key, value },
            None => Operation::Delete { key },
        };
        let log = |done: &_| log_change(by, KIND, &named.path(), uid, &how, done);
        if let Some(revision) =
            write_on(&within.by, &on.of, at, vec![was], vec![write], log).await?
        {
            switch::clear(st, &named.org, &named.other, revision).await;
            return Ok(value.map(|value| Versioned { value, revision }));
        }
    }
    Err(changed(&on.of))
}

/// Refuses what would be one more than an organization can let in, or let its people out to. A record
/// that cannot be read counts as both. Asked after the state key was read that the write is on.
async fn has_room(
    st: &AppState,
    named: &Named,
    new: &PutExternalAgreementRequest,
) -> Result<(), ApiError> {
    let (all, own) = (all_of(&named.org)?, named.stored_at()?);
    let (mut inbound_access, mut outbound_access, mut after) = (0, 0, None);
    loop {
        let rows = st.seam.list(&all, after.as_ref(), MAX_PAGE).await?;
        for (key, v) in rows.iter().filter(|(key, _)| *key != own) {
            let read = StoredAgreement::decode(last_segment(key), &v.value);
            let says = read.map_or((true, true), |r| (r.lets_in, r.lets_out));
            inbound_access += usize::from(says.0);
            outbound_access += usize::from(says.1);
        }
        if rows.len() < MAX_PAGE {
            break;
        }
        after = rows.last().map(|(key, _)| key.clone());
    }
    let org = path(&Scope::Organization {
        org: named.org.clone(),
    });
    let full = |does: &str, most| {
        let said = format!("{org} {does} {most} others, the most there can be: delete one first");
        ApiError::FailedPrecondition(said)
    };
    if new.inbound_access && inbound_access >= MAX_INBOUND {
        return Err(full("lets in the people of", MAX_INBOUND));
    }
    if new.outbound_access && outbound_access >= MAX_OUTBOUND {
        return Err(full("lets its people out to", MAX_OUTBOUND));
    }
    Ok(())
}
