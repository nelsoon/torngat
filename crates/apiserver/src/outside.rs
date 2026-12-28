//! What an organization says of others: whose people it lets in, and to whom it lets its own out
//! (#559). A decision about a guest reads it ([`agreed_since`]), and so does what makes a visit.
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

use axum::extract::{Extension, Path, State};
use torngat_api::outside::{
    AgreementState, MAX_LET_IN, MAX_LET_OUT, OutsideAgreement, OutsideError,
    PutOutsideAgreementRequest,
};
use torngat_api::tenancy::State as Life;
use torngat_api::view::Empty;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{Format, Principal, StoredAgreement};
use torngat_store::{Condition, Key, MAX_SET_KEYS, Operation, Prefix, ReadSet, Versioned};

use crate::answer::Show;
use crate::auth::{Authorized, visit};
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, MAX_PAGE, body, in_own_task, last_segment, name, now,
    page, query, store_key,
};
use crate::merge::Flat;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{still_there, write_on};
use crate::tenancy::{Body, changed, log_change, path, read_state, resolved, state_key};
use crate::{ApiError, AppState};

impl From<OutsideError> for ApiError {
    fn from(e: OutsideError) -> Self {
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
        format!("orgs/{}/outsideOrganizations/{}", self.org, self.other)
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
/// A visit made before that is over, though they agree again: nothing else says that the agreement had
/// ended in between.
pub(crate) fn agreed_since(
    (at, lets_in): (&Name, Option<&Versioned>),
    (home, lets_out): (&Name, Option<&Versioned>),
) -> Option<u64> {
    let says = |of: &Name, v: &Versioned| StoredAgreement::decode(of.as_str(), &v.value).ok();
    let (lets_in, lets_out) = (lets_in?, lets_out?);
    let agreed = says(home, lets_in)?.lets_in && says(at, lets_out)?.lets_out;
    agreed.then_some(lets_in.revision.max(lets_out.revision))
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
    let of = |other: &Name| Scope::Organization { org: other.clone() };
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
) -> OutsideAgreement {
    let read = StoredAgreement::decode(name.as_str(), &v.value).ok();
    let state = |says: Option<bool>, agrees: Option<bool>| {
        (says == Some(true)).then_some(match agrees {
            Some(true) => AgreementState::Agreed,
            _ => AgreementState::Waiting,
        })
    };
    let lets_in = read.as_ref().map(|r| r.lets_in);
    let lets_out = read.as_ref().map(|r| r.lets_out);
    OutsideAgreement {
        name,
        lets_in,
        lets_out,
        in_state: state(lets_in, theirs.map(|t| t.lets_out)),
        out_state: state(lets_out, theirs.map(|t| t.lets_in)),
        etag: etag(st.cluster, v.revision),
        update_time: read.as_ref().map(|r| r.update_time),
        unreadable: read.is_none(),
    }
}

/// [`shown`] of one, with what the other says now.
async fn show(st: &AppState, named: &Named, v: &Versioned) -> Result<OutsideAgreement, ApiError> {
    let others = std::slice::from_ref(&named.other);
    let theirs = said_of(st, &named.org, others).await?.pop().flatten();
    Ok(shown(st, named.other.clone(), v, theirs.as_ref()))
}

// ---------- the routes ----------

pub async fn list_outside_organizations(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<OutsideAgreement>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let key = |other: &Name| stored_at(&org, other);
    let (rows, next_page_token) = page(&st, q, &all_of(&org)?, key).await?;
    let names = rows.iter().map(|(key, _)| name(KIND, last_segment(key)));
    let names = names.collect::<Result<Vec<_>, _>>()?;
    let said = said_of(&st, &org, &names).await?;
    let items = names.into_iter().zip(&rows).zip(&said);
    let items = items.map(|((name, (_, v)), theirs)| shown(&st, name, v, theirs.as_ref()));
    Ok(Show(ListResponse {
        items: items.collect(),
        next_page_token,
    }))
}

pub async fn get_outside_organization(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, other)): Path<(String, String)>,
) -> Result<Show<OutsideAgreement>, ApiError> {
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
        asked: Flat<PutOutsideAgreementRequest, OutsideAgreement>,
        /// Whether what the server sets was sent too, to be compared.
        compares: bool,
    },
    Delete {
        etag: Option<Etag>,
    },
}

pub async fn put_outside_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, other)): Path<(String, String)>,
    b: Body<Flat<PutOutsideAgreementRequest, OutsideAgreement>>,
) -> Result<Show<OutsideAgreement>, ApiError> {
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
pub async fn delete_outside_organization(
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
/// What is said again as it is is not written: a visit is to rest on the record's revision, so that an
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
                            r.lets_in == new.lets_in && r.lets_out == new.lets_out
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
                    lets_in: new.lets_in,
                    lets_out: new.lets_out,
                    update_time: now(),
                    updated_by: by.author(),
                };
                let how = format!("set: lets_in {}, lets_out {}", new.lets_in, new.lets_out);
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
            visit::clear(st, &named.org, &named.other, revision).await;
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
    new: &PutOutsideAgreementRequest,
) -> Result<(), ApiError> {
    let (all, own) = (all_of(&named.org)?, named.stored_at()?);
    let (mut lets_in, mut lets_out, mut after) = (0, 0, None);
    loop {
        let rows = st.seam.list(&all, after.as_ref(), MAX_PAGE).await?;
        for (key, v) in rows.iter().filter(|(key, _)| *key != own) {
            let read = StoredAgreement::decode(last_segment(key), &v.value);
            let says = read.map_or((true, true), |r| (r.lets_in, r.lets_out));
            lets_in += usize::from(says.0);
            lets_out += usize::from(says.1);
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
    if new.lets_in && lets_in >= MAX_LET_IN {
        return Err(full("lets in the people of", MAX_LET_IN));
    }
    if new.lets_out && lets_out >= MAX_LET_OUT {
        return Err(full("lets its people out to", MAX_LET_OUT));
    }
    Ok(())
}
