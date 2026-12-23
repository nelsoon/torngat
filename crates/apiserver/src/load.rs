//! What the gate reads for a decision ([`crate::auth`]): the state keys of the nodes in the
//! request's path and, for a user, the role bindings on them and the identity providers of their
//! organization (or of the platform), all in one view of the store ([`torngat_store::ReadSet`]).
//! For the administrator's key, whose rule needs no fact, the state keys alone, and nothing on the
//! platform.
//!
//! What cannot be read whole refuses: a state key, a project's record or a provider's that this
//! version does not read, a read over a bound or past [`LOAD_WITHIN`]. A role binding that does
//! not decode is the one exception: it is given to the evaluator as such, which passes it over.
//!
//! At most [`SETS`] of these reads run at once in one program, whoever asks: the places of
//! [`crate::places`] do not bound them, as a request that is sent on has none.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use torngat_api::Scope;
use torngat_api::iam::{Node, NotApplied};
use torngat_api::tenancy::{Project, StateKey};
use torngat_iam::{Facts, NodeFacts, Provider, StoredBinding, Who};
use torngat_seam::Seam;
use torngat_store::{Key, Prefix, ReadSet, Rows, SetRead, StoreError, Versioned};
use uuid::Uuid;

use crate::ApiError;
use crate::handlers::{last_segment, store_key};
use crate::tenancy::{read_state, record_key, state_key};

/// Reads for a decision at once in one program, both listeners together. What each found counts
/// until its decision is made, so together they hold at most this many times
/// [`torngat_store::MAX_SET_BYTES`], as stored.
pub const SETS: usize = 32;
/// How long a decision waits for its read, the wait for one of the [`SETS`] included.
pub const LOAD_WITHIN: Duration = Duration::from_secs(3);
/// How often one damaged role binding is logged, at most, and how many of them in that time.
const DAMAGED_EVERY: Duration = Duration::from_secs(60);
const DAMAGED_LOGGED: usize = 32;

/// The bound on the reads for decisions, shared by its clones.
#[derive(Debug, Clone)]
pub struct Loads {
    sets: Arc<Semaphore>,
    within: Duration,
    /// The damaged role bindings logged since the time beside them.
    damaged: Arc<Mutex<(Instant, BTreeSet<String>)>>,
}

impl Default for Loads {
    fn default() -> Self {
        Self::with(SETS, LOAD_WITHIN)
    }
}

/// A key as a request read it, for the write that must find it unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) key: Key,
    /// `None`: nothing was there.
    pub(crate) revision: Option<u64>,
}

/// A node of the request's path as its decision saw it. The platform has a stamp and no state.
#[derive(Debug, Clone)]
pub(crate) struct NodeRead {
    pub(crate) of: Scope,
    pub(crate) stamp: Stamp,
    /// `None`: there is none of the name, or it is the platform.
    pub(crate) state: Option<StateKey>,
}

/// What was read for one decision.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) facts: Facts,
    /// The nodes of the facts, in their order.
    pub(crate) nodes: Vec<NodeRead>,
    /// Given back with the facts: the memory they take is bounded too.
    _permit: Option<OwnedSemaphorePermit>,
}

impl Loads {
    fn with(sets: usize, within: Duration) -> Self {
        Self {
            sets: Arc::new(Semaphore::new(sets)),
            within,
            damaged: Arc::new(Mutex::new((Instant::now(), BTreeSet::new()))),
        }
    }

    /// What a decision about `who` on `on` needs, or `503` with the reason in the log.
    pub(crate) async fn read(
        &self,
        seam: &Seam,
        who: &Who,
        on: &Scope,
    ) -> Result<Loaded, ApiError> {
        let plan = Plan::new(who, on)?;
        if plan.nodes.is_empty() {
            return Ok(Loaded::default());
        }
        let by = Instant::now() + self.within;
        let waited = tokio::time::timeout_at(by, self.sets.clone().acquire_owned()).await;
        let Ok(Ok(permit)) = waited else {
            return Err(unavailable(on, "too many reads for decisions at once"));
        };
        // In a task of its own, with its permit: a caller that goes away does not end the read, so
        // it must not give back the permit of one that still runs.
        let (seam, set) = (seam.clone(), plan.set()?);
        let read = tokio::spawn(async move { (seam.read_set(set, by).await, permit) });
        let (read, permit) = read.await.map_err(|e| unavailable(on, e))?;
        let read = read.map_err(|e| match e {
            // Asking again does not help until the store holds less: still "not now", since
            // nothing the caller sent is wrong and nothing was decided.
            e @ StoreError::SetTooLarge(_) => unreadable(on, e),
            e => unavailable(on, e),
        })?;
        let (facts, nodes) = plan
            .facts(read)
            .map_err(|key| unreadable(on, format!("{} cannot be read", key.as_str())))?;
        Ok(Loaded {
            facts,
            nodes,
            _permit: Some(permit),
        })
    }

    /// Logs the role bindings a decision passed over, each at most once every [`DAMAGED_EVERY`],
    /// and at most [`DAMAGED_LOGGED`] in that time.
    pub(crate) fn log_damaged(&self, damaged: &[(&Node, &str, NotApplied)]) {
        for (node, id, reason) in damaged {
            if self.first_seen(format!("{node} {id}")) {
                tracing::warn!(%node, ?id, ?reason,
                    "a stored role binding gives nothing: revoke it by its id");
            }
        }
    }

    fn first_seen(&self, binding: String) -> bool {
        let mut logged = self.damaged.lock().unwrap_or_else(PoisonError::into_inner);
        if logged.0.elapsed() >= DAMAGED_EVERY {
            *logged = (Instant::now(), BTreeSet::new());
        }
        logged.1.len() < DAMAGED_LOGGED && logged.1.insert(binding)
    }
}

/// Nothing decided for want of an answer in time. Logged at most once every few seconds: every
/// request finds it so while it lasts.
fn unavailable(on: &Scope, why: impl std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    if crate::auth::due(&LAST) {
        let on = on.segments().join("/");
        tracing::error!(on, error = %why, "what a decision needs was not read in time: refused");
    }
    ApiError::PermissionUnchecked
}

/// Nothing decided because of what is stored. Logged apart from [`unavailable`]: neither hides the
/// other.
fn unreadable(on: &Scope, why: impl std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    if crate::auth::due(&LAST) {
        let on = on.segments().join("/");
        tracing::error!(on, error = %why, "what a decision needs cannot be used: refused");
    }
    ApiError::PermissionUnchecked
}

/// What a decision reads.
struct Plan {
    /// The nodes from the root down, each with its state key.
    nodes: Vec<(Scope, Key)>,
    /// For a user in a project: its record, which says the folder it is in.
    record: Option<Key>,
    /// For a user: the role bindings of each node, in their order, then the providers of the first.
    prefixes: Vec<Prefix>,
}

impl Plan {
    fn new(who: &Who, on: &Scope) -> Result<Self, ApiError> {
        let user = matches!(who, Who::User(_));
        let mut plan = Self {
            nodes: Vec::new(),
            record: None,
            prefixes: Vec::new(),
        };
        match on {
            Scope::Platform if user => {
                let state = store_key("iam", &["platform", "state"])?;
                plan.nodes.push((Scope::Platform, state));
            }
            Scope::Platform => {}
            Scope::Organization { .. } => plan.nodes.push((on.clone(), state_key(on)?)),
            Scope::Project { org, .. } => {
                let org = Scope::Organization { org: org.clone() };
                let above = state_key(&org)?;
                plan.nodes = vec![(org, above), (on.clone(), state_key(on)?)];
                plan.record = user.then(|| record_key(on)).transpose()?;
            }
        }
        if user {
            let bindings = plan.nodes.iter().map(|(of, _)| (of, "bindings"));
            let providers = plan.nodes.first().map(|(root, _)| (root, "providers"));
            let read = bindings.chain(providers).map(|(of, what)| {
                let segs = of.segments().into_iter().chain([what]);
                Prefix::new("iam", segs).map_err(|e| ApiError::Internal(e.to_string()))
            });
            plan.prefixes = read.collect::<Result<_, _>>()?;
        }
        Ok(plan)
    }

    fn set(&self) -> Result<ReadSet, StoreError> {
        let states = self.nodes.iter().map(|(_, key)| key);
        let keys = states.chain(&self.record).cloned().collect();
        ReadSet::new(keys, self.prefixes.clone())
    }

    /// The facts in what [`Plan::set`] found, or the key whose value refuses the decision.
    fn facts(self, read: SetRead) -> Result<(Facts, Vec<NodeRead>), Key> {
        let mut values = read.keys.into_iter();
        let mut rows = read.prefixes.into_iter();
        let mut nodes = Vec::with_capacity(self.nodes.len());
        // Every state first: when one cannot be read, nothing else is looked at.
        for (of, key) in self.nodes {
            let value = values.next().flatten();
            let state = match (&of, &value) {
                (_, None) => None,
                (Scope::Platform, Some(v)) => match object(&v.value) {
                    Some(PlatformState { v: 1 }) => None,
                    _ => return Err(key),
                },
                (of, Some(v)) => match read_state(of, v) {
                    Ok(state) => Some(state),
                    Err(_) => return Err(key),
                },
            };
            let revision = value.map(|v| v.revision);
            let stamp = Stamp { key, revision };
            nodes.push(NodeRead { of, stamp, state });
        }
        if let (Some(key), Some(project)) = (self.record, nodes.last())
            && !in_no_folder(values.next().flatten(), project.state)
        {
            return Err(key);
        }
        let mut facts = Facts::default();
        for n in &nodes {
            facts.chain.push(NodeFacts {
                node: node(&n.of),
                parent: None,
                state: n.state,
                bindings: bindings(rows.next().unwrap_or_default()),
            });
        }
        for (key, v) in rows.next().unwrap_or_default() {
            match object(&v.value) {
                Some(ProviderRecord { metadata, spec }) if !metadata.uid.is_nil() => {
                    let (uid, disabled) = (metadata.uid, spec.disabled);
                    facts.providers.push(Provider { uid, disabled });
                }
                _ => return Err(key),
            }
        }
        Ok((facts, nodes))
    }
}

/// The platform's state key: its revision says that its role bindings or providers changed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformState {
    v: u32,
}

/// What a decision needs of an identity provider's record: a record that does not say both refuses.
/// The type of the whole record comes with the routes that write it (#557).
#[derive(Deserialize)]
struct ProviderRecord {
    metadata: ProviderMeta,
    spec: ProviderSpec,
}

#[derive(Deserialize)]
struct ProviderMeta {
    uid: Uuid,
}

#[derive(Deserialize)]
struct ProviderSpec {
    disabled: bool,
}

/// A stored value that is a JSON object: serde alone reads an array too, as the fields in order.
fn object<T: DeserializeOwned>(value: &[u8]) -> Option<T> {
    let object = value.starts_with(b"{");
    object.then(|| serde_json::from_slice(value).ok()).flatten()
}

/// Whether a project's record and its `state` are of one project directly under its organization, or
/// neither is there. A project that names a folder refuses: this version reads no role binding of a
/// folder, and must not decide without them.
fn in_no_folder(record: Option<Versioned>, state: Option<StateKey>) -> bool {
    match (record, state) {
        (None, None) => true,
        (Some(record), Some(state)) => object::<Project>(&record.value)
            .is_some_and(|p| p.metadata.uid == state.uid && p.spec.parent.is_none()),
        _ => false,
    }
}

fn node(of: &Scope) -> Node {
    match of.clone() {
        Scope::Platform => Node::Platform {},
        Scope::Organization { org } => Node::Organization { org },
        Scope::Project { org, project } => Node::Project { org, project },
    }
}

/// The role bindings in `rows`, each with the id in its key; one that does not decode too.
fn bindings(rows: Rows) -> Vec<StoredBinding> {
    let read = rows.into_iter().map(|(key, v)| StoredBinding {
        id: last_segment(&key).to_owned(),
        binding: object(&v.value),
    });
    read.collect()
}

#[cfg(all(test, feature = "test-util"))]
mod tests;
