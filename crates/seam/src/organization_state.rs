//! The rule on a state key that a side of the API puts only again, as it is (#571): an organization's
//! for the customers' ([`Caller::Tenant`]), a project's for the operators' ([`Caller::Platform`]).
//!
//! That key says which organization or project has the name and whether it is active. The customers'
//! API puts an organization's again beside a write of who may do what there, the operators' a
//! project's beside a suspension of it (#552): its revision moves, so a write that was allowed before, or
//! a delete's mark, is refused. A folder's (#559) the operators' API never puts, as it suspends none.
//! Neither changes the key, so the controller program takes nothing else from them: one key in a
//! transaction, on the condition of its revision, with the bytes held at that revision, and only while
//! they say active. A put or a delete by itself is refused where the lists are checked ([`Seam::put`]).

use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_store::{Condition, FailedCondition, Key, Operation, Store, StoreError, Transaction};

use crate::{Caller, List, Seam};

/// The organizations' state keys ([`crate::tenancy_state_key`]).
const ORGANIZATIONS: List = List {
    allowed: &["tenancy/state/organizations"],
    but: &[],
};

/// The projects' state keys, but those in the platform's own organization
/// (`torngat_api::tenancy::SYSTEM_ORGANIZATION`, #553): the operators' API makes, marks and ends
/// those.
const PROJECTS: List = List {
    allowed: &["tenancy/state/orgs/*/projects"],
    but: &["tenancy/state/orgs/system"],
};

/// Whose state `key` holds, if `caller` may put it only again, as it is.
pub(crate) fn only_again(caller: Caller, key: &Key) -> Option<TenancyKind> {
    let (keys, kind) = match caller {
        Caller::Tenant => (&ORGANIZATIONS, TenancyKind::Organization),
        Caller::Platform => (&PROJECTS, TenancyKind::Project),
        _ => return None,
    };
    keys.holds_key(key.as_str()).then_some(kind)
}

impl Seam {
    /// Checks `txn`, whose keys are on the caller's lists, against the rule. `store` takes it only
    /// while the revision checked is the key's, so what was read here still holds then.
    pub(crate) async fn may_put_again(
        &self,
        store: &Store,
        txn: &Transaction,
    ) -> Result<(), StoreError> {
        let mut puts = txn.operations.iter().filter_map(|o| match o {
            Operation::Put { key, value } => {
                only_again(self.caller, key).map(|kind| (key, value, kind))
            }
            Operation::Delete { .. } => None,
        });
        let Some((key, value, kind)) = puts.next() else {
            return Ok(());
        };
        let refused = || Err(self.refusal("change", key.as_str()));
        let mut conditions = txn.conditions.iter().enumerate();
        let on = conditions.find_map(|(position, c)| match c {
            Condition::Revision { key: of, revision } if of == key => Some((position, *revision)),
            _ => None,
        });
        let (Some((position, revision)), None) = (on, puts.next()) else {
            return refused();
        };
        let held = match store.get(key).await? {
            Some(v) if v.revision == revision => v,
            // Answered here and not sent: at a revision ahead of the key's, a write of someone
            // else's may give it that one meanwhile, and `value` was not compared with that write's.
            other => {
                let current = other.map(|v| v.revision);
                let failed = vec![FailedCondition { position, current }];
                return Err(StoreError::ConditionFailed { failed });
            }
        };
        let active = StateKey::decode(kind, &held.value).is_ok_and(|s| s.state == State::Active);
        if active && held.value == *value {
            Ok(())
        } else {
            refused()
        }
    }
}
