//! The controller's own loop (#144 S2-4b): the leader's passes that stay with the keys, on the
//! controller program's own store, apart from the scheduling code ([`crate::sched`]). Each round
//! confirms the lead before its first pass and stops before its next pass once the replica no
//! longer takes itself for the leader: the member removals at every round, and every
//! [`HOUSEKEEPING_EVERY`] the expiry of join and renewal tokens, the destruction of the keys of
//! volumes that are gone, the keys a controller member needs made `ready`, the cluster level, and
//! once a day the warning of nodes whose certificate renewal has not succeeded.

use std::time::{Duration, Instant};

use torngat_store::StoreError;

use crate::{Controller, Unanswered, identity, level, membership, removals};

/// How often the controller's own loop runs its periodic passes (token expiry, destroyed volume
/// keys, controller members that hold the keys, the cluster level).
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(60);
/// How often it warns of nodes whose certificate renewal has not succeeded.
const CERTIFICATES_EVERY: Duration = Duration::from_secs(24 * 3600);

/// What the controller's own loop keeps from one round to the next.
#[derive(Debug, Default)]
pub(crate) struct Last {
    housekeeping: Option<Instant>,
    certificates: Option<Instant>,
    /// Since when the confirmations have failed for want of an answer, if the last one did:
    /// logged at the first, then once a minute until one succeeds (#205 C3b).
    unanswered: Option<Unanswered>,
}

/// The controller's own loop: a round every `every`, forever (ended when its task is aborted).
pub(crate) async fn run(ctl: Controller, every: Duration) {
    let mut last = Last::default();
    loop {
        once(&ctl, &mut last).await;
        tokio::time::sleep(every).await;
    }
}

/// One round of the controller's own loop: the confirmation, then its passes.
pub(crate) async fn once(ctl: &Controller, last: &mut Last) {
    match ctl.store.confirm_leader().await {
        Ok(()) => {
            if last.unanswered.take().is_some() {
                tracing::info!("confirmed as the leader again: the controller's own passes resume");
            }
        }
        // Another controller leads, or none does yet; or this one is stopping.
        Err(StoreError::NotLeader { .. } | StoreError::Closed) => return,
        Err(e) => {
            if let Some(for_) = Unanswered::due(&mut last.unanswered, Instant::now()) {
                tracing::warn!(error = %e, for_s = for_.as_secs(),
                    "not confirmed as the leader: no round of the controller's own passes until \
                     it is");
            }
            return;
        }
    }
    let leads = || ctl.store.believes_leader();
    // At every round: a renewal or a role given back waits for it.
    let now = time::OffsetDateTime::now_utc();
    match removals::members_once(&ctl.store, ctl.serving.cluster.as_ref(), now).await {
        Ok(_) | Err(membership::ReconcileError::NotLeader) => {}
        Err(e) => tracing::warn!(error = %e, "member removal pass failed"),
    }
    if !leads()
        || last
            .housekeeping
            .is_some_and(|t| t.elapsed() < HOUSEKEEPING_EVERY)
    {
        return;
    }
    last.housekeeping = Some(Instant::now());
    // Expired tokens are already refused.
    if let Err(e) = crate::expire_join_tokens_once(&ctl.store).await {
        tracing::warn!(error = %e, "join token expiry pass failed");
    }
    if !leads() {
        return;
    }
    // Also so that the previous version can read those identities again.
    let now = time::OffsetDateTime::now_utc();
    let max = identity::MAX_TOKEN_EXPIRIES;
    if let Err(e) = identity::expire_renewal_tokens_once(&ctl.store, now, max).await {
        tracing::warn!(error = %e, "renewal token expiry pass failed");
    }
    if !leads() {
        return;
    }
    if let Err(e) = crate::destroy_volume_keys_once(&ctl.store).await {
        tracing::warn!(error = %e, "volume key pass failed");
    }
    if !leads() {
        return;
    }
    match crate::controller_keys::ready_once(ctl, time::OffsetDateTime::now_utc()).await {
        Ok(ids) if !ids.is_empty() => tracing::info!(?ids, "controller members ready"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "controller members' ready pass failed"),
    }
    if !leads() {
        return;
    }
    if let Some(own) = level::own() {
        match level::level_once(&ctl.store, own).await {
            Ok(Some(to)) => tracing::info!(level = %to, "the cluster level was raised"),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "cluster level pass failed"),
        }
    }
    // Once a day: nodes whose certificate renewal has not succeeded.
    if leads()
        && last
            .certificates
            .is_none_or(|t| t.elapsed() >= CERTIFICATES_EVERY)
    {
        last.certificates = Some(Instant::now());
        let now = time::OffsetDateTime::now_utc();
        if let Err(e) = identity::warn_expiring_once(&ctl.store, now).await {
            tracing::warn!(error = %e, "certificate expiry pass failed");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::Arc;

    use time::OffsetDateTime;
    use torngat_pki::JoinTokenRecord;
    use torngat_store::Precondition;

    use super::*;
    use crate::keys;

    /// #144 S2-4b (spec-144-s2-4 4.4 test 4; docs/SECURITY-NOTES.md, leader-only work): the
    /// controller's own loop confirms the lead before its passes. On a leader just deposed (its
    /// store answers reads and writes, but refuses the confirmation), with a join token expired, a
    /// round of it asks the store for no read and no write: no token is expired, no key destroyed,
    /// no member step made. Once confirmed, the same round expires the token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_controller_s_own_loop_confirms_before_its_passes() {
        let (_dir, s) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            s.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let now = OffsetDateTime::now_utc();
        let token = JoinTokenRecord {
            id: "t1".into(),
            secret_sha256: "00".repeat(32),
            node: None,
            description: String::new(),
            create_time: now - time::Duration::hours(2),
            expire_time: now - time::Duration::hours(1),
            ek_sha256: None,
        };
        let key = keys::join_token("t1").unwrap();
        let value = serde_json::to_vec(&token).unwrap();
        s.put(key.clone(), value, Precondition::Absent)
            .await
            .unwrap();
        s.refuse_confirmations(true);
        let before = s.op_counts();
        let mut last = Last::default();
        once(&ctl, &mut last).await;
        assert_eq!(s.op_counts(), before, "no read, no write");
        assert!(last.housekeeping.is_none(), "no periodic pass begun");
        s.refuse_confirmations(false);
        once(&ctl, &mut last).await;
        assert!(
            s.get(&key).await.unwrap().is_none(),
            "expired once confirmed"
        );
        s.shutdown().await.unwrap();
    }
}
