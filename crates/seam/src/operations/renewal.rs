//! `Node.RenewalToken` (owner's decision Q322 a).

use torngat_api::Name;
use torngat_api::join::MAX_TTL_SECONDS;
use torngat_api::node::{Node, NodePhase};
use torngat_pki::{NodeIdentity, RenewalTokenRecord};
use torngat_store::{Key, Precondition, Store, StoreError};

use super::OpError;

/// `Node.RenewalToken`: puts `record` as node `node`'s renewal token in its identity, in place of
/// any it had; whether it replaced one. The serving program made the token and sends its record
/// only (the SHA-256 of its secret and its times), so no secret crosses. Checked on its own reads:
/// refused for `own` (the node of this controller: `torngatd run` renews its certificate, no token
/// is made for it), a node with no record, one being removed (decommissioned) or one with no
/// identity, and for a record that is not one the API makes (a hash that is not SHA-256 in
/// lowercase hex, an expiry not after its creation or beyond the longest time a token is given).
/// It changes the token field only, on the condition that the identity is as read.
///
/// Not covered: the write is conditioned on the identity alone, not on the node record it read, so
/// a node decommissioned between the two reads and the write still gets the token (its identity
/// goes with the node's removal).
pub async fn set_renewal_token(
    store: &Store,
    own: Option<&Name>,
    node: &Name,
    record: RenewalTokenRecord,
) -> Result<bool, OpError> {
    if own == Some(node) {
        return Err(OpError::Refused(format!(
            "{node} runs the controller: `torngatd run` renews its certificate"
        )));
    }
    let hash = &record.secret_sha256;
    let life = record.expire_time - record.create_time;
    let max = time::Duration::seconds(MAX_TTL_SECONDS.try_into().unwrap_or(i64::MAX));
    if hash.len() != 64
        || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || life <= time::Duration::ZERO
        || life > max
    {
        return Err(OpError::Refused(
            "not a renewal token record the API makes".into(),
        ));
    }
    let Some(cur) = store
        .get(&Key::new("platform", ["nodes", node.as_str()])?)
        .await?
    else {
        return Err(OpError::Refused(format!("there is no node {node}")));
    };
    let record_of: Node = serde_json::from_slice(&cur.value)?;
    if record_of.status.phase == NodePhase::Decommissioned {
        return Err(OpError::Refused(format!("node {node} is being removed")));
    }
    let at = Key::new("platform", ["nodeidentities", node.as_str()])?;
    let Some(iv) = store.get(&at).await? else {
        return Err(OpError::Refused(format!(
            "node {node} has no identity: it was removed, join it again"
        )));
    };
    let mut ident: NodeIdentity = serde_json::from_slice(&iv.value)?;
    let expire_time = record.expire_time;
    let replaced = ident.renewal_token.replace(record).is_some();
    // On the identity read: a node removed meanwhile gets no token, and one renewed meanwhile
    // keeps its new expiry.
    match store
        .put(
            at,
            serde_json::to_vec(&ident)?,
            Precondition::Revision(iv.revision),
        )
        .await
    {
        Ok(_) => {
            tracing::info!(node = %node, %expire_time, replaced, "renewal token recorded");
            Ok(replaced)
        }
        Err(StoreError::PreconditionFailed { .. }) => Err(OpError::Conflict(
            "the node's identity changed; retry".into(),
        )),
        Err(e) => Err(e.into()),
    }
}
