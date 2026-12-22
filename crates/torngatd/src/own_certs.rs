//! What the controller program signs for itself with the CA it holds, outside any operation of
//! its handle (#144 Q364 c): the first pair of the server certificates at `init`, at a restore
//! and at a restore in place ([`issue`]: the CA makes the key), and its own node's certificate
//! ([`NodeCerts`], [`OwnNode`]). The serving half of the server certificates, which asks for
//! them through `Server.Certificate`, is [`crate::certs`].
//!
//! Its node's certificate (`identity/node.pem`): its agent renews it over its connection like any
//! node's (`RenewCertificate`). Here too, for the key the node is enrolled with, when it is due or
//! has expired, at start and at each check ([`OwnNode::run`], a task of the controller program's
//! own since #144 S2-6a, apart from the server certificates' renewer): an expired certificate
//! cannot ask over the connection, which refuses it, so a failed re-sign at start is tried again
//! without a restart.
//! The controller program never opens the node's identity (#144 step 1, S1-6): it asks the agent
//! for a request of the node key and the chain held (`node_csr`), and hands it the chain it
//! signed (`node_certificate`), which the agent takes under its own rule and reads from the file
//! before asking itself ([`NodeCerts`]).

use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;

use time::OffsetDateTime;
use torngat_pki::{Ca, ServerRole, Validity, renew_due};

use crate::Res;
use crate::certs::{files, leaf};

/// Makes a server certificate for `role` with a new key, and writes both into `pki` (0600; never
/// over an existing file): by `init`, `restore` and a restore in place.
pub(crate) fn issue(pki: &Path, ca: &Ca, role: ServerRole) -> Res<()> {
    let issued = ca.issue_server(role)?;
    let (chain, key) = files(role);
    crate::write_private(&pki.join(chain), issued.chain_pem.as_bytes())?;
    crate::write_private(
        &pki.join(key),
        issued.key_pem.as_deref().unwrap_or_default().as_bytes(),
    )
}

/// Where its node's certificate is held, and its key.
pub(crate) enum NodeCerts {
    /// The agent's, asked over its socket.
    Agent(Arc<crate::program::Agent>),
    /// The file and the key, held here (tests of the renewal rule).
    #[cfg(test)]
    File {
        path: PathBuf,
        key: Box<torngat_agent::NodeKey>,
    },
}

impl NodeCerts {
    /// The leaf (DER) of the node's certificate held now, and a request (DER) of its key, made
    /// only when `due` says the leaf is due.
    pub(crate) async fn held(
        &self,
        due: impl Fn(&[u8]) -> Res<bool>,
    ) -> Res<(Vec<u8>, Option<Vec<u8>>)> {
        match self {
            Self::Agent(agent) => {
                // The chain first; the request (a TPM signature) only when due, with the chain it
                // was made beside (the agent may have taken another meanwhile).
                let current = leaf(agent.node_chain().await?.as_bytes())?;
                if !due(&current)? {
                    return Ok((current, None));
                }
                let (csr, chain) = agent.node_csr().await?;
                let current = leaf(chain.as_bytes())?;
                let csr = due(&current)?.then_some(csr);
                Ok((current, csr))
            }
            #[cfg(test)]
            Self::File { path, key } => {
                let current = leaf(&std::fs::read(path)?)?;
                // Slow for a TPM key.
                let csr = match due(&current)? {
                    true => Some(torngat_agent::blocking(|| key.csr())?),
                    false => None,
                };
                Ok((current, csr))
            }
        }
    }

    /// Gives `pem` to the node: whether it was taken (a later one held stays).
    async fn take(&self, pem: &str) -> Res<bool> {
        match self {
            Self::Agent(agent) => Ok(matches!(
                agent.node_certificate(pem).await?,
                torngat_local::message::Outcome::Taken
            )),
            #[cfg(test)]
            Self::File { path, .. } => Ok(torngat_agent::replace_certificate(path, pem.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?),
        }
    }
}

/// The controller's own node, whose certificate it re-signs with the CA it holds.
pub(crate) struct OwnNode {
    pub ca: Arc<Ca>,
    pub store: torngat_store::Store,
    pub node: torngat_api::Name,
    pub node_certs: NodeCerts,
}

impl OwnNode {
    /// Re-signs this node's certificate (`node.pem`) if it is due at `now` (or expired), for the
    /// key it is enrolled with. Whether it did.
    pub async fn node(&self, now: OffsetDateTime) -> Res<bool> {
        let due = |c: &[u8]| Ok(renew_due(&Validity::of(c)?, now));
        let (current, Some(csr)) = self.node_certs.held(due).await? else {
            return Ok(false);
        };
        let issued = torngat_controller::identity::resign_due(
            &self.store,
            &self.ca,
            &self.node,
            &current,
            &csr,
            now,
        )
        .await?
        .ok_or("node certificate not due")?;
        // The agent may have written a later one meanwhile: that one stays.
        let written = self.node_certs.take(&issued.chain_pem).await?;
        if written {
            tracing::info!(node = %self.node, not_after = %issued.not_after, "node certificate renewed");
        }
        Ok(written)
    }

    /// [`OwnNode::node`] at `now`; a failure is logged, and tried again at the next check.
    pub async fn check(&self, now: OffsetDateTime) {
        if let Err(e) = self.node(now).await {
            tracing::warn!(node = %self.node, error = %e, "cannot renew the node certificate");
        }
    }

    /// Checks every [`crate::certs::CHECK_EVERY`], forever.
    pub async fn run(self) {
        loop {
            tokio::time::sleep(crate::certs::CHECK_EVERY).await;
            self.check(OffsetDateTime::now_utc()).await;
        }
    }
}
