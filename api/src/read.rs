//! How a client may ask for a read to be served (#144 8d).
//!
//! A read call is served, call by call, from a controller's own copy while it follows the leader
//! closely, from that copy once it is brought up to date with the leader, or by the leader: the
//! server decides per call. A client that needs the leader's answer for one call says so with
//! [`CONSISTENCY`]`=leader` ([`Consistency::Leader`]); the server then sends that call to the
//! leader whatever its mode. Expected to be rarely used: the other modes already answer data no
//! more than a few seconds behind, or current.
//!
//! A client that has written something and must read it back, or at least as new, gives the
//! revision token the server gave it with [`MIN_REVISION`]: the text of an etag without its
//! quotes. The call is then answered from a state that holds every write up to that point. The
//! token is opaque: the server decodes it, a client never does.
//!
//! The parameters are accepted on every route; any other value of [`CONSISTENCY`], an empty
//! one, a [`MIN_REVISION`] that is not a token of this cluster, or a parameter given twice is
//! refused `400` (after the caller is authenticated). A server of an earlier release ignores
//! them, as it ignores any query parameter it does not know, and serves every call by the leader
//! anyway, which holds every write it acknowledged.

use serde::{Deserialize, Serialize};

/// The query parameter's name.
pub const CONSISTENCY: &str = "consistency";

/// The name of the query parameter that asks for a state at least as new as a revision token.
pub const MIN_REVISION: &str = "min_revision";

/// How a read is served.
///
/// What a client may ask of a read with [`CONSISTENCY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Consistency {
    /// From the newest state, never from a copy that may be some seconds old.
    ///
    /// Served by the leader, current: never from another controller's copy.
    Leader,
}

/// The parameters [`CONSISTENCY`] and [`MIN_REVISION`] in a query string: what a server reads of
/// it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReadParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<Consistency>,
    /// A revision token, as the server gave it (opaque; checked by the server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_revision: Option<String>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The parameter on the wire, as a client sends it and a server reads it: `leader` only;
    /// known answers, only ever added.
    #[test]
    fn the_consistency_parameter_on_the_wire() {
        assert_eq!(CONSISTENCY, "consistency");
        assert_eq!(
            serde_json::to_value(Consistency::Leader).unwrap(),
            serde_json::json!("leader")
        );
        let p: ReadParams =
            serde_json::from_value(serde_json::json!({"consistency": "leader"})).unwrap();
        assert_eq!(p.consistency, Some(Consistency::Leader));
        let none: ReadParams = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(none, ReadParams::default());
        assert_eq!(MIN_REVISION, "min_revision");
        let p: ReadParams = serde_json::from_value(
            serde_json::json!({"min_revision": "AREREREREREREREREREREREAAAAAAAAABw"}),
        )
        .unwrap();
        assert_eq!(
            p.min_revision.as_deref(),
            Some("AREREREREREREREREREREREAAAAAAAAABw")
        );
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            serde_json::json!({"min_revision": "AREREREREREREREREREREREAAAAAAAAABw"})
        );
        assert!(
            serde_json::from_value::<ReadParams>(serde_json::json!({"min_revision": 7})).is_err()
        );
        for bad in ["local", "Leader", "", "current"] {
            assert!(
                serde_json::from_value::<ReadParams>(serde_json::json!({"consistency": bad}))
                    .is_err(),
                "{bad:?}"
            );
        }
    }
}
