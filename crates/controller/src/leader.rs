//! Who leads and whether this controller is current ([`torngat_members::leader`]), as the
//! controller uses them, and the refusal of a controller that does not lead.
//!
//! Every control call passes [`refuse_unless_leading`] before its handler runs (the control
//! server's interceptor, [`crate::serve`]), so before any store read and before the caller's
//! identity is checked: TLS has already checked that the caller holds a certificate of the cluster
//! CA. When this replica does not take itself for the leader, the call is refused with
//! `UNAVAILABLE` and the metadata of [`torngat_proto::leader`]: `torngat-not-leader: 1`, and the
//! leader's node and control endpoint when this replica knows them. The node then dials that
//! address at once. A hint is only where to dial: the node checks the controller it reaches as it
//! checks any (the cluster CA, `controller.torngat`), and never keeps it.

pub use torngat_members::leader::{Current, Known, Lead, Leader, Leading, Records};

use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER};

/// `Ok` while this replica takes itself for the leader; otherwise the refusal of
/// [`not_leader`]. Whether it really leads is decided later, by each act that needs it.
pub fn refuse_unless_leading(leader: &Leader) -> Result<(), tonic::Status> {
    match leader.leading() {
        Leading::Me => Ok(()),
        other => Err(not_leader(&other)),
    }
}

/// The refusal of a controller that does not lead: `UNAVAILABLE`, marked, with the leader's node
/// and control endpoint when known.
pub fn not_leader(leading: &Leading) -> tonic::Status {
    let mut status =
        tonic::Status::unavailable("this controller does not lead: retry at the leader");
    let md = status.metadata_mut();
    md.insert(NOT_LEADER, tonic::metadata::MetadataValue::from_static("1"));
    if let Leading::Other(Known { node, control, .. }) = leading {
        // A name and an address are plain ASCII: they always make a header value.
        if let Some(Ok(v)) = node.as_ref().map(|n| n.as_str().parse()) {
            md.insert(LEADER, v);
        }
        if let Some(Ok(v)) = control.map(|a| a.to_string().parse()) {
            md.insert(LEADER_ADDRESS, v);
        }
    }
    status
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// The refusal names the leader when known, and is marked whatever it knows.
    #[test]
    fn a_refusal_is_marked_and_names_the_leader_when_known() {
        let get = |s: &tonic::Status, k: &str| {
            s.metadata().get(k).map(|v| v.to_str().unwrap().to_owned())
        };
        let known = Leading::Other(Known {
            id: 3,
            node: Some(torngat_api::Name::new("ctl-3").unwrap()),
            control: Some("192.0.2.3:7443".parse().unwrap()),
            api: Some("192.0.2.3:8443".parse().unwrap()),
            join: Some("192.0.2.3:7444".parse().unwrap()),
        });
        let s = not_leader(&known);
        assert_eq!(s.code(), tonic::Code::Unavailable);
        assert_eq!(get(&s, NOT_LEADER).as_deref(), Some("1"));
        assert_eq!(get(&s, LEADER).as_deref(), Some("ctl-3"));
        assert_eq!(get(&s, LEADER_ADDRESS).as_deref(), Some("192.0.2.3:7443"));
        let unnamed = Leading::Other(Known {
            id: 3,
            node: None,
            control: None,
            api: None,
            join: None,
        });
        for s in [not_leader(&unnamed), not_leader(&Leading::Nobody)] {
            assert_eq!(get(&s, NOT_LEADER).as_deref(), Some("1"));
            assert_eq!(get(&s, LEADER), None);
            assert_eq!(get(&s, LEADER_ADDRESS), None);
        }
    }
}
