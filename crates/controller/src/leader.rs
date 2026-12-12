//! Who leads and whether this controller is current ([`torngat_members::leader`]), as the
//! controller uses them, and the refusal of a controller that does not lead.
//!
//! Every control call passes [`admit`] before its handler runs (the control server's gate,
//! [`crate::serve`]), so before any store read and before the caller's identity is checked: TLS
//! has already checked that the caller holds a certificate of the cluster CA. When this replica
//! does not take itself for the leader, the call is refused with `UNAVAILABLE` and the metadata of
//! [`torngat_proto::leader`]: `torngat-not-leader: 1`, and the leader's node and control endpoint
//! when this replica knows them. The node then dials that address at once. A hint is only where to
//! dial: the node checks the controller it reaches as it checks any (the cluster CA,
//! `controller.torngat`), and never keeps it. The one exception (#144 7d, behind the cluster's
//! setting `platform/settings/nodestreams`, off by default): a node's `Sync` stream and its
//! `Heartbeat`, which a voting controller that does not lead serves while it is current, and
//! otherwise refuses with `torngat-not-current: 1` ([`not_current`]).

pub use torngat_members::leader::{Current, Known, Lead, Leader, Leading, Records};

use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER};

/// The calls of the `Control` service that a controller that does not lead may serve a node
/// (#144 7d, Q146 a): its `Sync` stream and that stream's `Heartbeat`, and only while
/// [`OffLeader::Serves`]. Every other call is [`LEADER_ONLY`].
pub const SERVED_OFF_THE_LEADER: [&str; 2] = ["Sync", "Heartbeat"];

/// The calls of the `Control` service that only the leader serves. A call in neither list (one
/// added to `control.proto` later) is refused off the leader as these are, and fails
/// `every_control_call_is_classified_for_the_gate` until it is classified.
pub const LEADER_ONLY: [&str; 13] = [
    "Register",
    "ReportInstance",
    "ReportPool",
    "ReportVolume",
    "ReportImage",
    "GetVolumeKey",
    "ReadUpload",
    "Requests",
    "Console",
    "RenewCertificate",
    "IssueMemberCertificates",
    "GetGuestConfig",
    "GetHostTarget",
];

/// What a replica that does not take itself for the leader may do with a node's `Sync` stream
/// and its `Heartbeat` now (the node index decides: `NodeIndex::off_leader`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffLeader {
    /// The cluster's setting is `leader` (or not read yet): as before 7d, refused as every call.
    Off,
    /// The setting is `voters` and this replica serves them now (it votes, knows a leader, is
    /// current, its index is ready).
    Serves,
    /// The setting is `voters` but this replica cannot serve them now: refused as not current.
    NotCurrent,
}

/// The control endpoint's gate, before any handler and so before any store read: what a call of
/// `method` (the last part of its path) gets on a replica that sees `leading`, where `off` is
/// what it may serve off the leader. The leader (as this replica takes itself to be) passes every
/// call; another replica passes only [`SERVED_OFF_THE_LEADER`] while [`OffLeader::Serves`],
/// refuses those as not current while [`OffLeader::NotCurrent`] ([`not_current`]), and refuses
/// everything else as a controller that does not lead ([`not_leader`]). Pure.
pub fn admit(leading: &Leading, method: &str, off: OffLeader) -> Result<(), tonic::Status> {
    if *leading == Leading::Me {
        return Ok(());
    }
    match (SERVED_OFF_THE_LEADER.contains(&method), off) {
        (true, OffLeader::Serves) => Ok(()),
        (true, OffLeader::NotCurrent) => Err(not_current()),
        _ => Err(not_leader(leading)),
    }
}

/// The refusal of a controller that does not lead and cannot serve a node's `Sync` stream or its
/// `Heartbeat` now (#144 7d): `UNAVAILABLE`, marked `torngat-not-current: 1`, never with the
/// marker of [`not_leader`] nor a hint: the leader has not moved, the node takes its stream from
/// it.
pub fn not_current() -> tonic::Status {
    let mut status = tonic::Status::unavailable(
        "this controller is not current: take the stream from the leader",
    );
    status.metadata_mut().insert(
        torngat_proto::leader::NOT_CURRENT,
        tonic::metadata::MetadataValue::from_static("1"),
    );
    status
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

    /// The `Control` service's calls, from `control.proto` (its comments left out).
    fn proto_calls() -> std::collections::BTreeSet<String> {
        let proto: String = include_str!("../../proto/proto/control.proto")
            .lines()
            .map(|l| l.split("//").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        let service = &proto[proto.find("service Control {").expect("the service")..];
        let service = &service[..service.find('}').expect("its end")];
        service
            .split("rpc ")
            .skip(1)
            .map(|r| r.split('(').next().unwrap_or_default().trim().to_owned())
            .collect()
    }

    /// #144 7d (Q146 a): every call of the `Control` service is classified for the gate, and only
    /// `Sync` and `Heartbeat` can pass off the leader. A call added to `control.proto` fails this
    /// until it is put in one list (it is refused off the leader meanwhile).
    #[test]
    fn every_control_call_is_classified_for_the_gate() {
        let calls = proto_calls();
        assert_eq!(calls.len(), 15, "{calls:?}");
        let classified: std::collections::BTreeSet<String> = SERVED_OFF_THE_LEADER
            .iter()
            .chain(LEADER_ONLY.iter())
            .map(|c| (*c).to_owned())
            .collect();
        assert_eq!(classified, calls, "every call in exactly one list");
        assert_eq!(SERVED_OFF_THE_LEADER.len() + LEADER_ONLY.len(), calls.len());
        assert_eq!(SERVED_OFF_THE_LEADER, ["Sync", "Heartbeat"]);
    }

    /// #144 7d: the gate over every call and every case. The leader passes all. Off the leader,
    /// a call that is not `Sync` or `Heartbeat` is refused as not the leader whatever the
    /// setting; `Sync` and `Heartbeat` pass only while served, are refused as not current (never
    /// with the not-leader marker or a hint) when the setting is on but this replica cannot serve,
    /// and as not the leader with the setting off (as before 7d). An unknown call is refused.
    #[test]
    fn only_sync_and_heartbeat_pass_off_the_leader() {
        use torngat_proto::leader::NOT_CURRENT;
        let other = Leading::Other(Known {
            id: 3,
            node: Some(torngat_api::Name::new("ctl-3").unwrap()),
            control: Some("192.0.2.3:7443".parse().unwrap()),
            api: None,
            join: None,
        });
        let mut calls: Vec<String> = proto_calls().into_iter().collect();
        calls.push("Unknown".into());
        let marks = |s: &tonic::Status| {
            (
                s.metadata().get(NOT_LEADER).is_some(),
                s.metadata().get(NOT_CURRENT).is_some(),
                s.metadata().get(LEADER_ADDRESS).is_some(),
            )
        };
        for call in &calls {
            let served = SERVED_OFF_THE_LEADER.contains(&call.as_str());
            for off in [OffLeader::Off, OffLeader::Serves, OffLeader::NotCurrent] {
                assert!(admit(&Leading::Me, call, off).is_ok(), "{call} {off:?}");
                for leading in [&other, &Leading::Nobody] {
                    let got = admit(leading, call, off);
                    match (served, off) {
                        (true, OffLeader::Serves) => assert!(got.is_ok(), "{call}"),
                        (true, OffLeader::NotCurrent) => {
                            let s = got.unwrap_err();
                            assert_eq!(s.code(), tonic::Code::Unavailable);
                            assert_eq!(marks(&s), (false, true, false), "{call}");
                        }
                        _ => {
                            let s = got.unwrap_err();
                            assert_eq!(s.code(), tonic::Code::Unavailable);
                            let hint = *leading == other;
                            assert_eq!(marks(&s), (true, false, hint), "{call} {off:?}");
                        }
                    }
                }
            }
        }
    }
}
