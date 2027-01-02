//! Generated gRPC code for the internal control protocol (`proto/control.proto`), the protocol
//! between members (`proto/peer.proto`), the seam between a controller's programs on one
//! machine (`proto/seam.proto`, [`seam`]), the liveness stream between two of them
//! (`proto/heard.proto`, [`heard`]) and the local channel for consoles and finished uploads
//! (`proto/console.proto`, [`console`]).

#![allow(
    missing_debug_implementations,
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used
)]

/// Version tag of the JSON payloads carried in the protocol.
pub const API_VERSION: &str = "v1alpha1";

pub mod codec;
pub mod console;
pub mod heard;
pub mod http2;
pub mod protocol;
pub mod seam;
pub mod sync;

pub use protocol::{CONTROL_PROTOCOL, CONTROL_PROTOCOL_OLDEST, MAX_CONTROL_PROTOCOL};

/// The response metadata of a controller that does not lead: it refuses every control call with
/// `UNAVAILABLE` and these, so that a node goes to the leader at once.
pub mod leader {
    /// Present (`1`) on every refusal of a controller that does not lead.
    pub const NOT_LEADER: &str = "torngat-not-leader";
    /// The node of the leader it knows, when it knows one.
    pub const LEADER: &str = "torngat-leader";
    /// That leader's control endpoint (`ip:port`), when it knows it.
    pub const LEADER_ADDRESS: &str = "torngat-leader-address";
    /// Present (`1`) when a controller that does not lead cannot serve a node's `Sync` stream, or
    /// that stream's `Heartbeat`, now (#144 7d: it does not vote, knows no leader, is not current
    /// with the leader, or its index is not ready): the node takes its stream from the leader.
    /// Never with [`NOT_LEADER`], and never a sign that the leader moved.
    pub const NOT_CURRENT: &str = "torngat-not-current";
    /// How long to wait before trying again, in milliseconds, on a refusal of a controller that
    /// cannot serve now (a `Sync` stream refused or ended to be tried again).
    pub const RETRY_AFTER: &str = "torngat-retry-after-ms";
}

pub mod v1 {
    tonic::include_proto!("torngat.control.v1");

    impl std::fmt::Debug for VolumeKeyResponse {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("VolumeKeyResponse(<redacted>)")
        }
    }

    impl std::fmt::Debug for GuestConfig {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("GuestConfig")
                .field("ssh_keys", &self.ssh_keys.len())
                .field("user_data", &self.user_data.as_ref().map(|u| u.len()))
                .field("generation", &self.generation)
                .finish()
        }
    }

    impl std::fmt::Debug for JoinRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("JoinRequest")
                .field("api_version", &self.api_version)
                .field("token_id", &self.token_id)
                .field("token_secret", &"<redacted>")
                .field("node_name", &self.node_name)
                .field("csr_der", &self.csr_der.len())
                .finish()
        }
    }

    impl std::fmt::Debug for TpmJoinRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let mut s = f.debug_struct("TpmJoinRequest");
            s.field("api_version", &self.api_version)
                .field("token_id", &self.token_id)
                .field("token_secret", &"<redacted>")
                .field("node_name", &self.node_name)
                .field("csr_der", &self.csr_der.len())
                .field("ek_cert_der", &self.ek_cert_der.len());
            // A value this release does not know is shown as it came, not as `Unstated`.
            match RootDisk::try_from(self.root_disk) {
                Ok(d) => s.field("root_disk", &d),
                Err(_) => s.field("root_disk", &self.root_disk),
            };
            s.finish_non_exhaustive()
        }
    }

    impl std::fmt::Debug for RenewWithTokenRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RenewWithTokenRequest")
                .field("api_version", &self.api_version)
                .field("token", &"<redacted>")
                .field("csr_der", &self.csr_der.len())
                .finish()
        }
    }

    impl std::fmt::Debug for TpmChallenge {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TpmChallenge")
                .field("challenge_id", &self.challenge_id)
                .field("id_object", &"<redacted>")
                .field("encrypted_secret", &"<redacted>")
                .field("nonce", &self.nonce)
                .finish()
        }
    }

    impl std::fmt::Debug for TpmJoinAnswer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TpmJoinAnswer")
                .field("challenge_id", &self.challenge_id)
                .field("activated_secret", &"<redacted>")
                .field("boot", &self.boot)
                .finish_non_exhaustive()
        }
    }

    // A boot log is up to a megabyte: its length only.
    impl std::fmt::Debug for BootQuote {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("BootQuote")
                .field("quote", &self.quote.len())
                .field("signature", &self.signature.len())
                .field("pcr7", &self.pcr7.len())
                .field("pcr11", &self.pcr11.len())
                .field("event_log", &self.event_log.len())
                .field("ak_public", &self.ak_public.len())
                .finish()
        }
    }
}

/// Protocol between the members of the store's Raft group (`proto/peer.proto`), served and
/// called by `crates/peer`.
pub mod peer {
    pub mod v1 {
        tonic::include_proto!("torngat.peer.v1");

        // Bodies are Raft's log entries and snapshots, which hold the store's values: never shown.
        impl std::fmt::Debug for RaftRequest {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("RaftRequest")
                    .field("envelope", &self.envelope)
                    .field("body", &self.body.len())
                    .finish()
            }
        }

        impl std::fmt::Debug for RaftReply {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("RaftReply")
                    .field("envelope", &self.envelope)
                    .field("body", &self.body.len())
                    .finish()
            }
        }

        impl std::fmt::Debug for SnapshotChunk {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("SnapshotChunk")
                    .field("envelope", &self.envelope)
                    .field("head", &self.head.len())
                    .field("data", &self.data.len())
                    .field("total_len", &self.total_len)
                    .finish()
            }
        }

        // The keys a leader needs: never shown, not even their length.
        impl std::fmt::Debug for ControllerKeysReply {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("ControllerKeysReply(<redacted>)")
            }
        }

        // Stored values, and the client secret of an identity provider: never shown.
        impl std::fmt::Debug for CustomersRequest {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CustomersRequest(<redacted>)")
            }
        }

        impl customers_request::Call {
            /// Its gRPC path on the customers' socket of the seam.
            pub fn path(&self) -> &'static str {
                match self {
                    Self::Put(_) => "/torngat.seam.v1.Store/Put",
                    Self::Delete(_) => "/torngat.seam.v1.Store/Delete",
                    Self::Transact(_) => "/torngat.seam.v1.Store/Transact",
                    Self::UidNew(_) => "/torngat.seam.v1.Operations/UidNew",
                    Self::ProjectEnd(_) => "/torngat.seam.v1.Operations/ProjectEnd",
                    Self::QuotaUse(_) => "/torngat.seam.v1.Operations/QuotaUse",
                    Self::ProviderSealSecret(_) => "/torngat.seam.v1.Operations/ProviderSealSecret",
                }
            }
        }

        impl std::fmt::Debug for customers_request::Call {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("Call(<redacted>)")
            }
        }

        // Zeroed when dropped: the leader builds the message from them last, the member takes
        // them out at once (`std::mem::take`), and what is left of either copy is erased here.
        // (The transport's own buffers and TLS records are not: see docs/SECURITY-NOTES.md.)
        impl Drop for ControllerKeysReply {
            fn drop(&mut self) {
                use zeroize::Zeroize;
                self.ca_key_pem.zeroize();
                self.platform_key.zeroize();
            }
        }
    }
}

/// Contract with storage drivers (`proto/storage.proto`).
pub mod storage {
    pub mod v1 {
        tonic::include_proto!("torngat.storage.v1");
    }
}

#[cfg(test)]
mod tests {
    use super::v1::{
        JoinRequest, RenewWithTokenRequest, TpmChallenge, TpmJoinAnswer, TpmJoinRequest,
    };

    const SECRET: [u8; 32] = [0xa5; 32];

    /// The secret as the derived `Debug` of a `bytes` field would print it.
    fn shown(s: &[u8]) -> String {
        format!("{s:?}")
    }

    #[test]
    fn join_requests_never_show_the_token_secret() {
        let join = JoinRequest {
            api_version: "v1alpha1".into(),
            token_id: "0123456789abcdef".into(),
            token_secret: SECRET.to_vec(),
            node_name: "n1".into(),
            csr_der: vec![1, 2, 3],
        };
        let tpm = TpmJoinRequest {
            api_version: "v1alpha1".into(),
            token_id: "0123456789abcdef".into(),
            token_secret: SECRET.to_vec(),
            node_name: "n1".into(),
            csr_der: vec![1, 2, 3],
            ek_cert_der: vec![],
            ak_public: vec![],
            node_key_public: vec![],
            root_disk: 0,
        };
        for d in [format!("{join:?}"), format!("{tpm:?}")] {
            assert!(!d.contains(&shown(&SECRET)), "{d}");
            assert!(!d.contains("165, 165"), "{d}");
            // Still useful for debugging.
            assert!(d.contains("0123456789abcdef") && d.contains("n1"), "{d}");
        }
    }

    /// `TpmJoinRequest` as the release before `root_disk` defined it.
    #[derive(Clone, PartialEq, prost::Message)]
    struct PreviousTpmJoinRequest {
        #[prost(string, tag = "1")]
        api_version: String,
        #[prost(string, tag = "2")]
        token_id: String,
        #[prost(bytes = "vec", tag = "3")]
        token_secret: Vec<u8>,
        #[prost(string, tag = "4")]
        node_name: String,
        #[prost(bytes = "vec", tag = "5")]
        csr_der: Vec<u8>,
        #[prost(bytes = "vec", tag = "6")]
        ek_cert_der: Vec<u8>,
        #[prost(bytes = "vec", tag = "7")]
        ak_public: Vec<u8>,
        #[prost(bytes = "vec", tag = "8")]
        node_key_public: Vec<u8>,
    }

    #[test]
    fn a_tpm_join_request_is_read_by_the_previous_release_and_from_it() {
        use super::v1::RootDisk;
        use prost::Message;
        let previous = PreviousTpmJoinRequest {
            api_version: "v1alpha1".into(),
            token_id: "0123456789abcdef".into(),
            token_secret: vec![7; 32],
            node_name: "n2".into(),
            csr_der: vec![1, 2, 3],
            ek_cert_der: vec![4, 5],
            ak_public: vec![6],
            node_key_public: vec![8, 9],
        };
        let current = TpmJoinRequest {
            api_version: previous.api_version.clone(),
            token_id: previous.token_id.clone(),
            token_secret: previous.token_secret.clone(),
            node_name: previous.node_name.clone(),
            csr_der: previous.csr_der.clone(),
            ek_cert_der: previous.ek_cert_der.clone(),
            ak_public: previous.ak_public.clone(),
            node_key_public: previous.node_key_public.clone(),
            root_disk: RootDisk::Provisional as i32,
        };
        // A node of the previous release, to a controller of this one: not stated.
        let read = TpmJoinRequest::decode(previous.encode_to_vec().as_slice()).unwrap();
        assert_eq!(read.root_disk(), RootDisk::Unstated);
        assert_eq!(
            read,
            TpmJoinRequest {
                root_disk: 0,
                ..current.clone()
            }
        );
        // A node of this release, to a controller of the previous one: the rest reads as before.
        let read = PreviousTpmJoinRequest::decode(current.encode_to_vec().as_slice()).unwrap();
        assert_eq!(read, previous);
    }

    #[test]
    fn a_tpm_join_request_shows_a_root_disk_value_it_does_not_know_as_it_came() {
        use super::v1::RootDisk;
        let mut r = TpmJoinRequest {
            root_disk: RootDisk::Provisional as i32,
            ..Default::default()
        };
        assert!(format!("{r:?}").contains("root_disk: Provisional"), "{r:?}");
        r.root_disk = 42;
        let d = format!("{r:?}");
        assert!(
            d.contains("root_disk: 42") && !d.contains("Unstated"),
            "{d}"
        );
    }

    #[test]
    fn renewal_requests_never_show_the_token() {
        let secret = "a5".repeat(32);
        let r = RenewWithTokenRequest {
            api_version: "v1alpha1".into(),
            token: format!("torngatr1.n1.{secret}"),
            csr_der: vec![1, 2, 3],
        };
        let d = format!("{r:?}");
        assert!(!d.contains(&secret) && !d.contains("torngatr1"), "{d}");
        assert!(d.contains("v1alpha1") && d.contains("csr_der: 3"), "{d}");
    }

    /// Raft's messages between members carry the store's values (log entries, snapshots): their
    /// `Debug` shows lengths only.
    #[test]
    fn peer_messages_never_show_their_bodies() {
        use super::peer::v1::{Envelope, RaftReply, RaftRequest, SnapshotChunk};
        let envelope = Some(Envelope {
            protocol: 1,
            cluster_uid: vec![7; 16],
            from_id: 2,
            to_id: 3,
        });
        let request = RaftRequest {
            envelope: envelope.clone(),
            body: SECRET.to_vec(),
        };
        let reply = RaftReply {
            envelope: envelope.clone(),
            body: SECRET.to_vec(),
        };
        let chunk = SnapshotChunk {
            envelope,
            head: SECRET.to_vec(),
            data: SECRET.to_vec(),
            total_len: 32,
            sha256: SECRET.to_vec(),
        };
        for d in [
            format!("{request:?}"),
            format!("{reply:?}"),
            format!("{chunk:?}"),
        ] {
            assert!(!d.contains(&shown(&SECRET)), "{d}");
            assert!(!d.contains("165"), "{d}");
            assert!(d.contains("from_id: 2") && d.contains("32"), "{d}");
        }
    }

    /// `TpmJoinAnswer` as the release before boot attestation defined it.
    #[derive(Clone, PartialEq, prost::Message)]
    struct PreviousTpmJoinAnswer {
        #[prost(string, tag = "1")]
        challenge_id: String,
        #[prost(bytes = "vec", tag = "2")]
        activated_secret: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        certify_attest: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        certify_signature: Vec<u8>,
    }

    /// A node of the previous release sends no boot attestation (read as absent); a controller of that
    /// release reads this release's answer as before. A request of a kind it does not know reaches
    /// a node of that release as no request, which it answers `Failed`.
    #[test]
    fn boot_attestation_is_read_by_the_previous_release_and_from_it() {
        use super::v1::{BootQuote, NodeRequest, ProveBootRequest, node_request};
        use prost::Message;
        let previous = PreviousTpmJoinAnswer {
            challenge_id: "c1".into(),
            activated_secret: vec![1; 32],
            certify_attest: vec![2],
            certify_signature: vec![3],
        };
        let read = TpmJoinAnswer::decode(previous.encode_to_vec().as_slice()).unwrap();
        assert_eq!(read.boot, None);
        assert_eq!(read.challenge_id, "c1");
        let current = TpmJoinAnswer {
            challenge_id: "c1".into(),
            activated_secret: vec![1; 32],
            certify_attest: vec![2],
            certify_signature: vec![3],
            boot: Some(BootQuote {
                quote: vec![4],
                event_log: vec![5; 10],
                ..Default::default()
            }),
        };
        let read = PreviousTpmJoinAnswer::decode(current.encode_to_vec().as_slice()).unwrap();
        assert_eq!(read, previous);

        /// `NodeRequest` as the release before boot attestation defined it (its other kinds left out).
        #[derive(Clone, PartialEq, prost::Message)]
        struct PreviousNodeRequest {
            #[prost(uint64, tag = "1")]
            id: u64,
        }
        let asked = NodeRequest {
            id: 9,
            request: Some(node_request::Request::ProveBoot(ProveBootRequest {
                nonce: vec![7; 32],
            })),
        };
        let read = PreviousNodeRequest::decode(asked.encode_to_vec().as_slice()).unwrap();
        assert_eq!(read.id, 9);
        let back =
            NodeRequest::decode(PreviousNodeRequest { id: 9 }.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back.request, None);
    }

    #[test]
    fn a_boot_quote_shows_lengths_only() {
        use super::v1::BootQuote;
        let q = BootQuote {
            quote: SECRET.to_vec(),
            signature: SECRET.to_vec(),
            pcr7: SECRET.to_vec(),
            pcr11: SECRET.to_vec(),
            event_log: vec![0xa5; 4096],
            ak_public: SECRET.to_vec(),
        };
        let d = format!("{q:?}");
        assert!(!d.contains("165"), "{d}");
        assert!(d.contains("event_log: 4096"), "{d}");
    }

    #[test]
    fn tpm_challenges_and_answers_never_show_their_secrets() {
        let challenge = TpmChallenge {
            challenge_id: "c1".into(),
            id_object: SECRET.to_vec(),
            encrypted_secret: SECRET.to_vec(),
            nonce: vec![1, 2, 3],
        };
        let answer = TpmJoinAnswer {
            challenge_id: "c1".into(),
            activated_secret: SECRET.to_vec(),
            certify_attest: vec![],
            certify_signature: vec![],
            boot: None,
        };
        for d in [format!("{challenge:?}"), format!("{answer:?}")] {
            assert!(!d.contains(&shown(&SECRET)), "{d}");
            assert!(!d.contains("165, 165"), "{d}");
            assert!(d.contains("c1"), "{d}");
        }
    }
}
