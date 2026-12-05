//! Generated gRPC code for the internal control protocol (`proto/control.proto`).

#![allow(
    missing_debug_implementations,
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used
)]

/// Version tag of the JSON payloads carried in the protocol.
pub const API_VERSION: &str = "v1alpha1";

pub mod codec;
pub mod sync;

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
            f.debug_struct("TpmJoinRequest")
                .field("api_version", &self.api_version)
                .field("token_id", &self.token_id)
                .field("token_secret", &"<redacted>")
                .field("node_name", &self.node_name)
                .field("csr_der", &self.csr_der.len())
                .field("ek_cert_der", &self.ek_cert_der.len())
                .finish_non_exhaustive()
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
                .finish_non_exhaustive()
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
        };
        for d in [format!("{join:?}"), format!("{tpm:?}")] {
            assert!(!d.contains(&shown(&SECRET)), "{d}");
            assert!(!d.contains("165, 165"), "{d}");
            // Still useful for debugging.
            assert!(d.contains("0123456789abcdef") && d.contains("n1"), "{d}");
        }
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
        };
        for d in [format!("{challenge:?}"), format!("{answer:?}")] {
            assert!(!d.contains(&shown(&SECRET)), "{d}");
            assert!(!d.contains("165, 165"), "{d}");
            assert!(d.contains("c1"), "{d}");
        }
    }
}
