//! Generated gRPC code for the internal control protocol (`proto/control.proto`).

#![allow(
    missing_debug_implementations,
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used
)]

/// Version tag of the JSON payloads carried in the protocol.
pub const API_VERSION: &str = "v1alpha1";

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
}

/// Contract with storage drivers (`proto/storage.proto`).
pub mod storage {
    pub mod v1 {
        tonic::include_proto!("torngat.storage.v1");
    }
}

#[cfg(test)]
mod tests {
    use super::v1::{JoinRequest, TpmJoinRequest};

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
}
