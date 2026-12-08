fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use a pinned protoc so builds do not depend on the host.
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    // SAFETY: set before any other thread is spawned in this build script.
    unsafe { std::env::set_var("PROTOC", protoc) };
    // The control protocol carries the driver contract's PoolHealth: generated once, below.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        // A bound per message type, checked before decoding (`src/codec.rs`).
        .codec_path("crate::codec::BoundedCodec")
        .extern_path(".torngat.storage.v1", "crate::storage::v1")
        .skip_debug([
            "torngat.control.v1.VolumeKeyResponse",
            "torngat.control.v1.GuestConfig",
            // They carry a join token's secret.
            "torngat.control.v1.JoinRequest",
            "torngat.control.v1.TpmJoinRequest",
            // A renewal token.
            "torngat.control.v1.RenewWithTokenRequest",
            // The credential challenge and what the TPM recovered from it.
            "torngat.control.v1.TpmChallenge",
            "torngat.control.v1.TpmJoinAnswer",
            // Up to a megabyte of boot log.
            "torngat.control.v1.BootQuote",
            // The cluster CA's key and the platform key.
            "torngat.control.v1.ControllerSecrets",
        ])
        .compile_protos(&["proto/control.proto"], &["proto"])?;
    // Between members (`crates/peer`): bounds are the peer server's own, set per service there.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        // Their bodies carry Raft's log entries and snapshots: the store's values.
        .skip_debug([
            "torngat.peer.v1.RaftRequest",
            "torngat.peer.v1.RaftReply",
            "torngat.peer.v1.SnapshotChunk",
        ])
        .compile_protos(&["proto/peer.proto"], &["proto"])?;
    // Last: it replaces what the step above wrote for the imported file.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/storage.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
