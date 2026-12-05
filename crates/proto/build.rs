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
        ])
        .compile_protos(&["proto/control.proto"], &["proto"])?;
    // Last: it replaces what the step above wrote for the imported file.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/storage.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
