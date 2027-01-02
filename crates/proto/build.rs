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
            // The cluster CA's key and the platform key.
            "torngat.peer.v1.ControllerKeysReply",
            // Stored values, and the client secret of an identity provider.
            "torngat.peer.v1.CustomersRequest",
            "torngat.peer.v1.CustomersRequest.call",
        ])
        // The customers' calls are the seam's own messages: generated once, below.
        .extern_path(".torngat.seam.v1", "crate::seam::v1")
        .compile_protos(&["proto/peer.proto"], &["proto"])?;
    // The seam (#144 step 2), on one machine: a bound per message type, checked before decoding
    // (`src/seam.rs`), and no `Debug` for what carries a value or a secret (`seam::v1`).
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .codec_path("crate::seam::SeamCodec")
        // Written by hand, for the bound of their lists (`src/seam.rs`).
        .extern_path(
            ".torngat.seam.v1.Transaction",
            "crate::seam::v1::Transaction",
        )
        .extern_path(".torngat.seam.v1.Proof", "crate::seam::v1::Proof")
        .skip_debug([
            "torngat.seam.v1.Versioned",
            "torngat.seam.v1.PutRequest",
            "torngat.seam.v1.Operation",
            "torngat.seam.v1.Operation.kind",
            "torngat.seam.v1.Event",
            "torngat.seam.v1.FileKeyJoinRequest",
            "torngat.seam.v1.TpmJoinRequest",
            "torngat.seam.v1.Challenge",
            "torngat.seam.v1.BootQuote",
            "torngat.seam.v1.TpmAnswerRequest",
            "torngat.seam.v1.RenewWithTokenRequest",
            "torngat.seam.v1.VolumeKeyAnswer",
            "torngat.seam.v1.VolumeKeyAnswer.answer",
            "torngat.seam.v1.ProviderSealSecretRequest",
            "torngat.seam.v1.ProviderOpenSecretAnswer",
            "torngat.seam.v1.ProviderOpenSecretAnswer.answer",
            "torngat.seam.v1.BackupPart",
            "torngat.seam.v1.BackupPart.part",
        ])
        .compile_protos(&["proto/seam.proto"], &["proto"])?;
    // The liveness stream (#144 S2-8), between the serving and the scheduling program on one
    // machine: a bound per message type, checked before decoding (`src/heard.rs`). It carries no
    // secret.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .codec_path("crate::heard::HeardCodec")
        .compile_protos(&["proto/heard.proto"], &["proto"])?;
    // The local channel (#571 AS-4), between a program of the API and the node-facing one: a bound
    // per message type (`src/console.rs`). Content and names are never shown.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .codec_path("crate::console::ConsoleCodec")
        .skip_debug([
            "torngat.console.v1.Instance",
            "torngat.console.v1.OutputPart",
            "torngat.console.v1.OutputPart.part",
            "torngat.console.v1.Typed",
            "torngat.console.v1.Typed.message",
            "torngat.console.v1.Shown",
            "torngat.console.v1.Shown.message",
            "torngat.console.v1.InstancesOnRequest",
            "torngat.console.v1.InstancesOnPart",
            "torngat.console.v1.InstancesOnPart.part",
            "torngat.console.v1.Placed",
            "torngat.console.v1.PlacedInstance",
            "torngat.console.v1.FinishedPart",
            "torngat.console.v1.FinishedPart.part",
        ])
        .compile_protos(&["proto/console.proto"], &["proto"])?;
    // Last: it replaces what the step above wrote for the imported file.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/storage.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
