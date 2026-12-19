//! HTTP/2's bounds on what one connection can make a server hold, shared by every server of
//! Torngat's own protocols: the peer listener (`torngat_peer`, between members) and the seam's
//! server (`torngat_seam::server`, between a controller's programs). One set of numbers, so that
//! neither drops one alone unnoticed. None can be read back from tonic's builder.

/// Most bytes of a request's headers (HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE`): hyper's default,
/// set here so that it stays. A gRPC call's headers are well under 1 KiB.
pub const MAX_HEADER_LIST_BYTES: u32 = 16 << 10;

/// Streams of a connection that a server resets for the client's errors before it closes the
/// connection (h2's default, which tonic would otherwise turn off: RUSTSEC-2024-0003).
pub const MAX_LOCAL_ERROR_RESETS: usize = 1024;

/// Streams a client resets before the server takes them, kept at once (h2's default).
pub const MAX_PENDING_ACCEPT_RESETS: usize = 20;
