//! HTTP/2's bounds on what one connection can make a server hold, and its keepalive, shared by
//! Torngat's own protocols: between members (`torngat_peer`'s listener and dialer) and between a
//! controller's programs (`torngat_seam`'s server and client). One set of numbers, so that
//! neither drops or changes one alone unnoticed. None can be read back from tonic's builder.

use std::time::Duration;

/// Most bytes of a request's headers (HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE`): hyper's default,
/// set here so that it stays. A gRPC call's headers are well under 1 KiB.
pub const MAX_HEADER_LIST_BYTES: u32 = 16 << 10;

/// Streams of a connection that a server resets for the client's errors before it closes the
/// connection (h2's default, which tonic would otherwise turn off: RUSTSEC-2024-0003).
pub const MAX_LOCAL_ERROR_RESETS: usize = 1024;

/// Streams a client resets before the server takes them, kept at once (h2's default).
pub const MAX_PENDING_ACCEPT_RESETS: usize = 20;

/// HTTP/2 keepalive: a ping every second, and a connection whose ping is not answered within
/// three is closed (design §2.8). Between members, a dead member is noticed well within an
/// election timeout; on the seam, the serving program's view of a controller program that hangs
/// fails closed (no leader known) about when that member would lose its lead.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);
/// See [`KEEPALIVE_INTERVAL`].
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(3);
