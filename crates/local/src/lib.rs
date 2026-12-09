//! The local protocol between the node agent and the controller program on the same node
//! (issue 144, step 1). Version 1.
//!
//! The agent serves a Unix socket ([`SOCKET`], `root:torngat-controller`, mode 0660) and admits
//! only the one user it is told, from the kernel's credentials of the connection
//! ([`server`]). The controller program asks; the agent answers ([`client`]). The first request
//! of a connection is `hello` with the protocol number: any other number is refused, and the
//! program is expected to exit so that it is started again from the executable on disk.
//!
//! Framing ([`frame`]): one byte of kind, four of length (big endian), then the body, 64 KiB at
//! most, as the TPM helper's. Bodies are JSON with unknown fields refused ([`message`]).
//!
//! No message carries a key or a request to sign: certificates and certificate requests only,
//! and their fields refuse any other PEM block when they are read.

#![forbid(unsafe_code)]

pub mod client;
pub mod frame;
pub mod message;
pub mod server;

/// The protocol version this release speaks. Only this one is accepted.
pub const PROTOCOL: u32 = 1;

/// The agent's socket on a node.
pub const SOCKET: &str = "/run/torngat/agent.sock";
