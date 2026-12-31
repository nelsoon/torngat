//! Torngat resource model.
//!
//! Every API object follows the same shape: [`Object<S, St>`] = metadata + `spec` (desired state,
//! written by users) + `status` (observed state, written by the platform). Conventions follow
//! Google's API Improvement Proposals (AIP, <https://google.aip.dev>): hierarchical resource names,
//! etags for optimistic concurrency, long-running [`Operation`]s, and `request_id` for idempotent
//! creates.
//!
//! This crate is licensed Apache-2.0 so SDKs, the Terraform provider and third-party integrations
//! can depend on it freely.

#![forbid(unsafe_code)]

pub mod access;
pub mod admin;
pub mod compute;
pub mod condition;
pub mod constraints;
pub mod custom_constraint;
pub mod deny;
#[cfg(feature = "schema")]
pub mod describe;
pub mod error;
pub mod external;
pub mod group;
pub mod guest;
pub mod iam;
pub mod identity;
pub mod image;
pub mod join;
pub mod meta;
pub mod name;
pub mod network;
pub mod node;
pub mod operation;
pub mod passkey;
pub mod placement;
pub mod quota;
pub mod read;
pub mod registration;
#[cfg(test)]
mod release_name;
pub mod scheduling;
#[cfg(feature = "schema")]
pub mod schema;
pub mod session;
pub mod settings;
pub mod storage;
pub mod suspension;
pub mod tag;
pub mod tenancy;
pub mod troubleshoot;
pub mod user;
#[cfg(any(test, feature = "test-util"))]
pub mod validate;
pub mod version;
pub mod view;
pub mod whoami;

pub use meta::{Etag, Object, ObjectMeta};

/// Characters refused in text that people read: control characters, and those that are invisible or
/// change the direction of what follows, so that a message cannot pass for another.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}' | '\u{3164}' | '\u{E0000}'..='\u{E007F}')
}
pub use name::{Name, NameError, Scope};
pub use operation::Operation;
