//! The record of the stage command, `/var/lib/torngat/host-update.json`: written (to a temporary
//! file, synced, renamed, the directory synced) before the slot is touched, so that a write that did
//! not finish is shown as such, and deleted once the version is confirmed, cancelled or abandoned
//! by an aborted write.
//!
//! Format 1, one line of JSON in this order: `{"format":1,"version":"2026.2.0","generation":7,
//! "time":"2026-12-02T10:00:00Z","boot_id":"<uuid>"}`. `version` is the version being written,
//! `generation` the generation of the node record the controller named it at (`GetHostTarget`),
//! `time` when the command started (RFC 3339; information only, nothing is decided from it),
//! `boot_id` the kernel's boot id (`/proc/sys/kernel/random/boot_id`) of the boot the command ran
//! in: a different boot id later means the machine has started since. The command writes it again,
//! with `"installed":true` added at the end, once the boot image is installed: the only thing node
//! status can see of that (the node daemon cannot read the boot partition). Another format, or any
//! other key, is refused explicitly, never guessed. (The `boot_id` key was added to format 1
//! before any release wrote it.)

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_hostupdate::Version;

/// Where the record is, under the root (`/`).
pub const RECORD_PATH: &str = "var/lib/torngat/host-update.json";
/// The lock the stage and cancel commands hold while they run, beside the record.
pub const LOCK_PATH: &str = "var/lib/torngat/host-update.lock";
/// The boot images on the boot partition, under the root: the boot partition is mounted on `/efi`.
pub const BOOT_IMAGES: &str = "efi/EFI/Linux";
/// The only format this version writes and reads.
pub const FORMAT: u64 = 1;
/// The length of a boot id as the kernel prints it (a UUID, hyphenated).
const BOOT_ID_LEN: usize = 36;

/// Whether `id` is a boot id: a hyphenated UUID, which bounds its length.
pub fn valid_boot_id(id: &str) -> bool {
    id.len() == BOOT_ID_LEN && uuid::Uuid::try_parse(id).is_ok()
}

/// Largest record read: one is about 90 bytes.
pub const MAX_RECORD_SIZE: usize = 4096;

/// What the record holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The version being written to the other slot.
    pub version: Version,
    /// The generation of the node's record that named it as the target, as the command read it.
    pub generation: u64,
    /// When the command started: information only.
    pub time: OffsetDateTime,
    /// The boot id of the boot the command ran in ([`valid_boot_id`]).
    pub boot_id: String,
    /// The boot image is installed: the next boot tries this version.
    pub installed: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: u64,
    version: String,
    generation: u64,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
    boot_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    installed: bool,
}

/// Why a record is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("the record of a host update is larger than {MAX_RECORD_SIZE} bytes")]
    TooLarge,
    #[error("the record of a host update is not in a form this version knows")]
    Malformed,
    #[error("the record of a host update has format {0}, which this version does not know")]
    UnknownFormat(u64),
}

impl Record {
    /// The bytes to write: the line of format 1.
    pub fn to_bytes(&self) -> Vec<u8> {
        let wire = Wire {
            format: FORMAT,
            version: self.version.to_string(),
            generation: self.generation,
            time: self.time,
            boot_id: self.boot_id.clone(),
            installed: self.installed,
        };
        // A struct of numbers and strings: it serialises.
        let mut out = serde_json::to_vec(&wire).unwrap_or_default();
        out.extend(b"\n");
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_RECORD_SIZE {
            return Err(RecordError::TooLarge);
        }
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| RecordError::Malformed)?;
        match value.get("format").and_then(serde_json::Value::as_u64) {
            Some(FORMAT) => {}
            Some(other) => return Err(RecordError::UnknownFormat(other)),
            None => return Err(RecordError::Malformed),
        }
        let wire: Wire = serde_json::from_value(value).map_err(|_| RecordError::Malformed)?;
        if !valid_boot_id(&wire.boot_id) {
            return Err(RecordError::Malformed);
        }
        Ok(Self {
            version: Version::parse(&wire.version).ok_or(RecordError::Malformed)?,
            generation: wire.generation,
            time: wire.time,
            boot_id: wire.boot_id,
            installed: wire.installed,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Known-answer vector of format 1: added to, never edited (an older record must still be read
    /// or refused explicitly).
    const VECTOR_1: &[u8] = b"{\"format\":1,\"version\":\"2026.2.0\",\"generation\":7,\"time\":\"2026-12-02T10:00:00Z\",\"boot_id\":\"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15\"}\n";

    fn vector_1() -> Record {
        Record {
            version: Version::parse("2026.2.0").unwrap(),
            generation: 7,
            time: OffsetDateTime::from_unix_timestamp(1_796_205_600).unwrap(),
            boot_id: "3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15".into(),
            installed: false,
        }
    }

    /// The same, written again once the boot image is installed.
    const VECTOR_1_INSTALLED: &[u8] = b"{\"format\":1,\"version\":\"2026.2.0\",\"generation\":7,\"time\":\"2026-12-02T10:00:00Z\",\"boot_id\":\"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15\",\"installed\":true}\n";

    #[test]
    fn format_1_known_answer() {
        assert_eq!(vector_1().to_bytes(), VECTOR_1);
        assert_eq!(Record::parse(VECTOR_1).unwrap(), vector_1());
        let installed = Record {
            installed: true,
            ..vector_1()
        };
        assert_eq!(installed.to_bytes(), VECTOR_1_INSTALLED);
        assert_eq!(Record::parse(VECTOR_1_INSTALLED).unwrap(), installed);
    }

    #[test]
    fn another_format_or_shape_is_refused_explicitly() {
        let with = |text: &str| Record::parse(text.as_bytes());
        assert_eq!(
            with(
                r#"{"format":2,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z"}"#
            ),
            Err(RecordError::UnknownFormat(2))
        );
        // Another format is named as such whatever else it holds.
        assert_eq!(
            with(r#"{"format":0,"x":1}"#),
            Err(RecordError::UnknownFormat(0))
        );
        for bad in [
            "",
            "{}",
            r#"{"format":"1"}"#,
            r#"{"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15"}"#,
            r#"{"format":1,"version":"2026.02.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15"}"#,
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"yesterday","boot_id":"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15"}"#,
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15","x":1}"#,
            r#"{"format":1,"version":"2026.2.0","time":"2026-12-02T10:00:00Z","boot_id":"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15"}"#,
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15","installed":"yes"}"#,
            // The boot id: missing, not a UUID, another form of one, too long.
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z"}"#,
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"now"}"#,
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"3f1c9e0a5b7d4c2e9a410d8e6f2b7a15"}"#,
            r#"{"format":1,"version":"2026.2.0","generation":7,"time":"2026-12-02T10:00:00Z","boot_id":"{3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15}"}"#,
        ] {
            assert_eq!(with(bad), Err(RecordError::Malformed), "{bad}");
        }
        assert_eq!(
            Record::parse(&vec![b' '; MAX_RECORD_SIZE + 1]),
            Err(RecordError::TooLarge)
        );
    }
}
