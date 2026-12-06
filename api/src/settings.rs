//! Platform settings (`/v1/platform/settings/...`).

use serde::{Deserialize, Serialize};

/// Body of `GET` and `PUT /v1/platform/settings/tpm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmSettings {
    /// Only attested TPM-held node keys may join.
    pub required: bool,
}

/// Most certificates in each list of [`BootSettings`].
pub const MAX_BOOT_SIGNERS: usize = 64;

/// Body of `GET` and `PUT /v1/platform/settings/boot`: whether nodes must prove what they booted,
/// and the Secure Boot certificates accepted, each as the SHA-256 of its DER encoding (64
/// lowercase hex digits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootSettings {
    /// A node must prove, at join, that it booted with Secure Boot on through components accepted
    /// by `boot` signers only.
    pub required: bool,
    /// Certificates accepted in the firmware's PK, KEK and db: every certificate there must be
    /// one of its list.
    #[serde(default)]
    pub pk: Vec<String>,
    #[serde(default)]
    pub kek: Vec<String>,
    #[serde(default)]
    pub db: Vec<String>,
    /// Certificates (db entries) accepted to verify the boot components (boot loader, kernel
    /// image, option ROMs): every component must be verified by one of them.
    #[serde(default)]
    pub boot: Vec<String>,
}

impl BootSettings {
    /// Each list at most [`MAX_BOOT_SIGNERS`] SHA-256 digests in lowercase hex, none twice.
    pub fn validate(&self) -> Result<(), String> {
        for (name, list) in [
            ("pk", &self.pk),
            ("kek", &self.kek),
            ("db", &self.db),
            ("boot", &self.boot),
        ] {
            if list.len() > MAX_BOOT_SIGNERS {
                return Err(format!("{name}: at most {MAX_BOOT_SIGNERS} certificates"));
            }
            for (i, h) in list.iter().enumerate() {
                if !is_sha256_hex(h) {
                    return Err(format!(
                        "{name}: each entry is the SHA-256 of a certificate, 64 lowercase hex digits"
                    ));
                }
                if list[..i].contains(h) {
                    return Err(format!("{name}: {h} is listed twice"));
                }
            }
        }
        Ok(())
    }
}

/// 64 lowercase hex digits.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Default of [`ImageSettings::max_image_gib`].
pub const DEFAULT_MAX_IMAGE_GIB: u64 = 64;

fn default_max_image_gib() -> u64 {
    DEFAULT_MAX_IMAGE_GIB
}

/// Body of `GET` and `PUT /v1/platform/settings/images`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSettings {
    /// Largest download, and largest disk, of an image.
    #[serde(default = "default_max_image_gib")]
    pub max_image_gib: u64,
    /// Platform images may come from private and shared (CGNAT) addresses: a mirror on the
    /// operator's network. Project images never do.
    #[serde(default)]
    pub platform_private_sources: bool,
}

impl Default for ImageSettings {
    fn default() -> Self {
        Self {
            max_image_gib: DEFAULT_MAX_IMAGE_GIB,
            platform_private_sources: false,
        }
    }
}

impl ImageSettings {
    pub fn validate(&self) -> Result<(), String> {
        if (1..=crate::storage::MAX_VOLUME_GIB).contains(&self.max_image_gib) {
            Ok(())
        } else {
            Err(format!(
                "max_image_gib must be between 1 and {}",
                crate::storage::MAX_VOLUME_GIB
            ))
        }
    }

    pub fn max_image_bytes(&self) -> u64 {
        self.max_image_gib.saturating_mul(crate::storage::GIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_settings_take_bounded_sha256_lists() {
        let h = |c: char| c.to_string().repeat(64);
        let ok = BootSettings {
            required: true,
            pk: vec![h('a')],
            kek: vec![h('b'), h('c')],
            db: vec![],
            boot: vec![h('0')],
        };
        assert_eq!(ok.validate(), Ok(()));
        for bad in [
            BootSettings {
                pk: vec!["A".repeat(64)],
                ..ok.clone()
            },
            BootSettings {
                db: vec!["a".repeat(63)],
                ..ok.clone()
            },
            BootSettings {
                boot: vec![h('1'), h('1')],
                ..ok.clone()
            },
            BootSettings {
                kek: (0..=MAX_BOOT_SIGNERS)
                    .map(|i| format!("{i:064x}"))
                    .collect(),
                ..ok.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
