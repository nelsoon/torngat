//! Platform settings (`/v1/platform/settings/...`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::node::Role;

/// Body of `GET` and `PUT /v1/platform/settings/tpm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmSettings {
    /// Only attested TPM-held node keys may join.
    pub required: bool,
}

/// Answer of `GET /v1/platform/settings/level` (and of the `PUT`): the cluster level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LevelSettings {
    /// The release every member of the store's Raft group runs, `year.release` (for example
    /// `2026.1`). Raised by the leader once every member reports a higher release; never lowered.
    pub level: String,
    /// An administrator keeps the level from rising.
    pub hold: bool,
}

/// Body of `PUT /v1/platform/settings/level`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LevelHold {
    /// Keep the level from rising (`true`), or let it rise again (`false`).
    pub hold: bool,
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
    /// The setting's version, as `GET` gives it. Sent back with `PUT`, the change is made only if
    /// the setting has not changed since (`409` otherwise); left out, it is made whatever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<crate::Etag>,
}

impl BootSettings {
    /// Why this setting, if it is required, refuses every join or holds a signer that can never
    /// count; `None` when it does neither or is not required.
    pub fn problem(&self) -> Option<&'static str> {
        if !self.required {
            return None;
        }
        if self.pk.is_empty() || self.kek.is_empty() || self.db.is_empty() {
            return Some(
                "boot proof is required and pk, kek or db accepts no certificate: every join \
                 would be refused",
            );
        }
        if self.boot.is_empty() {
            return Some(
                "boot proof is required and no certificate is accepted for boot: every join \
                 would be refused",
            );
        }
        if self.boot.iter().any(|b| !self.db.contains(b)) {
            return Some(
                "a certificate accepted for boot is not accepted in db: it can never verify a \
                 boot component (accept it in db too, or remove it)",
            );
        }
        None
    }

    /// Each list at most [`MAX_BOOT_SIGNERS`] SHA-256 digests in lowercase hex, none twice; and,
    /// when required, no [`BootSettings::problem`].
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
        match self.problem() {
            Some(p) => Err(p.into()),
            None => Ok(()),
        }
    }
}

/// Where nodes take their `Sync` stream (#144 7d), as stored at `platform/settings/nodestreams`:
/// `{"version":1,"streams":"leader"}` or `"voters"`. Absent, `leader`. A value of another
/// version or shape is refused ([`NodeStreams::decode`]), never read as something else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeStreams {
    /// [`NodeStreams::VERSION`].
    pub version: u32,
    pub streams: StreamsFrom,
}

/// Which controllers serve nodes their `Sync` stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamsFrom {
    /// The leader only, as before 7d.
    #[default]
    Leader,
    /// Also a voting controller that does not lead, while it is current.
    Voters,
}

impl NodeStreams {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// The setting `streams`, in this version.
    pub fn new(streams: StreamsFrom) -> Self {
        Self {
            version: Self::VERSION,
            streams,
        }
    }

    /// A stored value: only of this version and shape.
    pub fn decode(value: &[u8]) -> Result<Self, String> {
        let s: Self = serde_json::from_slice(value).map_err(|e| format!("{:?}", e.classify()))?;
        if s.version == Self::VERSION {
            Ok(s)
        } else {
            Err(format!("version {} is not {}", s.version, Self::VERSION))
        }
    }
}

/// Body of `GET` and `PUT /v1/platform/settings/nodestreams` (#144 7d): where nodes take their
/// `Sync` stream. What is stored is [`NodeStreams`]; its format version is not part of this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeStreamsSettings {
    pub streams: StreamsFrom,
    /// The setting's version, as `GET` gives it. Sent back with `PUT`, the change is made only if
    /// the setting has not changed since (`409` otherwise); left out, it is made whatever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<crate::Etag>,
}

/// The roles a new node receives at its join (#167, automatic setup), as stored at
/// `platform/settings/newnodes`: `{"version":1,"roles":["compute"]}`. Absent, or with no role: a
/// new node gets none. Only `compute`, `storage` and `gateway`: a role that makes a member of the
/// store is never given this way. A value of another version or shape, or that holds such a role,
/// is refused ([`NewNodes::decode`]), never read as something else. Its fields are private: a
/// value is made only by [`NewNodes::new`] or [`NewNodes::decode`], which both check the roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewNodes {
    /// [`NewNodes::VERSION`].
    version: u32,
    roles: BTreeSet<Role>,
}

impl NewNodes {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// The setting `roles`, in this version: those [`new_node_roles`] allows.
    pub fn new(roles: BTreeSet<Role>) -> Result<Self, String> {
        new_node_roles(&roles)?;
        Ok(Self {
            version: Self::VERSION,
            roles,
        })
    }

    /// The roles a new node receives.
    pub fn roles(&self) -> &BTreeSet<Role> {
        &self.roles
    }

    /// A stored value: only of this version and shape, each role once and none that makes a
    /// member of the store.
    pub fn decode(value: &[u8]) -> Result<Self, String> {
        /// As stored, before the roles are checked: a role twice is refused, not merged.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            version: u32,
            roles: Vec<Role>,
        }
        let s: Stored = serde_json::from_slice(value).map_err(|e| format!("{:?}", e.classify()))?;
        if s.version != Self::VERSION {
            return Err(format!("version {} is not {}", s.version, Self::VERSION));
        }
        let listed = s.roles.len();
        let roles: BTreeSet<Role> = s.roles.into_iter().collect();
        if roles.len() != listed {
            return Err("a role is listed twice".into());
        }
        Self::new(roles)
    }
}

/// The roles a node may receive before it is active, by the automatic setup ([`NewNodes`]) or by
/// its registration in advance ([`crate::registration::NodeRegistration`]). An allow-list (owner's
/// decision Q251 a): `compute`, `storage` and `gateway`; a role that makes a member of the store is
/// refused, and a role added later must be placed on one side or the other here (no wildcard).
pub fn new_node_roles(roles: &BTreeSet<Role>) -> Result<(), String> {
    for r in roles {
        match r {
            Role::Compute | Role::Storage | Role::Gateway => {}
            Role::Controller | Role::StandbyController => {
                return Err(format!(
                    "{} cannot be given to new nodes: give it to a node once it is active",
                    r.name()
                ));
            }
        }
    }
    Ok(())
}

/// Body of `GET` and `PUT /v1/platform/settings/newnodes` (#167): the roles a new node receives
/// at its join. What is stored is [`NewNodes`]; its format version is not part of this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewNodesSettings {
    pub roles: BTreeSet<Role>,
    /// The setting's version, as `GET` gives it. Sent back with `PUT`, the change is made only if
    /// the setting has not changed since (`409` otherwise); left out, it is made whatever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<crate::Etag>,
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

    /// #144 7d: the stored form of `platform/settings/nodestreams`, both values pinned (known
    /// answer, only ever added to); another version, another value, a missing or an unknown field
    /// is refused, never read as something else.
    #[test]
    fn node_streams_known_answer() {
        for (bytes, streams) in [
            (r#"{"version":1,"streams":"leader"}"#, StreamsFrom::Leader),
            (r#"{"version":1,"streams":"voters"}"#, StreamsFrom::Voters),
        ] {
            assert_eq!(
                NodeStreams::decode(bytes.as_bytes()),
                Ok(NodeStreams::new(streams))
            );
            assert_eq!(
                serde_json::to_string(&NodeStreams::new(streams))
                    .ok()
                    .as_deref(),
                Some(bytes)
            );
        }
        assert_eq!(StreamsFrom::default(), StreamsFrom::Leader);
        for bad in [
            r#"{"version":2,"streams":"voters"}"#,
            r#"{"version":0,"streams":"leader"}"#,
            r#"{"version":1,"streams":"all"}"#,
            r#"{"version":1,"streams":"Voters"}"#,
            r#"{"version":1}"#,
            r#"{"streams":"voters"}"#,
            r#"{"version":1,"streams":"voters","zone":"a"}"#,
            r#""voters""#,
            "",
        ] {
            assert!(NodeStreams::decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// #144 7d-2 (Q174 b): the API's body of the setting, apart from what is stored: `streams` and
    /// an optional etag, no format version, unknown fields refused.
    #[test]
    fn node_streams_settings_on_the_wire() {
        let etag = crate::Etag(r#""7""#.into());
        let both = NodeStreamsSettings {
            streams: StreamsFrom::Voters,
            etag: Some(etag),
        };
        let json = r#"{"streams":"voters","etag":"\"7\""}"#;
        assert_eq!(serde_json::to_string(&both).ok().as_deref(), Some(json));
        assert_eq!(
            serde_json::from_str::<NodeStreamsSettings>(json).ok(),
            Some(both)
        );
        let plain = NodeStreamsSettings {
            streams: StreamsFrom::Leader,
            etag: None,
        };
        assert_eq!(
            serde_json::to_string(&plain).ok().as_deref(),
            Some(r#"{"streams":"leader"}"#)
        );
        for bad in [
            r#"{"version":1,"streams":"voters"}"#,
            r#"{"streams":"all"}"#,
            r#"{"etag":"\"7\""}"#,
            r#"{}"#,
        ] {
            assert!(
                serde_json::from_str::<NodeStreamsSettings>(bad).is_err(),
                "{bad}"
            );
        }
    }

    /// #167: the stored form of `platform/settings/newnodes` pinned (known answer, only ever added
    /// to); another version, a role that makes a member of the store, an unknown role, a role
    /// twice, a missing or an unknown field is refused, never read as something else.
    #[test]
    fn the_new_nodes_setting_known_answer() {
        for (bytes, roles) in [
            (r#"{"version":1,"roles":[]}"#, vec![]),
            (r#"{"version":1,"roles":["compute"]}"#, vec![Role::Compute]),
            (
                r#"{"version":1,"roles":["compute","storage","gateway"]}"#,
                vec![Role::Compute, Role::Storage, Role::Gateway],
            ),
        ] {
            let roles: BTreeSet<Role> = roles.into_iter().collect();
            let setting = NewNodes::new(roles.clone());
            assert_eq!(setting.as_ref().map(NewNodes::roles), Ok(&roles));
            assert_eq!(NewNodes::decode(bytes.as_bytes()), setting);
            let stored = setting.ok().and_then(|s| serde_json::to_string(&s).ok());
            assert_eq!(stored.as_deref(), Some(bytes));
        }
        for bad in [
            r#"{"version":2,"roles":["compute"]}"#,
            r#"{"version":0,"roles":[]}"#,
            r#"{"version":1,"roles":["controller"]}"#,
            r#"{"version":1,"roles":["compute","standby-controller"]}"#,
            r#"{"version":1,"roles":["worker"]}"#,
            r#"{"version":1,"roles":["Compute"]}"#,
            r#"{"version":1,"roles":["compute","compute"]}"#,
            r#"{"version":1,"roles":"compute"}"#,
            r#"{"version":1}"#,
            r#"{"roles":["compute"]}"#,
            r#"{"version":1,"roles":[],"labels":{}}"#,
            r#"["compute"]"#,
            "",
        ] {
            assert!(NewNodes::decode(bad.as_bytes()).is_err(), "{bad}");
        }
        for member in [Role::Controller, Role::StandbyController] {
            assert!(
                NewNodes::new([Role::Compute, member].into()).is_err(),
                "{member:?}"
            );
        }
    }

    /// #167: the API's body of the setting, apart from what is stored: `roles` and an optional
    /// etag, no format version, unknown fields and unknown role names refused.
    #[test]
    fn new_nodes_settings_on_the_wire() {
        let both = NewNodesSettings {
            roles: [Role::Compute].into(),
            etag: Some(crate::Etag(r#""7""#.into())),
        };
        let json = r#"{"roles":["compute"],"etag":"\"7\""}"#;
        assert_eq!(serde_json::to_string(&both).ok().as_deref(), Some(json));
        assert_eq!(
            serde_json::from_str::<NewNodesSettings>(json).ok(),
            Some(both)
        );
        for bad in [
            r#"{"version":1,"roles":["compute"]}"#,
            r#"{"roles":["worker"]}"#,
            r#"{"roles":"compute"}"#,
            r#"{}"#,
        ] {
            assert!(
                serde_json::from_str::<NewNodesSettings>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn boot_settings_take_bounded_sha256_lists() {
        let h = |c: char| c.to_string().repeat(64);
        let ok = BootSettings {
            required: true,
            pk: vec![h('a')],
            kek: vec![h('b'), h('c')],
            db: vec![h('0')],
            boot: vec![h('0')],
            etag: None,
        };
        assert_eq!(ok.validate(), Ok(()));
        // Required, a setting that refuses every join, or with a boot signer outside db: refused.
        // Not required, it is taken (it is being filled in).
        for (bad, words) in [
            (
                BootSettings {
                    boot: vec![],
                    ..ok.clone()
                },
                "every join",
            ),
            (
                BootSettings {
                    pk: vec![],
                    ..ok.clone()
                },
                "every join",
            ),
            (
                BootSettings {
                    db: vec![],
                    ..ok.clone()
                },
                "every join",
            ),
            (
                BootSettings {
                    boot: vec![h('1')],
                    ..ok.clone()
                },
                "not accepted in db",
            ),
        ] {
            assert!(
                matches!(bad.validate(), Err(e) if e.contains(words)),
                "{bad:?}"
            );
            let optional = BootSettings {
                required: false,
                ..bad
            };
            assert_eq!(optional.problem(), None);
            assert_eq!(optional.validate(), Ok(()));
        }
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
