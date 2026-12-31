//! Platform settings (`/v1/platform/settings/...`).

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::node::Role;

/// Body of `GET` and `PUT /v1/platform/settings/tpm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TpmSettings {
    /// Only attested TPM-held node keys may join.
    pub required: bool,
}

/// Answer of `GET /v1/platform/settings/level` (and of the `PUT`): the cluster level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
                "boot attestation is required and pk, kek or db accepts no certificate: every join \
                 would be refused",
            );
        }
        if self.boot.is_empty() {
            return Some(
                "boot attestation is required and no certificate is accepted for boot: every join \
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
                    return Err(format!("{name}: a SHA-256 is listed twice"));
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NodeStreams {
    /// [`NodeStreams::VERSION`].
    pub version: u32,
    pub streams: StreamsFrom,
}

/// Which controllers nodes get their work from.
///
/// Which controllers serve nodes their `Sync` stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StreamsFrom {
    /// The leader only.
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

/// Body of `GET` and `PUT /v1/platform/settings/nodestreams`: which controllers nodes get their
/// work from.
///
/// Body of `GET` and `PUT /v1/platform/settings/nodestreams` (#144 7d): where nodes take their
/// `Sync` stream. What is stored is [`NodeStreams`]; its format version is not part of this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NodeStreamsSettings {
    pub streams: StreamsFrom,
    /// The setting's version, as `GET` gives it. Sent back with `PUT`, the change is made only if
    /// the setting has not changed since (`409` otherwise); left out, it is made whatever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<crate::Etag>,
}

/// The writes a second of [`NodeWrites`] that are taken (#158): at least one, so that a node is
/// never stopped for good; at most 50, ten times the default.
pub const NODE_WRITES_PER_SECOND: RangeInclusive<u32> = 1..=50;

/// The bursts of [`NodeWrites`] that are taken (#158): never 0, so that a value is never "no
/// write", and bounded, so that a mistake never switches the budget off.
pub const NODE_WRITES_BURST: RangeInclusive<u32> = 50..=5_000;

/// The node write budget's setting (#158), as stored at `platform/settings/nodewrites`:
/// `{"version":1,"mode":"count"}`. Each node may cause `burst` writes to the store at once, then
/// `writes_per_second`; `mode` says whether a node over it is only counted or refused. Each of
/// the three may be left out, and one left out is the release's default (owner's decision of
/// 2026-12-19 on #158), so that a later release's default still reaches a cluster that never set
/// it: `{"version":1}`, like no record at all, is every default. A value of another version or
/// shape, with a field given twice or `null`, or with a field out of [`NODE_WRITES_PER_SECOND`]
/// or [`NODE_WRITES_BURST`], is refused ([`NodeWrites::decode`]), never read as something else.
/// Its fields are private: a value is made only by [`NodeWrites::new`] or [`NodeWrites::decode`],
/// which both check the bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NodeWrites {
    /// [`NodeWrites::VERSION`].
    version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    writes_per_second: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    burst: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<BudgetMode>,
}

/// What the node write budget does with a node that has no write left (#158).
///
/// Read from a string only (`"count"`, `"enforce"`): the derive would also read `{"count":null}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BudgetMode {
    /// Serves it and counts it.
    Count,
    /// Refuses its write and tells it when to come back.
    Enforce,
}

impl<'de> Deserialize<'de> for BudgetMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct StrOnly;
        impl serde::de::Visitor<'_> for StrOnly {
            type Value = BudgetMode;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(r#""count" or "enforce""#)
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<BudgetMode, E> {
                match s {
                    "count" => Ok(BudgetMode::Count),
                    "enforce" => Ok(BudgetMode::Enforce),
                    _ => Err(E::unknown_variant(s, &["count", "enforce"])),
                }
            }
        }
        d.deserialize_str(StrOnly)
    }
}

impl NodeWrites {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// Writes a second when the setting leaves them out: the rate the budget has used since it
    /// was first built.
    pub const DEFAULT_WRITES_PER_SECOND: u32 = 5;
    /// The burst when the setting leaves it out: the one the budget has used since it was first
    /// built.
    pub const DEFAULT_BURST: u32 = 200;
    /// The mode when the setting leaves it out (owner's decision of 2026-12-19 on #158): a node
    /// over its budget is refused. The controllers also use it, with the other defaults, for a
    /// stored value that does not decode.
    pub const DEFAULT_MODE: BudgetMode = BudgetMode::Enforce;

    /// The setting, in this version, if each number given is in its bounds; one not given is the
    /// default.
    pub fn new(
        writes_per_second: Option<u32>,
        burst: Option<u32>,
        mode: Option<BudgetMode>,
    ) -> Result<Self, String> {
        for (name, value, bounds) in [
            (
                "writes_per_second",
                writes_per_second,
                NODE_WRITES_PER_SECOND,
            ),
            ("burst", burst, NODE_WRITES_BURST),
        ] {
            if value.is_some_and(|v| !bounds.contains(&v)) {
                return Err(format!(
                    "{name} must be between {} and {}",
                    bounds.start(),
                    bounds.end()
                ));
            }
        }
        Ok(Self {
            version: Self::VERSION,
            writes_per_second,
            burst,
            mode,
        })
    }

    /// Writes a second a node may cause once its burst is spent: the stored value, or the
    /// default.
    pub fn writes_per_second(&self) -> u32 {
        self.writes_per_second
            .unwrap_or(Self::DEFAULT_WRITES_PER_SECOND)
    }

    /// Writes a node may cause at once: the stored value, or the default.
    pub fn burst(&self) -> u32 {
        self.burst.unwrap_or(Self::DEFAULT_BURST)
    }

    /// What the budget does with a node over it: the stored value, or the default.
    pub fn mode(&self) -> BudgetMode {
        self.mode.unwrap_or(Self::DEFAULT_MODE)
    }

    /// The names of the fields the setting leaves out, which are the defaults, in the order of
    /// [`NodeWritesSettings`].
    pub fn defaults(&self) -> Vec<String> {
        [
            ("writes_per_second", self.writes_per_second.is_none()),
            ("burst", self.burst.is_none()),
            ("mode", self.mode.is_none()),
        ]
        .into_iter()
        .filter(|&(_, default)| default)
        .map(|(name, _)| name.to_owned())
        .collect()
    }

    /// A stored value: only of this version and shape, a JSON object with each field once, each
    /// field present in its bounds.
    pub fn decode(value: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            version: u32,
            #[serde(default, deserialize_with = "not_null")]
            writes_per_second: Option<u32>,
            #[serde(default, deserialize_with = "not_null")]
            burst: Option<u32>,
            #[serde(default, deserialize_with = "not_null")]
            mode: Option<BudgetMode>,
        }
        let mut de = serde_json::Deserializer::from_slice(value);
        let s: Stored = object_only(&mut de)
            .and_then(|s| de.end().map(|()| s))
            .map_err(|e| format!("{:?}", e.classify()))?;
        if s.version != Self::VERSION {
            return Err(format!("version {} is not {}", s.version, Self::VERSION));
        }
        Self::new(s.writes_per_second, s.burst, s.mode)
    }
}

/// No setting stored: every field the default, as `{"version":1}`.
impl Default for NodeWrites {
    fn default() -> Self {
        Self {
            version: Self::VERSION,
            writes_per_second: None,
            burst: None,
            mode: None,
        }
    }
}

/// Reads `T` from a JSON object only: serde's derive would also read a struct from an array of
/// its fields. The derive refuses a field given twice (a map would keep the last).
fn object_only<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    struct Map<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Map<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Map(std::marker::PhantomData))
}

/// An optional field that, when present, is a value: `null` is refused, not read as absent.
fn not_null<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Answer of `GET` and `PUT /v1/platform/settings/nodewrites`: the budget in effect, and which of
/// its values are the default.
///
/// Answer of `GET` and `PUT /v1/platform/settings/nodewrites` (#158): the node write budget in
/// effect, each value the stored one or the default, and `defaults`, the names of those that are
/// the default (left out of the setting, so that they follow the release's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NodeWritesSettings {
    pub writes_per_second: u32,
    pub burst: u32,
    pub mode: BudgetMode,
    /// Of `writes_per_second`, `burst` and `mode`, those that are the default.
    pub defaults: Vec<String>,
    /// The setting's version. Sent back with `PUT`, the change is made only if the setting has
    /// not changed since (`409` otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<crate::Etag>,
}

impl NodeWritesSettings {
    /// The answer for `setting`, at `etag`.
    pub fn new(setting: NodeWrites, etag: crate::Etag) -> Self {
        Self {
            writes_per_second: setting.writes_per_second(),
            burst: setting.burst(),
            mode: setting.mode(),
            defaults: setting.defaults(),
            etag: Some(etag),
        }
    }
}

/// Body of `PUT /v1/platform/settings/nodewrites`: the whole setting. A field left out is the
/// default, and follows a later release's; `null` is refused.
///
/// Body of `PUT /v1/platform/settings/nodewrites` (#158): the setting to store, whole. A field left
/// out is the default (and follows the release's); `null` is refused, as is `defaults` or the
/// format version (the server's). Read from a JSON object only, each field once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(deny_unknown_fields))]
pub struct NodeWritesChange {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "u32", default))]
    pub writes_per_second: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "u32", default))]
    pub burst: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "BudgetMode", default))]
    pub mode: Option<BudgetMode>,
    /// The setting's version, as `GET` gives it. Sent, the change is made only if the setting has
    /// not changed since (`409` otherwise); left out, it is made whatever.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<crate::Etag>,
}

impl<'de> Deserialize<'de> for NodeWritesChange {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        /// The fields as sent; its derive refuses a field given twice or unknown.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default, deserialize_with = "not_null")]
            writes_per_second: Option<u32>,
            #[serde(default, deserialize_with = "not_null")]
            burst: Option<u32>,
            #[serde(default, deserialize_with = "not_null")]
            mode: Option<BudgetMode>,
            #[serde(default)]
            etag: Option<crate::Etag>,
        }
        let w: Wire = object_only(d)?;
        Ok(Self {
            writes_per_second: w.writes_per_second,
            burst: w.burst,
            mode: w.mode,
            etag: w.etag,
        })
    }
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

/// Body of `GET` and `PUT /v1/platform/settings/defaultnoderoles` (#167): the roles a new node receives at
/// its join.
///
/// What is stored is [`NewNodes`]; its format version is not part of this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DefaultNodeRolesSettings {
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

    /// #158: the stored form of `platform/settings/nodewrites` pinned (known answer, only ever
    /// added to): each field may be left out (it is then the default, and named in `defaults`),
    /// both modes, both ends of each bound.
    #[test]
    fn the_node_writes_setting_on_the_wire() {
        use BudgetMode::{Count, Enforce};
        let all = ["writes_per_second", "burst", "mode"];
        for (bytes, rate, burst, mode, defaults) in [
            (r#"{"version":1}"#, None, None, None, &all[..]),
            (
                r#"{"version":1,"mode":"count"}"#,
                None,
                None,
                Some(Count),
                &all[..2],
            ),
            (
                r#"{"version":1,"burst":400}"#,
                None,
                Some(400),
                None,
                &["writes_per_second", "mode"][..],
            ),
            (
                r#"{"version":1,"writes_per_second":1,"burst":50}"#,
                Some(1),
                Some(50),
                None,
                &["mode"][..],
            ),
            (
                r#"{"version":1,"writes_per_second":5,"burst":200,"mode":"enforce"}"#,
                Some(5),
                Some(200),
                Some(Enforce),
                &[][..],
            ),
            (
                r#"{"version":1,"writes_per_second":50,"burst":5000,"mode":"count"}"#,
                Some(50),
                Some(5000),
                Some(Count),
                &[][..],
            ),
        ] {
            let setting = NodeWrites::new(rate, burst, mode);
            assert_eq!(NodeWrites::decode(bytes.as_bytes()), setting, "{bytes}");
            let defaults: Vec<String> = defaults.iter().map(|d| (*d).to_owned()).collect();
            assert_eq!(
                setting.map(|s| (
                    (s.writes_per_second, s.burst, s.mode),
                    s.defaults(),
                    serde_json::to_string(&s).ok()
                )),
                Ok(((rate, burst, mode), defaults, Some(bytes.to_owned()))),
                "{bytes}"
            );
        }
    }

    /// #158: no setting stored, or `{"version":1}`, reads every default: 5 writes a second, a
    /// burst of 200, enforced (owner's decision of 2026-12-19 on #158); a field left out reads its
    /// default alone. These defaults are product policy, which a later release may change; they
    /// are not part of the version-1 known-answer vectors of
    /// `the_node_writes_setting_on_the_wire`.
    #[test]
    fn an_absent_node_writes_setting_reads_the_product_defaults() {
        let d = NodeWrites::default();
        assert_eq!(
            (d.writes_per_second(), d.burst(), d.mode()),
            (5, 200, BudgetMode::Enforce)
        );
        assert_eq!(NodeWrites::new(None, None, None), Ok(d));
        assert_eq!(NodeWrites::decode(br#"{"version":1}"#), Ok(d));
        let count = NodeWrites::decode(br#"{"version":1,"mode":"count"}"#)
            .map(|s| (s.writes_per_second(), s.burst(), s.mode()));
        assert_eq!(count, Ok((5, 200, BudgetMode::Count)));
    }

    /// #158: whatever is stored, once the defaults are applied, both numbers are in their bounds
    /// (so finite and non-zero): each field left out or at either end of its bounds.
    #[test]
    fn every_node_writes_setting_is_in_bounds_with_the_defaults() {
        let rates = [None, Some(1), Some(50)];
        let bursts = [None, Some(50), Some(5_000)];
        for rate in rates {
            for burst in bursts {
                for mode in [None, Some(BudgetMode::Count), Some(BudgetMode::Enforce)] {
                    let s = NodeWrites::new(rate, burst, mode);
                    assert!(
                        s.is_ok_and(|s| NODE_WRITES_PER_SECOND.contains(&s.writes_per_second())
                            && NODE_WRITES_BURST.contains(&s.burst())),
                        "{rate:?} {burst:?} {mode:?}"
                    );
                }
            }
        }
    }

    /// #158: a stored value of another version, without its version, with a field unknown, of
    /// another type or `null`, given twice, a mode read from anything but a string, an array, or
    /// anything after the object is refused, never read as something else.
    #[test]
    fn a_node_writes_setting_of_another_version_or_shape_is_refused() {
        for bad in [
            r#"{"version":2,"writes_per_second":5,"burst":200,"mode":"count"}"#,
            r#"{"version":2}"#,
            r#"{"version":0,"writes_per_second":5,"burst":200,"mode":"count"}"#,
            r#"{"writes_per_second":5,"burst":200,"mode":"count"}"#,
            r#"{}"#,
            r#"{"version":null}"#,
            r#"{"version":1,"writes_per_second":5,"burst":200,"mode":"off"}"#,
            r#"{"version":1,"writes_per_second":5,"burst":200,"mode":"Count"}"#,
            r#"{"version":1,"writes_per_second":5,"burst":200,"mode":"count","every":1}"#,
            r#"{"version":1,"defaults":[]}"#,
            r#"{"version":1,"writes_per_second":5.5,"burst":200,"mode":"count"}"#,
            r#"{"version":1,"writes_per_second":-5,"burst":200,"mode":"count"}"#,
            r#"{"version":1,"writes_per_second":"5","burst":200,"mode":"count"}"#,
            r#"{"version":1,"writes_per_second":5,"burst":4294967296,"mode":"count"}"#,
            r#"{"version":1,"writes_per_second":null}"#,
            r#"{"version":1,"burst":null}"#,
            r#"{"version":1,"mode":null}"#,
            r#"[1,5,200,"count"]"#,
            r#" [1,5,200,"count"]"#,
            r#"[1]"#,
            "",
            "null",
            r#"{"version":1,"writes_per_second":5,"burst":200,"mode":"count","mode":"enforce"}"#,
            r#"{"version":1,"writes_per_second":50,"writes_per_second":5,"burst":200,"mode":"count"}"#,
            r#"{"version":1,"version":1}"#,
            r#"{"version":1,"writes_per_second":5,"burst":200,"mode":{"count":null}}"#,
            r#"{"version":1,"mode":{"count":null}}"#,
            r#"{"version":1,"mode":["count"]}"#,
            r#"{"version":1} {}"#,
        ] {
            assert!(NodeWrites::decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// #158: a rate out of 1 to 50 a second, or a burst out of 50 to 5,000, is refused by the
    /// constructor and by `decode`, given alone or with the other fields; their ends are taken.
    #[test]
    fn a_node_writes_setting_out_of_bounds_is_refused() {
        for (rate, burst) in [
            (0, 200),
            (51, 200),
            (u32::MAX, 200),
            (5, 0),
            (5, 49),
            (5, 5_001),
        ] {
            for mode in [None, Some(BudgetMode::Count), Some(BudgetMode::Enforce)] {
                assert!(
                    NodeWrites::new(Some(rate), Some(burst), mode).is_err(),
                    "{rate} {burst}"
                );
            }
            let stored = format!(
                r#"{{"version":1,"writes_per_second":{rate},"burst":{burst},"mode":"enforce"}}"#
            );
            assert!(NodeWrites::decode(stored.as_bytes()).is_err(), "{stored}");
        }
        for rate in [0, 51, u32::MAX] {
            assert!(NodeWrites::new(Some(rate), None, None).is_err(), "{rate}");
            let stored = format!(r#"{{"version":1,"writes_per_second":{rate}}}"#);
            assert!(NodeWrites::decode(stored.as_bytes()).is_err(), "{stored}");
        }
        for burst in [0, 49, 5_001] {
            assert!(NodeWrites::new(None, Some(burst), None).is_err(), "{burst}");
            let stored = format!(r#"{{"version":1,"burst":{burst}}}"#);
            assert!(NodeWrites::decode(stored.as_bytes()).is_err(), "{stored}");
        }
        for (rate, burst) in [(1, 50), (50, 5_000), (1, 5_000), (50, 50)] {
            assert!(
                NodeWrites::new(Some(rate), Some(burst), Some(BudgetMode::Enforce)).is_ok(),
                "{rate} {burst}"
            );
        }
    }

    /// #158: the API's bodies of the setting, apart from what is stored. The answer: the values
    /// in effect, the names of those that are the default, the etag. The `PUT` body: each field
    /// optional (left out, the default), an optional etag; no format version, no `defaults`,
    /// `null` for a field, a mode not a string, an array, a field twice or unknown refused.
    #[test]
    fn node_writes_settings_on_the_wire() {
        let etag = crate::Etag(r#""7""#.into());
        let answer = NodeWrites::new(None, Some(400), Some(BudgetMode::Count))
            .map(|s| NodeWritesSettings::new(s, etag.clone()));
        let json = r#"{"writes_per_second":5,"burst":400,"mode":"count","defaults":["writes_per_second"],"etag":"\"7\""}"#;
        assert_eq!(
            answer
                .as_ref()
                .ok()
                .and_then(|a| serde_json::to_string(a).ok())
                .as_deref(),
            Some(json)
        );
        assert_eq!(
            serde_json::from_str::<NodeWritesSettings>(json).ok(),
            answer.ok()
        );

        for (json, change) in [
            (
                r#"{"writes_per_second":10,"burst":400,"mode":"enforce","etag":"\"7\""}"#,
                NodeWritesChange {
                    writes_per_second: Some(10),
                    burst: Some(400),
                    mode: Some(BudgetMode::Enforce),
                    etag: Some(etag.clone()),
                },
            ),
            (
                r#"{"mode":"count"}"#,
                NodeWritesChange {
                    writes_per_second: None,
                    burst: None,
                    mode: Some(BudgetMode::Count),
                    etag: None,
                },
            ),
            (
                r#"{}"#,
                NodeWritesChange {
                    writes_per_second: None,
                    burst: None,
                    mode: None,
                    etag: None,
                },
            ),
        ] {
            assert_eq!(serde_json::to_string(&change).ok().as_deref(), Some(json));
            assert_eq!(
                serde_json::from_str::<NodeWritesChange>(json).ok(),
                Some(change),
                "{json}"
            );
        }
        for bad in [
            r#"{"version":1,"writes_per_second":5,"burst":200,"mode":"count"}"#,
            r#"{"writes_per_second":5,"burst":200,"mode":"off"}"#,
            r#"{"writes_per_second":null}"#,
            r#"{"burst":null}"#,
            r#"{"mode":null}"#,
            r#"{"writes_per_second":5,"burst":200,"mode":"count","defaults":[]}"#,
            r#"{"writes_per_second":"5"}"#,
            r#"[10,400,"enforce"]"#,
            r#"[10,400,"enforce",null]"#,
            r#"[]"#,
            r#"{"writes_per_second":10,"burst":400,"mode":"enforce","mode":"count"}"#,
            r#"{"writes_per_second":10,"burst":400,"mode":{"count":null}}"#,
            r#"{"mode":{"count":null}}"#,
        ] {
            assert!(
                serde_json::from_str::<NodeWritesChange>(bad).is_err(),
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
        let both = DefaultNodeRolesSettings {
            roles: [Role::Compute].into(),
            etag: Some(crate::Etag(r#""7""#.into())),
        };
        let json = r#"{"roles":["compute"],"etag":"\"7\""}"#;
        assert_eq!(serde_json::to_string(&both).ok().as_deref(), Some(json));
        assert_eq!(
            serde_json::from_str::<DefaultNodeRolesSettings>(json).ok(),
            Some(both)
        );
        for bad in [
            r#"{"version":1,"roles":["compute"]}"#,
            r#"{"roles":["worker"]}"#,
            r#"{"roles":"compute"}"#,
            r#"{}"#,
        ] {
            assert!(
                serde_json::from_str::<DefaultNodeRolesSettings>(bad).is_err(),
                "{bad}"
            );
        }
    }

    /// #257: a SHA-256 listed twice is refused by its list, never by its value (it may be a key
    /// in hex sent by mistake).
    #[test]
    fn a_boot_signer_listed_twice_is_refused_without_its_value() {
        let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let s = BootSettings {
            required: false,
            pk: vec![],
            kek: vec![],
            db: vec![hex.into(), hex.into()],
            boot: vec![],
            etag: None,
        };
        let e = s.validate().err().unwrap_or_default();
        assert!(e.contains("listed twice"), "{e}");
        assert!(!e.contains(hex), "{e}");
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
