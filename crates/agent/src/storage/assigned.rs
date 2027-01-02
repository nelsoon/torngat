//! What the controller sent this node of storage, and an instance's disks.

use std::collections::{BTreeMap, BTreeSet};

use torngat_api::image::{Image, image_volume, staging_volume};
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{Grant, StoragePool, Throttle, Volume, VolumeOwner, VolumeType};
use torngat_api::{Name, Scope};
use uuid::Uuid;

use crate::runtime::Disk;

/// Org and project in messages to the controller: empty for the platform's volumes.
pub(crate) fn org_project(scope: &Scope) -> Option<(String, String)> {
    match scope {
        Scope::Platform => Some((String::new(), String::new())),
        Scope::Project { org, project } => Some((org.to_string(), project.to_string())),
        Scope::Organization { .. } => None,
    }
}

/// An instance's disks: those open on this node, and what it waits for if not all are.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Disks {
    pub ready: Vec<Disk>,
    pub waiting: Option<String>,
}

/// What the controller assigned: decoded, or nothing at all.
#[derive(Debug, Default, Clone)]
pub struct Assigned {
    /// This node, as the controller told it at the session's start. `None`: no volume is granted here.
    pub node: Option<Uuid>,
    pub pools: Vec<StoragePool>,
    pub volumes: Vec<Volume>,
    /// The volumes' types: their disk limits.
    pub volume_types: Vec<VolumeType>,
    /// Instances on this node, with the volumes each lists (in its project).
    pub instances: BTreeMap<Uuid, (Scope, BTreeSet<Name>)>,
    /// Images that this node imports.
    pub images: Vec<Image>,
    pub image_settings: ImageSettings,
}

impl Assigned {
    /// The limits of `v`'s disk, from its type; `None` if the type is not known (then the disk
    /// waits: never without its limits).
    pub fn throttle(&self, v: &Volume) -> Option<Throttle> {
        self.volume_types
            .iter()
            .find(|t| t.metadata.name == v.spec.volume_type)
            .map(|t| t.spec.limits.for_size(v.spec.size_gib))
    }

    /// The instances' volumes, by instance uid.
    pub fn instances(
        list: &[torngat_api::compute::Instance],
    ) -> BTreeMap<Uuid, (Scope, BTreeSet<Name>)> {
        list.iter()
            .map(|i| {
                let names = i
                    .spec
                    .volumes(&i.metadata.name)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                (i.metadata.uid, (i.metadata.scope.clone(), names))
            })
            .collect()
    }
}

/// What the controller sent of storage, as JSON (`crate::synced::Lists`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sent {
    /// `torngat_api::storage::StoragePool`: the node's pools, deleted ones until released.
    pub pools_json: Vec<Vec<u8>>,
    /// `torngat_api::storage::Volume`: placed, ready and deleting volumes on those pools.
    pub volumes_json: Vec<Vec<u8>>,
    /// `torngat_api::storage::VolumeType`: the types of those volumes (their disk limits).
    pub volume_types_json: Vec<Vec<u8>>,
    /// `torngat_api::image::Image`: the images the node imports.
    pub images_json: Vec<Vec<u8>>,
    /// `torngat_api::settings::ImageSettings`.
    pub image_settings_json: Vec<u8>,
}

impl Assigned {
    /// The grant of `v` to this node at its present epoch.
    pub fn grant_of<'a>(&self, v: &'a Volume) -> Option<&'a Grant> {
        v.status.grant_of(self.node?)
    }

    /// The image being imported here that `v` holds or stages.
    pub fn image_of(&self, v: &Volume) -> Option<&Image> {
        let VolumeOwner::Image { image } = v.status.owner? else {
            return None;
        };
        self.images.iter().find(|i| {
            i.metadata.uid == image
                && i.metadata.scope == v.metadata.scope
                && (image_volume(&i.metadata.name).as_ref() == Ok(&v.metadata.name)
                    || staging_volume(&i.metadata.name).as_ref() == Ok(&v.metadata.name))
        })
    }

    /// `None` if an entry does not decode (a newer controller): then storage is left alone.
    pub fn decode(
        set: &Sent,
        instances: BTreeMap<Uuid, (Scope, BTreeSet<Name>)>,
        node: Option<Uuid>,
    ) -> Option<Self> {
        let (pools, volumes) = (&set.pools_json, &set.volumes_json);
        let decode = |what: &str, e: serde_json::Error| {
            tracing::error!(error = %e, "undecodable {what}: storage is left as it is");
        };
        let pools = pools
            .iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<StoragePool>, _>>()
            .map_err(|e| decode("pool", e))
            .ok()?;
        let volumes = volumes
            .iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<Volume>, _>>()
            .map_err(|e| decode("volume", e))
            .ok()?;
        // One by one: the volumes of a type that does not decode (a newer controller) wait, the
        // others go on.
        let volume_types = set
            .volume_types_json
            .iter()
            .filter_map(|b| {
                serde_json::from_slice::<VolumeType>(b)
                    .map_err(|e| tracing::warn!(error = %e, "undecodable volume type"))
                    .ok()
            })
            .collect();
        let images = set
            .images_json
            .iter()
            .map(|b| serde_json::from_slice(b))
            .collect::<Result<Vec<Image>, _>>()
            .map_err(|e| decode("image", e))
            .ok()?;
        // Unknown or missing (another version): the defaults, the strictest.
        let image_settings = serde_json::from_slice(&set.image_settings_json).unwrap_or_else(|e| {
            if !set.image_settings_json.is_empty() {
                tracing::warn!(error = %e, "undecodable image settings: the defaults apply");
            }
            ImageSettings::default()
        });
        Some(Self {
            node,
            pools,
            volumes,
            volume_types,
            instances,
            images,
            image_settings,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::storage::testing::{NODE, grant, here, object};
    use torngat_api::storage::VolumeUse;

    /// Which grant is this node's is told by the uid that the controller told it, and not by the pool:
    /// one that several nodes reach names none of them.
    #[test]
    fn a_grant_is_this_node_s_by_its_own_uid() {
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({}),
        );
        grant(&mut v, VolumeUse::Instance(Uuid::from_u128(1)));
        for (node, pools, its) in [
            (Some(NODE), vec![], true),
            (Some(Uuid::from_u128(2)), vec![here()], false),
            (None, vec![here()], false),
        ] {
            let a = Assigned {
                node,
                pools,
                ..Default::default()
            };
            assert_eq!(a.grant_of(&v).is_some(), its, "{node:?}");
        }
    }

    /// A pool, volume or image that does not decode (a newer controller) leaves nothing to act on:
    /// not the others without it. A volume type that does not decode is left out alone (the
    /// volumes of that type wait, without their limits).
    #[test]
    fn storage_with_an_entry_that_does_not_decode_is_not_acted_on() {
        let json = |o: &serde_json::Value| serde_json::to_vec(o).unwrap();
        let of = |name: &str, spec: serde_json::Value| -> Vec<u8> {
            let mut o: serde_json::Value = object(name, spec, serde_json::json!({}));
            if name == "fast" {
                // A volume type has no status.
                o.as_object_mut().unwrap().remove("status");
            }
            json(&o)
        };
        let good = Sent {
            pools_json: vec![of(
                "p1",
                serde_json::json!({"node": "n1", "driver": "lvm", "source": "data"}),
            )],
            volumes_json: vec![of(
                "v1",
                serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            )],
            volume_types_json: vec![of("fast", serde_json::json!({"pools": []}))],
            images_json: vec![of(
                "i1",
                serde_json::json!({"volume_type": "fast",
                    "source": {"checksum": {"sha256": "ab".repeat(32)}}}),
            )],
            image_settings_json: Vec::new(),
        };
        let decode = |s: &Sent| Assigned::decode(s, BTreeMap::new(), None);
        let a = decode(&good).unwrap();
        assert_eq!(
            (a.pools.len(), a.volumes.len(), a.volume_types.len()),
            (1, 1, 1)
        );
        assert_eq!(a.images.len(), 1);
        type Kind = fn(&mut Sent) -> &mut Vec<Vec<u8>>;
        let kinds: [(&str, Kind); 3] = [
            ("pool", |s| &mut s.pools_json),
            ("volume", |s| &mut s.volumes_json),
            ("image", |s| &mut s.images_json),
        ];
        for (what, kind) in kinds {
            let mut bad = good.clone();
            kind(&mut bad).push(b"{}".to_vec());
            assert!(decode(&bad).is_none(), "{what}");
        }
        let mut bad = good.clone();
        bad.volume_types_json.push(b"{}".to_vec());
        let a = decode(&bad).unwrap();
        assert_eq!((a.volumes.len(), a.volume_types.len()), (1, 1));
    }
}
