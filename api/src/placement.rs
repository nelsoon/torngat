//! Where an instance, a volume or an image is: what the operator reads of every project's
//! (`GET /v1/platform/placement/...`).
//!
//! It is a list of its own, not the stored object: what a customer wrote (an instance's user data
//! and SSH keys, labels, a description, an image's URL) is not in it, but for the names and an
//! instance's size, which the operator needs to make room on a node; and a field added to a stored
//! object is not until it is added here.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::compute::{Instance, InstancePhase, Runtime};
use crate::image::{Image, ImagePhase};
use crate::meta::Cell;
use crate::storage::{Grant, PoolRef, Volume, VolumePhase};
use crate::{Name, ObjectMeta, Scope};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PlacedKind {
    Instance,
    Volume,
    Image,
}

/// Where an object is. A field that its kind does not have, or that is not known yet, is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Placed{P}"))]
pub struct Placed<P> {
    pub kind: PlacedKind,
    /// Absent, as `project` is, when the object belongs to the platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<Name>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    pub name: Name,
    pub uid: Uuid,
    /// Incremented on every change to its `spec`.
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell: Option<Cell>,
    pub phase: P,
    /// Of an instance or an image. A volume is on the node of its pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<Name>,
    /// The id of `node`: it is on the node of that name only while that one has this id (#181).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<Uuid>,
    /// Of an instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<Runtime>,
    /// Of an instance. It is stopped and holds none of its node's memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked: Option<bool>,
    /// Of an instance. Its virtual CPUs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u32>,
    /// Of an instance. The memory that it holds of its node's, unless it is `parked`: then what a start
    /// needs there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    /// Of a volume. The storage pool that it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolRef>,
    /// Of a volume, the size its instance sees; of an image, the size of its disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// Of a volume. The size that its instance may have, once there is space for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_bytes: Option<u64>,
    /// Of a volume. Whether it was formatted; once it was, it never is again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<bool>,
    /// Of a volume. Its node has it open for an instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<bool>,
    /// Of a volume. Which node may open it, how and for what. One that is `ending` is removed once its
    /// node reported that it closed the volume; until then nothing else gets the volume.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    /// Of a volume. The uid of the instance that uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_to: Option<Uuid>,
}

pub type PlacedInstance = Placed<InstancePhase>;
pub type PlacedVolume = Placed<VolumePhase>;
pub type PlacedImage = Placed<ImagePhase>;

impl<P> Placed<P> {
    fn new(kind: PlacedKind, metadata: ObjectMeta, phase: P) -> Self {
        let (organization, project) = match metadata.scope {
            Scope::Platform => (None, None),
            Scope::Organization { org } => (Some(org), None),
            Scope::Project { org, project } => (Some(org), Some(project)),
        };
        Self {
            kind,
            organization,
            project,
            name: metadata.name,
            uid: metadata.uid,
            generation: metadata.generation,
            cell: metadata.cell,
            phase,
            node: None,
            node_uid: None,
            runtime: None,
            parked: None,
            vcpus: None,
            memory_mib: None,
            pool: None,
            size_bytes: None,
            granted_bytes: None,
            formatted: None,
            open: None,
            grants: Vec::new(),
            attached_to: None,
        }
    }
}

impl From<Instance> for PlacedInstance {
    fn from(i: Instance) -> Self {
        Self {
            node: i.status.node,
            node_uid: i.status.node_uid,
            runtime: i.status.runtime,
            parked: Some(i.status.parked),
            vcpus: Some(i.spec.vcpus),
            memory_mib: Some(i.spec.memory_mib),
            ..Self::new(PlacedKind::Instance, i.metadata, i.status.phase)
        }
    }
}

impl From<Volume> for PlacedVolume {
    fn from(v: Volume) -> Self {
        let open = v.status.is_open();
        Self {
            pool: v.status.pool,
            size_bytes: Some(v.status.size_bytes),
            granted_bytes: Some(v.status.granted_bytes),
            formatted: Some(v.status.formatted),
            open: Some(open),
            grants: v.status.grants,
            attached_to: v.status.attached_to,
            ..Self::new(PlacedKind::Volume, v.metadata, v.status.phase)
        }
    }
}

impl From<Image> for PlacedImage {
    fn from(i: Image) -> Self {
        Self {
            node: i.status.node,
            node_uid: i.status.node_uid,
            size_bytes: Some(i.status.size_bytes),
            ..Self::new(PlacedKind::Image, i.metadata, i.status.phase)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;
    use crate::view::samples;

    const CUSTOMER: &str = "marker-customer";

    /// `placed` has the fields of `want`, with those every kind has, and none more; it holds
    /// nothing a customer wrote but the names and an instance's size.
    fn check<P>(placed: Placed<P>, mut want: Value)
    where
        P: std::fmt::Debug + PartialEq + Serialize + DeserializeOwned,
    {
        let v = serde_json::to_value(&placed).unwrap();
        let every = json!({"organization": "acme", "project": "web", "generation": 3,
            "cell": "marker-cell"});
        let every = every.as_object().unwrap().clone();
        want.as_object_mut().unwrap().extend(every);
        assert_eq!(v, want);
        assert!(!v.to_string().contains(CUSTOMER), "{v}");
        assert_eq!(serde_json::from_value::<Placed<P>>(v).unwrap(), placed);
    }

    fn mark(m: &mut ObjectMeta) {
        m.labels = [(CUSTOMER.to_owned(), CUSTOMER.to_owned())].into();
    }

    /// #145: the operator's lists name every field they show, on stored objects with every field
    /// set, and show nothing of what a customer wrote in them.
    #[test]
    fn a_placement_shows_nothing_a_customer_wrote() {
        let uid = |n| Uuid::from_u128(n).to_string();
        let marker = "0193b2a4-dead-7000-8000-00000000dead";
        let mut i = samples::instance();
        mark(&mut i.metadata);
        i.spec.user_data = Some(CUSTOMER.to_owned());
        i.spec.ssh_keys = vec![CUSTOMER.to_owned()];
        let want = json!({"kind": "instance", "name": "vm", "uid": uid(1), "phase": "running",
            "node": "marker-node", "node_uid": marker, "runtime": "cloud_hypervisor",
            "parked": true, "vcpus": 2, "memory_mib": 2048});
        check(PlacedInstance::from(i), want);

        let mut v = samples::volume();
        mark(&mut v.metadata);
        let want = json!({"kind": "volume", "name": "vm-boot", "uid": uid(2), "phase": "ready",
            "pool": {"name": "marker-pool", "uid": marker}, "size_bytes": 10_u64 << 30,
            "granted_bytes": 7_340_917_340_917_u64, "formatted": true, "open": true,
            "grants": [{"node_uid": marker, "mode": "writer", "epoch": 4, "for": {"instance": uid(1)},
                        "open": true, "ending": true}],
            "attached_to": uid(1)});
        check(PlacedVolume::from(v), want);

        let mut m = samples::image();
        mark(&mut m.metadata);
        m.spec.source.url = Some(format!("https://images.example/?token={CUSTOMER}"));
        m.spec.description = CUSTOMER.to_owned();
        let want = json!({"kind": "image", "name": "debian", "uid": uid(3),
            "phase": "importing", "node": "marker-node", "node_uid": marker,
            "size_bytes": 2_u64 << 30});
        check(PlacedImage::from(m), want);
    }

    /// What is the platform's has no organization and no project.
    #[test]
    fn a_platform_s_image_has_no_project() {
        let mut m = samples::image();
        m.metadata.scope = Scope::Platform;
        let v = serde_json::to_value(PlacedImage::from(m)).unwrap();
        assert!(
            v.get("organization").is_none() && v.get("project").is_none(),
            "{v}"
        );
    }
}
