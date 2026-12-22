//! For tests, here and in the crates that serve or read the views: the stored object of each
//! tenant kind with every field set, and the pinned lists of what its view shows and hides.
//!
//! The objects are written out field by field, each with a value that is not left out of the
//! JSON: a field added to a stored type does not compile here until it is given one, and is then
//! in neither list until somebody decides. What only the operator may read holds one of
//! [`MARKERS`] where its type can.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::{
    BootDisk, Capability, DiskRef, ImageRef, Instance, InstancePhase, InstanceSpec, InstanceStatus,
    PowerState, Runtime,
};
use crate::image::{Checksum, Image, ImageFormat, ImagePhase, ImageSource, ImageSpec, ImageStatus};
use crate::meta::Cell;
use crate::network::{Cidr, InterfaceRef, InterfaceStatus, Network, NetworkSpec, NetworkStatus};
use crate::storage::{Fill, PoolRef, Volume, VolumeOwner, VolumePhase, VolumeSpec, VolumeStatus};
use crate::{Name, ObjectMeta, Scope};

const MARKER_UID: &str = "0193b2a4-dead-7000-8000-00000000dead";
const MARKER_BYTES: u64 = 7_340_917_340_917;

/// Texts found in the stored objects below, in fields a view hides, and in no view of them.
pub const MARKERS: [&str; 7] = [
    "marker-cell",
    "marker-node",
    "marker-pool",
    "marker-message",
    MARKER_UID,
    // `MARKER_BYTES`, as the JSON has it.
    "7340917340917",
    // The runtime.
    "cloud_hypervisor",
];

/// The [`paths`] that a kind's view shows, and those of the stored object that it hides: together
/// every path of the stored object. The metadata's, the same for every kind, are in [`META`].
#[derive(Debug, Clone, Copy)]
pub struct Fields {
    pub shown: &'static [&'static str],
    pub hidden: &'static [&'static str],
}

pub const META: Fields = Fields {
    shown: &[
        "metadata.create_time",
        "metadata.delete_time",
        "metadata.etag",
        "metadata.generation",
        "metadata.labels.*",
        "metadata.name",
        "metadata.scope.kind",
        "metadata.scope.org",
        "metadata.scope.project",
        "metadata.uid",
        "metadata.update_time",
    ],
    hidden: &["metadata.cell"],
};

pub const INSTANCE: Fields = Fields {
    shown: &[
        "spec.boot_disk.image.name",
        "spec.boot_disk.image.platform",
        "spec.boot_disk.keep",
        "spec.boot_disk.size_gib",
        "spec.boot_disk.volume_type",
        "spec.capabilities[]",
        "spec.claims[]",
        "spec.disks[].volume",
        "spec.interfaces[].network",
        "spec.memory_mib",
        "spec.power_state",
        "spec.ssh_keys[]",
        "spec.user_data",
        "spec.vcpus",
        "status.interfaces[].ip",
        "status.interfaces[].mac",
        "status.interfaces[].network",
        "status.interfaces[].network_uid",
        "status.message",
        "status.observed_generation",
        "status.pending_operation",
        "status.phase",
    ],
    hidden: &["status.node", "status.node_uid", "status.runtime"],
};

pub const VOLUME: Fields = Fields {
    shown: &[
        "spec.delete_protection",
        "spec.size_gib",
        "spec.volume_type",
        "status.attached_to",
        "status.fill.image",
        "status.filled",
        "status.message",
        "status.owner.delete_with_it",
        "status.owner.image",
        "status.owner.instance",
        "status.phase",
        "status.size_bytes",
    ],
    hidden: &[
        "status.fill.size_bytes",
        "status.fill.volume",
        "status.format_started",
        "status.formatted",
        "status.granted_bytes",
        "status.open",
        "status.pool.name",
        "status.pool.uid",
    ],
};

pub const IMAGE: Fields = Fields {
    shown: &[
        "spec.description",
        "spec.source.checksum.sha256",
        "spec.source.checksum.sha512",
        "spec.source.url",
        "spec.volume_type",
        "status.download_bytes",
        "status.format",
        "status.message",
        "status.phase",
        "status.progress_time",
        "status.size_bytes",
        "status.uploaded",
    ],
    hidden: &["status.node", "status.node_uid"],
};

pub const NETWORK: Fields = Fields {
    shown: &[
        "spec.private.cidr",
        "spec.provider.network",
        "status.allocations.*",
    ],
    hidden: &["status.message"],
};

/// The fields of an operation ([`crate::Operation::sample`]), all shown: it is its own view.
pub const OPERATION: &[&str] = &[
    "done",
    "error.code",
    "error.message",
    "id",
    "message",
    "target",
];

/// The path of every value in `v`: names joined by dots, `[]` for the entries of an array, `*`
/// for a key that is data (a label's, an address), not a field.
pub fn paths(v: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::from([]);
    walk(v, "", &mut out);
    out
}

fn walk(v: &Value, at: &str, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            let keys_are_data = ["metadata.labels", "status.allocations"]
                .iter()
                .any(|p| at.ends_with(p));
            let dot = if at.is_empty() { "" } else { "." };
            for (k, v) in o {
                let k = if keys_are_data { "*" } else { k };
                walk(v, &format!("{at}{dot}{k}"), out);
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for v in a {
                walk(v, &format!("{at}[]"), out);
            }
        }
        _ => {
            out.insert(at.to_owned());
        }
    }
}

fn name(s: &str) -> Name {
    Name::new(s).unwrap_or_else(|e| unreachable!("{e}"))
}

fn marker_uid() -> Uuid {
    MARKER_UID.parse().unwrap_or_else(|e| unreachable!("{e}"))
}

fn time(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_000_000_000 + seconds)
}

fn meta(n: &str, uid: u128) -> ObjectMeta {
    ObjectMeta {
        name: name(n),
        scope: Scope::Project {
            org: name("acme"),
            project: name("web"),
        },
        uid: Uuid::from_u128(uid),
        cell: Some(Cell(name("marker-cell"))),
        labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        generation: 3,
        // Read, as a client does: only the server makes one.
        etag: serde_json::from_str(r#""opaque""#).ok(),
        create_time: Some(time(0)),
        update_time: Some(time(1)),
        delete_time: Some(time(2)),
    }
}

/// An instance, `vm`.
pub fn instance() -> Instance {
    Instance {
        metadata: meta("vm", 1),
        spec: InstanceSpec {
            vcpus: 2,
            memory_mib: 2048,
            capabilities: BTreeSet::from([Capability::LiveMigratable]),
            power_state: PowerState::Running,
            claims: vec![name("claim")],
            boot_disk: Some(BootDisk {
                volume_type: name("fast"),
                size_gib: 10,
                keep: true,
                image: Some(ImageRef {
                    name: name("debian"),
                    platform: true,
                }),
            }),
            disks: vec![DiskRef {
                volume: name("data"),
            }],
            interfaces: vec![InterfaceRef {
                network: name("net"),
            }],
            ssh_keys: vec!["ssh-ed25519 AAAA".to_owned()],
            user_data: Some("#cloud-config".to_owned()),
        },
        status: InstanceStatus {
            phase: InstancePhase::Running,
            node: Some(name("marker-node")),
            node_uid: Some(marker_uid()),
            runtime: Some(Runtime::CloudHypervisor),
            observed_generation: 3,
            message: Some("waiting".to_owned()),
            interfaces: vec![InterfaceStatus {
                network: name("net"),
                network_uid: Uuid::from_u128(4),
                mac: "02:00:00:00:00:01".to_owned(),
                ip: Some(Ipv4Addr::new(192, 0, 2, 5)),
            }],
            pending_operation: Some(Uuid::from_u128(5)),
        },
    }
}

/// The volume of [`instance`]'s boot disk, `vm-boot`.
pub fn volume() -> Volume {
    Volume {
        metadata: meta("vm-boot", 2),
        spec: VolumeSpec {
            volume_type: name("fast"),
            size_gib: 10,
            delete_protection: true,
        },
        status: VolumeStatus {
            phase: VolumePhase::Ready,
            pool: Some(PoolRef {
                name: name("marker-pool"),
                uid: marker_uid(),
            }),
            granted_bytes: MARKER_BYTES,
            size_bytes: 10 << 30,
            formatted: true,
            format_started: true,
            attached_to: Some(Uuid::from_u128(1)),
            open: true,
            owner: Some(VolumeOwner::Instance {
                instance: Uuid::from_u128(1),
                delete_with_it: true,
            }),
            fill: Some(Fill {
                image: Uuid::from_u128(3),
                volume: marker_uid(),
                size_bytes: MARKER_BYTES,
            }),
            filled: true,
            message: Some("waiting".to_owned()),
        },
    }
}

/// An image, `debian`.
pub fn image() -> Image {
    Image {
        metadata: meta("debian", 3),
        spec: ImageSpec {
            source: ImageSource {
                url: Some("https://images.example/debian.qcow2".to_owned()),
                checksum: Checksum::Sha256("0".repeat(64)),
            },
            volume_type: name("fast"),
            description: "Debian".to_owned(),
        },
        status: ImageStatus {
            phase: ImagePhase::Importing,
            node: Some(name("marker-node")),
            node_uid: Some(marker_uid()),
            download_bytes: Some(1 << 20),
            format: Some(ImageFormat::Qcow2),
            size_bytes: 2 << 30,
            message: Some("downloading".to_owned()),
            uploaded: true,
            progress_time: Some(time(3)),
        },
    }
}

/// A private network, `net`.
pub fn network() -> Network {
    Network {
        metadata: meta("net", 4),
        spec: NetworkSpec::Private {
            cidr: Cidr {
                addr: Ipv4Addr::new(192, 0, 2, 0),
                prefix: 24,
            },
        },
        status: NetworkStatus {
            allocations: BTreeMap::from([(Ipv4Addr::new(192, 0, 2, 5), Uuid::from_u128(1))]),
            message: Some("marker-message".to_owned()),
        },
    }
}
