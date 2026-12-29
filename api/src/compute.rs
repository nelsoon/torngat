//! Compute instances.
//!
//! Users request *capabilities*; the platform chooses the VMM (QEMU or Cloud Hypervisor). The
//! chosen runtime appears in `status` for diagnostics only and is not part of the contract.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::meta::Object;

pub type Instance = Object<InstanceSpec, InstanceStatus>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    LiveMigratable,
    GraphicalConsole,
    LegacyGuest,
    Gpu,
    Vgpu,
    Sriov,
    Confidential,
    Realtime,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PowerState {
    #[default]
    Running,
    Stopped,
}

pub const MAX_VCPUS: u32 = 1024;
pub const MIN_MEMORY_MIB: u64 = 64;
pub const MAX_MEMORY_MIB: u64 = 16 * 1024 * 1024;
/// Data volumes of one instance, the boot disk not counted.
pub const MAX_DISKS: usize = 16;

/// The instance's own disk, made with it: the volume `<instance>-boot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BootDisk {
    pub volume_type: crate::Name,
    pub size_gib: u64,
    /// The volume stays when the instance is deleted. For the quota of the organization it is one of its
    /// volumes from the moment that this is set.
    #[serde(default)]
    pub keep: bool,
    /// What it holds at first: the disk of a ready image, copied once. Without one it is blank.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageRef>,
}

/// An image of the instance's project, or of the platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImageRef {
    pub name: crate::Name,
    /// The platform's image of that name, not the project's.
    #[serde(default)]
    pub platform: bool,
}

impl ImageRef {
    /// Where the image is, for an instance in `scope`.
    pub fn scope(&self, scope: &crate::Scope) -> crate::Scope {
        if self.platform {
            crate::Scope::Platform
        } else {
            scope.clone()
        }
    }
}

/// An existing volume of the same project, attached as a data disk. It is never deleted with the
/// instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DiskRef {
    pub volume: crate::Name,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstanceSpec {
    /// Changes only while the instance is stopped, larger or smaller: stop it first with `:stop`, and wait
    /// for that operation.
    pub vcpus: u32,
    /// Changes only while the instance is stopped, as `vcpus`.
    pub memory_mib: u64,
    #[serde(default)]
    pub capabilities: BTreeSet<Capability>,
    /// Whether it is to run. It is chosen at the create; afterwards `:start` and `:stop` alone change it,
    /// and a `PATCH` that changes it is refused.
    #[serde(default)]
    pub power_state: PowerState,
    /// Claims (by name, in the same project) for devices this instance needs. Not available yet:
    /// anything but an empty list is refused, as nothing looks one up, and a name kept now would
    /// name something later that nobody was asked about.
    #[serde(default)]
    pub claims: Vec<crate::Name>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_disk: Option<BootDisk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<DiskRef>,
    /// Networks of the project, one interface each, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<crate::network::InterfaceRef>,
    /// SSH public keys (`authorized_keys` lines without options) the guest gets at its first boot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
    /// What cloud-init runs at the guest's first boot (cloud-config, a script, ...). Readable by
    /// whoever can read the instance: not for secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InstanceError {
    #[error("vcpus must be between 1 and {MAX_VCPUS}")]
    Vcpus,
    #[error("memory_mib must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB}")]
    Memory,
    #[error("claims are not available yet")]
    Claims,
    #[error("at most {MAX_DISKS} distinct disks")]
    Disks,
    #[error(
        "at most {} interfaces, each on a different network",
        crate::network::MAX_INTERFACES
    )]
    Interfaces,
    #[error("interfaces can only change while the instance is stopped")]
    InterfacesWhileRunning,
    #[error(
        "vcpus and memory_mib change only while the instance is stopped: stop it first (`torngat \
         instance stop NAME --wait`, or POST .../instances/{{instance}}:stop), and send this again once \
         that operation is done"
    )]
    ResizeWhileRunning,
    #[error(
        "boot_disk.size_gib must be between 1 and {}",
        crate::storage::MAX_VOLUME_GIB
    )]
    BootDiskSize,
    #[error("the instance's name is too long for its boot disk's (\"<name>-boot\")")]
    BootDiskName,
    #[error("disks can only be added while the instance runs; removing one needs it stopped")]
    DisksWhileRunning,
    #[error("the boot disk cannot be added, removed, change type or image; its size can only grow")]
    BootDiskChange,
    #[error("at most {} ssh_keys", crate::guest::MAX_SSH_KEYS)]
    SshKeys,
    #[error(
        "ssh_keys[{0}] is not an OpenSSH public key (\"ssh-ed25519 AAAA... comment\", no options)"
    )]
    SshKey(usize),
    #[error("user_data is at most {} bytes", crate::guest::MAX_USER_DATA)]
    UserData,
}

impl Instance {
    /// Whether the size may change to `new`'s: only where nothing of the instance can run. It is on no
    /// node, or its node said that it is stopped, of its present generation, and it is wanted so; and no
    /// start of it is asked. A stop that was only asked is not enough.
    pub fn may_resize(&self, new: &InstanceSpec) -> Result<(), InstanceError> {
        let (spec, status) = (&self.spec, &self.status);
        let stopped = spec.power_state == PowerState::Stopped
            && status.phase == InstancePhase::Stopped
            && status.observed_generation >= self.metadata.generation;
        let same = (spec.vcpus, spec.memory_mib) == (new.vcpus, new.memory_mib);
        if same || (!status.start_asked && (status.node.is_none() || stopped)) {
            return Ok(());
        }
        Err(InstanceError::ResizeWhileRunning)
    }
}

/// Suffix of a boot disk's volume name.
const BOOT_SUFFIX: &str = "-boot";

impl InstanceSpec {
    pub fn validate(&self) -> Result<(), InstanceError> {
        if !(1..=MAX_VCPUS).contains(&self.vcpus) {
            return Err(InstanceError::Vcpus);
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(InstanceError::Memory);
        }
        if !self.claims.is_empty() {
            return Err(InstanceError::Claims);
        }
        let disks: BTreeSet<&crate::Name> = self.disks.iter().map(|d| &d.volume).collect();
        if self.disks.len() > MAX_DISKS || disks.len() != self.disks.len() {
            return Err(InstanceError::Disks);
        }
        let nets: BTreeSet<&crate::Name> = self.interfaces.iter().map(|i| &i.network).collect();
        if self.interfaces.len() > crate::network::MAX_INTERFACES
            || nets.len() != self.interfaces.len()
        {
            return Err(InstanceError::Interfaces);
        }
        if let Some(b) = &self.boot_disk
            && !(1..=crate::storage::MAX_VOLUME_GIB).contains(&b.size_gib)
        {
            return Err(InstanceError::BootDiskSize);
        }
        if self.ssh_keys.len() > crate::guest::MAX_SSH_KEYS {
            return Err(InstanceError::SshKeys);
        }
        if let Some(i) = self
            .ssh_keys
            .iter()
            .position(|k| !crate::guest::is_ssh_key(k))
        {
            return Err(InstanceError::SshKey(i));
        }
        if self
            .user_data
            .as_ref()
            .is_some_and(|u| u.len() > crate::guest::MAX_USER_DATA)
        {
            return Err(InstanceError::UserData);
        }
        Ok(())
    }

    /// The volume of the boot disk of the instance `instance`, if it has one.
    pub fn boot_volume(
        &self,
        instance: &crate::Name,
    ) -> Result<Option<crate::Name>, InstanceError> {
        self.boot_disk
            .as_ref()
            .map(|_| {
                crate::Name::new(format!("{instance}{BOOT_SUFFIX}"))
                    .map_err(|_| InstanceError::BootDiskName)
            })
            .transpose()
    }

    /// Every volume the instance uses: its boot disk first.
    pub fn volumes(&self, instance: &crate::Name) -> Result<Vec<crate::Name>, InstanceError> {
        let mut out: Vec<_> = self.boot_volume(instance)?.into_iter().collect();
        out.extend(self.disks.iter().map(|d| d.volume.clone()));
        Ok(out)
    }

    /// Whether an instance may change from `self` to `new`. While it runs disks can only be added;
    /// removing one needs it stopped (or not on a node yet). The boot disk can only grow, and
    /// `keep` can change at any time.
    pub fn validate_update(
        &self,
        status: &InstanceStatus,
        new: &Self,
    ) -> Result<(), InstanceError> {
        new.validate()?;
        let same_type = match (&self.boot_disk, &new.boot_disk) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.volume_type == b.volume_type && a.image == b.image && b.size_gib >= a.size_gib
            }
            _ => false,
        };
        if !same_type {
            return Err(InstanceError::BootDiskChange);
        }
        let removed = self.disks.iter().any(|d| !new.disks.contains(d));
        let stopped = status.node.is_none()
            || (self.power_state == PowerState::Stopped && status.phase == InstancePhase::Stopped);
        if removed && !stopped {
            return Err(InstanceError::DisksWhileRunning);
        }
        if self.interfaces != new.interfaces && !stopped {
            return Err(InstanceError::InterfacesWhileRunning);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum InstancePhase {
    #[default]
    Pending,
    Scheduled,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    /// Shown by the API for an instance with `metadata.delete_time`: its node is to stop it, then
    /// the platform removes it. Never stored: the stored phase stays what the node last reported.
    Deleting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Runtime {
    Qemu,
    CloudHypervisor,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstanceStatus {
    #[serde(default)]
    pub phase: InstancePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<crate::Name>,
    /// The unique id of the node `node` names (#181), server-set: copied from that node's
    /// record when the instance is placed, never taken from a client, cleared with `node`. A reference is
    /// to the node only while its record under that name holds this id: without it, or with
    /// another, the instance is on no node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<uuid::Uuid>,
    /// Diagnostic only; not a contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<Runtime>,
    /// `metadata.generation` last acted on by the platform.
    #[serde(default)]
    pub observed_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What its interfaces got, in the order of `spec.interfaces`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<crate::network::InterfaceStatus>,
    /// Operation to complete when the instance reaches its desired power state: of its create, its
    /// start or its stop. While it is being deleted (`metadata.delete_time`), the delete's, completed
    /// when it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<uuid::Uuid>,
    /// A start was asked and the platform has not answered it yet: `power_state` is `stopped` until it
    /// grants it. Server-set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub start_asked: bool,
    /// Stopped, it keeps its place and its disks on its node and holds none of the node's memory, which
    /// a start takes again if it is free. Server-set, from the node's report that it is stopped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A start that was asked, at rest: left out when there is none, as in the record of an earlier
    /// release.
    #[test]
    fn an_instance_status_start_asked_known_answer() {
        let of = |start_asked| InstanceStatus {
            start_asked,
            ..InstanceStatus::default()
        };
        for (status, text) in [
            (of(false), r#"{"phase":"pending","observed_generation":0}"#),
            (
                of(true),
                r#"{"phase":"pending","observed_generation":0,"start_asked":true}"#,
            ),
        ] {
            let written = serde_json::to_string(&status).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(written, text);
            let read: InstanceStatus =
                serde_json::from_str(text).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(read, status);
        }
    }

    /// An instance that is parked, at rest: left out when it is not, as in the record of an earlier
    /// release.
    #[test]
    fn an_instance_status_parked_known_answer() {
        let of = |parked| InstanceStatus {
            phase: InstancePhase::Stopped,
            parked,
            ..InstanceStatus::default()
        };
        for (status, text) in [
            (of(false), r#"{"phase":"stopped","observed_generation":0}"#),
            (
                of(true),
                r#"{"phase":"stopped","observed_generation":0,"parked":true}"#,
            ),
        ] {
            let written = serde_json::to_string(&status).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(written, text);
            let read: InstanceStatus =
                serde_json::from_str(text).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(read, status);
        }
    }

    /// #181: `node_uid` on the wire, a known answer added: written as a string beside the node,
    /// left out when empty, and a status of an earlier release (without it) still read.
    #[test]
    fn an_instance_status_node_uid_known_answer() {
        let uid: uuid::Uuid = "0193a5b0-7e00-7000-8000-000000000001"
            .parse()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let with = InstanceStatus {
            node_uid: Some(uid),
            node: Some(crate::Name::new("n1").unwrap_or_else(|e| unreachable!("{e}"))),
            ..InstanceStatus::default()
        };
        let v = serde_json::to_value(&with).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(v["node_uid"], "0193a5b0-7e00-7000-8000-000000000001");
        let back: InstanceStatus =
            serde_json::from_value(v).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, with);
        let without =
            serde_json::to_value(InstanceStatus::default()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(without.get("node_uid").is_none(), "{without}");
        let old: InstanceStatus =
            serde_json::from_str("{}").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(old.node_uid, None);
    }

    #[test]
    fn validate_bounds() {
        let ok = InstanceSpec {
            vcpus: 2,
            memory_mib: 2048,
            capabilities: BTreeSet::new(),
            power_state: PowerState::Running,
            claims: vec![],
            boot_disk: None,
            disks: vec![],
            interfaces: vec![],
            ssh_keys: vec![],
            user_data: None,
        };
        assert_eq!(ok.validate(), Ok(()));
        assert_eq!(
            InstanceSpec {
                vcpus: 0,
                ..ok.clone()
            }
            .validate(),
            Err(InstanceError::Vcpus)
        );
        assert_eq!(
            InstanceSpec {
                memory_mib: 1,
                ..ok
            }
            .validate(),
            Err(InstanceError::Memory)
        );
    }

    /// Refused at a create and at a change. One stored with claims by an earlier version can still
    /// be changed, without them.
    #[test]
    fn claims_are_not_available_yet() {
        let without: InstanceSpec = serde_json::from_str(r#"{"vcpus": 1, "memory_mib": 512}"#)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let with = InstanceSpec {
            claims: vec![n("gpu")],
            ..without.clone()
        };
        assert_eq!(with.validate(), Err(InstanceError::Claims));
        let running = InstanceStatus {
            node: Some(n("n1")),
            phase: InstancePhase::Running,
            ..Default::default()
        };
        for (old, new, answer) in [
            (&without, &with, Err(InstanceError::Claims)),
            (&with, &with, Err(InstanceError::Claims)),
            (&with, &without, Ok(())),
        ] {
            assert_eq!(old.validate_update(&running, new), answer);
        }
    }

    fn n(s: &str) -> crate::Name {
        crate::Name::new(s).unwrap_or_else(|e| unreachable!("{e}"))
    }

    #[test]
    fn disks() {
        let boot = BootDisk {
            volume_type: n("fast"),
            size_gib: 10,
            keep: false,
            image: None,
        };
        let spec = InstanceSpec {
            vcpus: 1,
            memory_mib: 512,
            capabilities: BTreeSet::new(),
            power_state: PowerState::Running,
            claims: vec![],
            boot_disk: Some(boot.clone()),
            disks: vec![DiskRef { volume: n("data") }],
            interfaces: vec![],
            ssh_keys: vec![],
            user_data: None,
        };
        assert_eq!(spec.validate(), Ok(()));
        assert_eq!(
            spec.volumes(&n("web")).ok(),
            Some(vec![n("web-boot"), n("data")])
        );
        assert_eq!(
            spec.boot_volume(&n(&"a".repeat(60))),
            Err(InstanceError::BootDiskName)
        );
        let twice = InstanceSpec {
            disks: vec![DiskRef { volume: n("data") }, DiskRef { volume: n("data") }],
            ..spec.clone()
        };
        assert_eq!(twice.validate(), Err(InstanceError::Disks));
        let zero = InstanceSpec {
            boot_disk: Some(BootDisk {
                size_gib: 0,
                ..boot.clone()
            }),
            ..spec.clone()
        };
        assert_eq!(zero.validate(), Err(InstanceError::BootDiskSize));

        // Disks change only while stopped; the boot disk only grows.
        let running = InstanceStatus {
            node: Some(n("n1")),
            phase: InstancePhase::Running,
            ..Default::default()
        };
        let fewer = InstanceSpec {
            disks: vec![],
            ..spec.clone()
        };
        assert_eq!(
            spec.validate_update(&running, &fewer),
            Err(InstanceError::DisksWhileRunning)
        );
        assert_eq!(
            spec.validate_update(&InstanceStatus::default(), &fewer),
            Ok(())
        );
        // Added while running.
        assert_eq!(fewer.validate_update(&running, &spec), Ok(()));
        let stopped_spec = InstanceSpec {
            power_state: PowerState::Stopped,
            ..spec.clone()
        };
        let stopped = InstanceStatus {
            phase: InstancePhase::Stopped,
            ..running.clone()
        };
        assert_eq!(stopped_spec.validate_update(&stopped, &fewer), Ok(()));
        let bigger = InstanceSpec {
            boot_disk: Some(BootDisk {
                size_gib: 20,
                keep: true,
                ..boot.clone()
            }),
            ..spec.clone()
        };
        assert_eq!(spec.validate_update(&running, &bigger), Ok(()));
        assert_eq!(
            bigger.validate_update(&running, &spec),
            Err(InstanceError::BootDiskChange)
        );
        let none = InstanceSpec {
            boot_disk: None,
            ..spec.clone()
        };
        assert_eq!(
            spec.validate_update(&InstanceStatus::default(), &none),
            Err(InstanceError::BootDiskChange)
        );
    }
}
