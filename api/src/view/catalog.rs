//! The catalog: what the platform has for every tenant (images, volume types, provider networks),
//! as a tenant reads it, the same for each.
//!
//! An item is what a tenant chooses by and names it by. All of these objects are the operator's, so
//! what is shown is less than of a tenant's own: nothing of where the item is or comes from, nor
//! labels, which may be the operator's notes. What a tenant could not use now is no item:
//! [`CatalogImage::of`] and its like give none, and the caller treats it as an object that does not
//! exist.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Shown, sealed};
use crate::image::{Image, ImagePhase, ImageSpec, ImageStatus};
use crate::network::{IpPool, PoolScope, ProviderNetwork, ProviderNetworkSpec};
use crate::storage::{DiskLimits, VolumeType, VolumeTypeSpec};
use crate::{Name, ObjectMeta};

shown!(CatalogImage, CatalogVolumeType, CatalogNetwork);

/// Which item it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogMeta {
    pub name: Name,
    /// An item made again under the name of a deleted one is another one.
    pub uid: Uuid,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
}

impl CatalogMeta {
    /// `None`: it is being deleted.
    fn of(m: ObjectMeta) -> Option<Self> {
        let ObjectMeta {
            name,
            scope: _,
            uid,
            cell: _,
            labels: _,
            generation: _,
            etag: _,
            create_time,
            update_time: _,
            delete_time,
        } = m;
        delete_time.is_none().then_some(Self {
            name,
            uid,
            create_time,
        })
    }
}

/// An image of the platform that boot disks can be made from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogImage {
    pub metadata: CatalogMeta,
    pub spec: CatalogImageSpec,
    pub status: CatalogImageStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogImageSpec {
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogImageStatus {
    /// Size of the disk that the image holds: boot disks made from it are at least this big.
    pub size_bytes: u64,
}

impl CatalogImage {
    /// `None`: it is not ready, or is being deleted.
    pub fn of(image: Image) -> Option<Self> {
        let ImageSpec {
            source: _,
            volume_type: _,
            description,
        } = image.spec;
        let ImageStatus {
            phase,
            node: _,
            node_uid: _,
            download_bytes: _,
            format: _,
            size_bytes,
            message: _,
            uploaded: _,
            progress_time: _,
            pending_operation: _,
        } = image.status;
        let metadata = CatalogMeta::of(image.metadata)?;
        (phase == ImagePhase::Ready).then_some(Self {
            metadata,
            spec: CatalogImageSpec { description },
            status: CatalogImageStatus { size_bytes },
        })
    }
}

/// A type that volumes, boot disks and images can be of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogVolumeType {
    pub metadata: CatalogMeta,
    pub spec: CatalogVolumeTypeSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogVolumeTypeSpec {
    #[serde(default)]
    pub description: String,
    /// What each disk of this type may do.
    ///
    /// Shown whole.
    #[serde(default, skip_serializing_if = "DiskLimits::is_empty")]
    pub limits: DiskLimits,
}

impl CatalogVolumeType {
    /// `None`: it is being deleted.
    pub fn of(volume_type: VolumeType) -> Option<Self> {
        let VolumeTypeSpec {
            pools: _,
            description,
            limits,
        } = volume_type.spec;
        Some(Self {
            metadata: CatalogMeta::of(volume_type.metadata)?,
            spec: CatalogVolumeTypeSpec {
                description,
                limits,
            },
        })
    }
}

/// A provider network that networks of projects can name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogNetwork {
    pub metadata: CatalogMeta,
    pub spec: CatalogNetworkSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogNetworkSpec {
    pub pool: CatalogPool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CatalogPool {
    /// Whether its addresses reach outside the platform's networks.
    pub scope: PoolScope,
}

impl CatalogNetwork {
    /// `None`: it is not open to projects, or is being deleted.
    pub fn of(network: ProviderNetwork) -> Option<Self> {
        let ProviderNetworkSpec {
            physnet: _,
            vlan: _,
            pool,
            tenants,
            egress: _,
            dns: _,
        } = network.spec;
        let IpPool {
            scope,
            cidr: _,
            gateway: _,
            first: _,
            last: _,
        } = pool;
        let metadata = CatalogMeta::of(network.metadata)?;
        tenants.then_some(Self {
            metadata,
            spec: CatalogNetworkSpec {
                pool: CatalogPool { scope },
            },
        })
    }
}
