//! What a tenant reads: per tenant kind, a view that lists the fields it shows.
//!
//! The stored objects also say what is the operator's alone (the node, the storage pool, the
//! state of a device). A view is made from the stored object, and its status is made by a
//! conversion that names every field of the stored one, without a rest pattern: a field added to
//! a stored status does not compile until it is either moved into the view or bound to `_`, which
//! hides it. What a view shows and hides is also pinned, field by field, in `samples`, so that
//! showing one more is a change of that list.
//!
//! A `spec` is shown whole: a tenant wrote it. A client reads a view as it reads the stored
//! object: a shown field has the same name, form and rule for being left out.
//!
//! Only a [`Shown`] type may be a tenant route's answer; no stored object with a view is one:
//!
//! ```
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(i: torngat_api::compute::Instance) {
//!     answer(torngat_api::view::InstanceView::from(i));
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(i: torngat_api::compute::Instance) {
//!     answer(i);
//! }
//! ```

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::{InstancePhase, InstanceSpec, InstanceStatus};
use crate::image::{ImageFormat, ImagePhase, ImageSpec, ImageStatus};
use crate::network::{InterfaceStatus, NetworkSpec, NetworkStatus};
use crate::storage::{Fill, VolumeOwner, VolumePhase, VolumeSpec, VolumeStatus};
use crate::{Etag, Name, Object, ObjectMeta, Operation, Scope};

#[cfg(any(test, feature = "test-util"))]
pub mod samples;

mod sealed {
    pub trait Sealed {}
}

/// An answer a tenant may read. Sealed: only this crate says which types are.
pub trait Shown: Serialize + sealed::Sealed {}

macro_rules! shown {
    ($($t:ty),+) => {
        $(
            impl sealed::Sealed for $t {}
            impl Shown for $t {}
        )+
    };
}

// An operation is its own view: it has no field that is the operator's.
shown!(
    InstanceView,
    VolumeView,
    ImageView,
    NetworkView,
    Operation,
    Empty
);

impl<T: Shown> sealed::Sealed for List<T> {}
impl<T: Shown> Shown for List<T> {}

/// One page of a list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct List<T> {
    pub items: Vec<T>,
    /// Given back as `page_token`, it asks for the next page. Absent on the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}

/// The answer of a call that has nothing to say: `{}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Empty {}

/// An object as a tenant reads it. Only the views named below are [`Shown`], not every `St`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct View<S, St> {
    pub metadata: ViewMeta,
    pub spec: S,
    pub status: St,
}

pub type InstanceView = View<InstanceSpec, InstanceStatusView>;
pub type VolumeView = View<VolumeSpec, VolumeStatusView>;
pub type ImageView = View<ImageSpec, ImageStatusView>;
pub type NetworkView = View<NetworkSpec, NetworkStatusView>;

impl<S, St, V: From<St>> From<Object<S, St>> for View<S, V> {
    fn from(o: Object<S, St>) -> Self {
        let Object {
            metadata,
            spec,
            status,
        } = o;
        Self {
            metadata: metadata.into(),
            spec,
            status: status.into(),
        }
    }
}

/// [`ObjectMeta`] without the cell, which is how the platform is divided.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewMeta {
    pub name: Name,
    pub scope: Scope,
    pub uid: Uuid,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Incremented on every change to `spec`.
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    /// Present while a delete is in progress.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub delete_time: Option<OffsetDateTime>,
}

impl From<ObjectMeta> for ViewMeta {
    fn from(m: ObjectMeta) -> Self {
        let ObjectMeta {
            name,
            scope,
            uid,
            cell: _,
            labels,
            generation,
            etag,
            create_time,
            update_time,
            delete_time,
        } = m;
        Self {
            name,
            scope,
            uid,
            labels,
            generation,
            etag,
            create_time,
            update_time,
            delete_time,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstanceStatusView {
    pub phase: InstancePhase,
    /// `metadata.generation` last acted on by the platform.
    pub observed_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What its interfaces got, in the order of `spec.interfaces`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<InterfaceStatus>,
    /// The operation that is done once the instance first reaches its desired power state or,
    /// while it is being deleted, once it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<Uuid>,
}

impl From<InstanceStatus> for InstanceStatusView {
    fn from(s: InstanceStatus) -> Self {
        let InstanceStatus {
            phase,
            node: _,
            node_uid: _,
            runtime: _,
            observed_generation,
            message,
            interfaces,
            pending_operation,
        } = s;
        Self {
            phase,
            observed_generation,
            message,
            interfaces,
            pending_operation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeStatusView {
    pub phase: VolumePhase,
    /// Size that the instance sees. Smaller than the spec until a resize is done.
    pub size_bytes: u64,
    /// uid of the one instance that uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_to: Option<Uuid>,
    /// What the platform made it for, if it made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<VolumeOwner>,
    /// The image it is filled from at its first use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<FillView>,
    /// It was filled: its instance may start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl From<VolumeStatus> for VolumeStatusView {
    fn from(s: VolumeStatus) -> Self {
        let VolumeStatus {
            phase,
            pool: _,
            granted_bytes: _,
            size_bytes,
            formatted: _,
            format_started: _,
            attached_to,
            open: _,
            owner,
            fill,
            filled,
            message,
        } = s;
        Self {
            phase,
            size_bytes,
            attached_to,
            // Named one by one: a new kind of owner is shown once it is added here.
            owner: owner.map(|o| match o {
                VolumeOwner::Instance {
                    instance: _,
                    delete_with_it: _,
                }
                | VolumeOwner::Image { image: _ } => o,
            }),
            fill: fill.map(Into::into),
            filled,
            message,
        }
    }
}

/// The image that a volume is filled from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillView {
    /// The image's uid.
    pub image: Uuid,
}

impl From<Fill> for FillView {
    fn from(f: Fill) -> Self {
        let Fill {
            image,
            volume: _,
            size_bytes: _,
        } = f;
        Self { image }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageStatusView {
    pub phase: ImagePhase,
    /// Size of the file to download, from the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<ImageFormat>,
    /// Size of the disk that the image holds: boot disks made from it are at least this big.
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Its upload is complete and matches its checksum (for an image without a URL).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uploaded: bool,
    /// When the import last moved on.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub progress_time: Option<OffsetDateTime>,
}

impl From<ImageStatus> for ImageStatusView {
    fn from(s: ImageStatus) -> Self {
        let ImageStatus {
            phase,
            node: _,
            node_uid: _,
            download_bytes,
            format,
            size_bytes,
            message,
            uploaded,
            progress_time,
        } = s;
        Self {
            phase,
            download_bytes,
            format,
            size_bytes,
            message,
            uploaded,
            progress_time,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStatusView {
    /// Addresses given out, to an instance's uid. Of a private network only: a provider network's
    /// are not in the status of the projects' networks on it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allocations: BTreeMap<Ipv4Addr, Uuid>,
}

impl From<NetworkStatus> for NetworkStatusView {
    fn from(s: NetworkStatus) -> Self {
        let NetworkStatus {
            allocations,
            // Nothing writes one on a project's network.
            message: _,
        } = s;
        Self { allocations }
    }
}

#[cfg(test)]
mod tests;
