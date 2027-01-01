//! What a tenant reads: per kind of object a tenant has, its organization, folders, projects and
//! identity providers too, a view that lists the fields it shows.
//!
//! The stored objects also say what is the operator's alone (the node, the storage pool, the
//! state of a device). A view is made from the stored object by conversions that name every field
//! of the stored metadata, of the status and of the structures in the status, without a rest
//! pattern: a field added to one of them does not compile until it is either moved into the view
//! or bound to `_`, which hides it. What the views show and hide is also pinned, field by field, in
//! `samples`.
//!
//! Three things are shown whole, and for them only the tests ask for a decision on a new field or
//! variant: a `spec` (a tenant wrote it), the `scope`, and an [`Operation`]. So do they for a new
//! value of a plain enum (a phase, an image's format).
//!
//! What the platform has for every tenant is read as [`catalog`] items.
//!
//! A client reads a view as it reads the stored object: a shown field has the same name, form and
//! rule for being left out.
//!
//! Only a [`Shown`] type may be a tenant route's answer. The views are, and no stored object with
//! a view is one:
//!
//! ```
//! use torngat_api::view::{FolderView, IdentityProviderView, ImageView, InstanceView, NetworkView};
//! use torngat_api::view::{OrganizationView, ProjectView, Shown, VolumeView};
//! fn answer<T: Shown>(_: T) {}
//! fn get(
//!     i: torngat_api::compute::Instance,
//!     v: torngat_api::storage::Volume,
//!     m: torngat_api::image::Image,
//!     n: torngat_api::network::Network,
//!     o: torngat_api::tenancy::Organization,
//!     f: torngat_api::tenancy::Folder,
//!     p: torngat_api::tenancy::Project,
//!     idp: torngat_api::identity::IdentityProvider,
//! ) {
//!     answer(InstanceView::from(i));
//!     answer(VolumeView::from(v));
//!     answer(ImageView::from(m));
//!     answer(NetworkView::from(n));
//!     answer(OrganizationView::from(o));
//!     answer(FolderView::from(f));
//!     answer(ProjectView::from(p));
//!     answer(IdentityProviderView::from(idp));
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::compute::Instance) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::storage::Volume) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::image::Image) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::network::Network) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::tenancy::Organization) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::tenancy::Folder) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::tenancy::Project) {
//!     answer(o);
//! }
//! ```
//!
//! ```compile_fail,E0277
//! fn answer<T: torngat_api::view::Shown>(_: T) {}
//! fn get(o: torngat_api::identity::IdentityProvider) {
//!     answer(o);
//! }
//! ```

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::access::{
    AccessRequest, AccessRequestKind, AccessRequestState, Actor, ApprovedAccess, AskedAccess,
    Eligibility, EndCause, EndedAccess, SupportRole,
};
use crate::compute::{InstancePhase, InstanceSpec, InstanceStatus};
use crate::constraints::Constraints;
use crate::custom_constraint::{CustomConstraintView, TestCustomConstraintResult};
use crate::deny::{DenyRule, NamedUser};
use crate::external::{AccountTrust, AllowedExternal, ExternalAgreement};
use crate::group::{Group, GroupMember};
use crate::iam::{
    AccountRef, Identity, Node, Policy, Role, RoleBinding, RoleName, ServiceAccount,
    ServiceAccountKey,
};
use crate::identity::{
    IdentityProviderSpec, IdentityProviderStatus, SignInProviders, WebClientSecret,
};
use crate::image::{ImageFormat, ImagePhase, ImageSpec, ImageStatus};
use crate::network::{InterfaceStatus, NetworkSpec, NetworkStatus};
use crate::passkey::{PasskeyChallenge, PasskeyEnrolment, ProgramCode, SuperAdminAccount};
use crate::quota::{OrganizationQuotaView, ProjectQuotaView};
use crate::session::{BrowserSession, CreateSessionResponse, SessionInfo};
use crate::storage::{Fill, VolumeOwner, VolumePhase, VolumeSpec, VolumeStatus};
use crate::suspension::{Suspension, SuspensionDeletes, SuspensionLevel};
use crate::tag::{TagBinding, TagKey};
use crate::tenancy::{
    FolderSpec, FolderStatus, OrganizationSpec, OrganizationStatus, ProjectSpec, ProjectStatus,
    TenancyPhase,
};
use crate::troubleshoot::TroubleshootPolicyResult;
use crate::user::{CreateUserResponse, ResetUserPasskeysResponse, User};
use crate::whoami::WhoAmI;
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

pub mod catalog;

// Each type here has a pinned list in `samples`, except the empty answer, which has no field. An
// operation, a role binding, a deny rule and the limits are their own views: none has a field that is
// the operator's.
shown!(
    InstanceView,
    VolumeView,
    ImageView,
    NetworkView,
    OrganizationView,
    FolderView,
    ProjectView,
    Constraints,
    CustomConstraintView,
    TestCustomConstraintResult,
    IdentityProviderView,
    SuspensionView,
    RoleBinding,
    Policy,
    TroubleshootPolicyResult,
    Role,
    DenyRule,
    Eligibility,
    AccessRequestView,
    TagKey,
    TagBinding,
    ExternalAgreement,
    AllowedExternal,
    AccountTrust,
    ServiceAccount,
    ServiceAccountKey,
    User,
    CreateUserResponse,
    ResetUserPasskeysResponse,
    Group,
    GroupMember,
    Operation,
    WhoAmI,
    CreateSessionResponse,
    PasskeyChallenge,
    ProgramCode,
    SignInProviders,
    PasskeyEnrolment,
    SuperAdminAccount,
    OrganizationQuotaView,
    ProjectQuotaView,
    SessionInfo,
    BrowserSession,
    Upload,
    UploadPart,
    Deleted,
    Empty
);

impl<T: Shown> sealed::Sealed for List<T> {}
impl<T: Shown> Shown for List<T> {}

/// One page of a list. It can have fewer items than asked for, or none, and not be the last.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "{T}List"))]
pub struct List<T> {
    pub items: Vec<T>,
    /// Given back as `page_token`, it asks for the next page. Absent on the last one only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
}

/// What has arrived of an image that is uploaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Upload {
    pub parts: Vec<UploadPart>,
    /// The upload is complete and matches its checksum.
    pub uploaded: bool,
}

/// A part of an upload, as it arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UploadPart {
    pub part: u32,
    pub bytes: u64,
}

/// The answer of a delete that also removes what the object leaves behind: `{}` once nothing is
/// left of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Deleted {
    /// The object is deleted, but what it left is not all removed yet: what to do about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<String>,
}

/// A suspension on an organization or a project, with its reason.
///
/// As the customer reads it: without who made it nor the operator's note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SuspensionView {
    pub organization: Name,
    /// Absent when the whole organization is suspended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    /// Absent when the suspension's record cannot be read, as `object_uid`, `reason` and `time`: it
    /// suspends all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_uid: Option<Uuid>,
    pub level: SuspensionLevel,
    pub deletes: SuspensionDeletes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub time: Option<OffsetDateTime>,
    pub enforced: Vec<String>,
    pub not_enforced_yet: Vec<String>,
}

impl From<Suspension> for SuspensionView {
    fn from(f: Suspension) -> Self {
        let Suspension {
            organization,
            project,
            uid,
            object_uid,
            level,
            deletes,
            reason,
            note: _,
            by: _,
            time,
            changes: _,
            etag: _,
            resumed: _,
            enforced,
            not_enforced_yet,
            instances: _,
        } = f;
        Self {
            organization,
            project,
            uid,
            object_uid,
            level,
            deletes,
            reason,
            time,
            enforced,
            not_enforced_yet,
        }
    }
}

/// Who asked, approved or ended a request for access, as the customer reads it.
///
/// Of the platform's operator only that it was them, as a role binding says who made it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActorView {
    /// A person of the organization, or of another one that has a role in it.
    User(Identity),
    /// The organization's own, of which there is one.
    SuperAdmin {},
    ServiceAccount(AccountRef),
    /// The platform itself.
    Platform {},
}

impl From<Actor> for ActorView {
    fn from(who: Actor) -> Self {
        match who {
            Actor::User(who) => Self::User(who),
            Actor::SuperAdmin {} => Self::SuperAdmin {},
            Actor::ServiceAccount(account) => Self::ServiceAccount(account),
            Actor::AdminKey {
                label: _,
                fingerprint: _,
            } => Self::Platform {},
        }
    }
}

/// The text beside `who`, which has the label of an administrator's key.
fn shown_by(by: String, who: &ActorView) -> String {
    match who {
        ActorView::Platform {} => "platform".to_owned(),
        ActorView::User(_) | ActorView::SuperAdmin {} | ActorView::ServiceAccount(_) => by,
    }
}

/// What was approved of a request for access: as asked or less.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApprovedAccessView {
    /// Who approved it, as a role binding says who gave the role.
    pub by: String,
    pub who: ActorView,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// Of the owner that was asked, if any.
    pub role: RoleName,
    pub node: Node,
    pub node_uid: Uuid,
    pub seconds: u32,
    /// When the role ends.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
    /// The id of the role binding that the approval made.
    pub binding: Uuid,
}

impl From<ApprovedAccess> for ApprovedAccessView {
    fn from(a: ApprovedAccess) -> Self {
        let ApprovedAccess {
            by,
            who,
            time,
            role,
            node,
            node_uid,
            seconds,
            until,
            binding,
        } = a;
        let who = who.into();
        Self {
            by: shown_by(by, &who),
            who,
            time,
            role,
            node,
            node_uid,
            seconds,
            until,
            binding,
        }
    }
}

/// How a request for access ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndedAccessView {
    pub cause: EndCause,
    /// Who did it; absent when it came with the time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The same; there when `by` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub who: Option<ActorView>,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

impl From<EndedAccess> for EndedAccessView {
    fn from(e: EndedAccess) -> Self {
        let EndedAccess {
            cause,
            by,
            who,
            time,
        } = e;
        let who = who.map(ActorView::from);
        // One without the other is not stored, and says nothing.
        let by = by.zip(who.as_ref()).map(|(by, who)| shown_by(by, who));
        Self {
            cause,
            by,
            who,
            time,
        }
    }
}

/// A request for a role for a time, with what became of it.
///
/// Of one that cannot be read, only its id and its state are there. As the customer reads it: of the
/// platform's operator only that it was them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AccessRequestView {
    /// The request's id, in paths too. Never used again.
    pub uid: String,
    pub etag: Etag,
    /// Computed when it is read, never stored.
    pub state: AccessRequestState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AccessRequestKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asker: Option<ActorView>,
    /// The eligibility that a member asked by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligibility: Option<Uuid>,
    /// Why, in the words of who asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What who asked refers to, a ticket's number for example.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<AskedAccess>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub request_time: Option<OffsetDateTime>,
    /// Without an answer by then, it is over.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub answer_by: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<ApprovedAccessView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<EndedAccessView>,
    /// The organization's own local users among who asked, who approved and who ended it, as they are now.
    /// Of one of another organization nothing is said, and one whose record cannot be read is left out.
    /// Absent: there is none, or it could not be told.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_users: Vec<NamedUser>,
    /// What to know before approving it, for people. Only of a pending request of the platform's support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

/// What whoever approves `editor` for the platform's support is told before.
pub const SUPPORT_EDITOR_NOTICE: &str = "editor lets the platform's support delete instances, volumes, \
     images and networks there, open the consoles of instances and read what they print, and upload \
     images. It also creates and changes instances, images, volumes, networks, folders and projects, which \
     stay after the end: look at these afterwards. And it reads all that viewer reads, the user_data of \
     instances with the secrets in it too. Approve it as viewer if reading is enough";
/// The same of `viewer`.
pub const SUPPORT_VIEWER_NOTICE: &str = "viewer lets the platform's support read all that is there, the \
     user_data of instances with the secrets in it too";

impl From<AccessRequest> for AccessRequestView {
    fn from(r: AccessRequest) -> Self {
        let AccessRequest {
            uid,
            etag,
            state,
            kind,
            asker,
            eligibility,
            reason,
            reference,
            asked,
            request_time,
            answer_by,
            approved,
            ended,
            local_users,
        } = r;
        let is_told =
            state == AccessRequestState::Pending && kind == Some(AccessRequestKind::Support);
        let notice = asked.as_ref().filter(|_| is_told).map(|a| {
            if a.role.as_str() == SupportRole::Viewer.as_str() {
                SUPPORT_VIEWER_NOTICE
            } else {
                SUPPORT_EDITOR_NOTICE
            }
        });
        Self {
            notice: notice.map(str::to_owned),
            uid,
            etag,
            state,
            kind,
            asker: asker.map(Into::into),
            eligibility,
            reason,
            reference,
            asked,
            request_time,
            answer_by,
            approved: approved.map(Into::into),
            ended: ended.map(Into::into),
            local_users,
        }
    }
}

/// The answer of a call that has nothing to say: `{}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
/// The operator writes an organization's description and labels at the create; the organization's
/// administrators can read and change them.
pub type OrganizationView = View<OrganizationSpec, OrganizationStatusView>;
pub type FolderView = View<FolderSpec, FolderStatusView>;
pub type ProjectView = View<ProjectSpec, ProjectStatusView>;
pub type IdentityProviderView = View<IdentityProviderSpec, IdentityProviderStatusView>;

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

/// An object's metadata. The server sets all of it but the labels.
///
/// [`ObjectMeta`] without the cell, which is how the platform is divided.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ViewMeta {
    pub name: Name,
    pub scope: Scope,
    #[serde(default = "Uuid::nil")]
    pub uid: Uuid,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Incremented on every change to `spec`.
    #[serde(default)]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    /// Present while a delete is in progress.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InstanceStatusView {
    #[serde(default)]
    pub phase: InstancePhase,
    /// `metadata.generation` last acted on by the platform.
    #[serde(default)]
    pub observed_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What its interfaces got, in the order of `spec.interfaces`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<InterfaceStatusView>,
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
            start_asked: _,
            parked: _,
        } = s;
        Self {
            phase,
            observed_generation,
            message,
            interfaces: interfaces.into_iter().map(Into::into).collect(),
            pending_operation,
        }
    }
}

/// What an interface got.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InterfaceStatusView {
    pub network: Name,
    /// The network's uid: a network made again with the same name is another one.
    pub network_uid: Uuid,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<Ipv4Addr>,
}

impl From<InterfaceStatus> for InterfaceStatusView {
    fn from(i: InterfaceStatus) -> Self {
        let InterfaceStatus {
            network,
            network_uid,
            mac,
            ip,
        } = i;
        Self {
            network,
            network_uid,
            mac,
            ip,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VolumeStatusView {
    #[serde(default)]
    pub phase: VolumePhase,
    /// Size that the instance sees. Smaller than the spec until a resize is done.
    #[serde(default)]
    pub size_bytes: u64,
    /// uid of the one instance that uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_to: Option<Uuid>,
    /// What the platform made it for, if it made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<VolumeOwnerView>,
    /// The image it is filled from at its first use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fill: Option<FillView>,
    /// It was filled: its instance may start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// While it is being deleted, the operation that is done once it is removed. Absent where the
    /// platform deletes it by itself, until a delete is asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<Uuid>,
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
            epoch: _,
            grants: _,
            held: _,
            open: _,
            owner,
            fill,
            filled,
            message,
            pending_operation,
        } = s;
        Self {
            phase,
            size_bytes,
            attached_to,
            owner: owner.map(Into::into),
            fill: fill.map(Into::into),
            filled,
            message,
            pending_operation,
        }
    }
}

/// What a volume was made for, by the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum VolumeOwnerView {
    /// An instance's boot disk.
    Instance {
        /// The instance's uid.
        instance: Uuid,
        /// Deleted when the instance is (unless `boot_disk.keep`).
        delete_with_it: bool,
    },
    /// Holds an image, or is where it is downloaded.
    Image {
        /// The image's uid.
        image: Uuid,
    },
}

impl From<VolumeOwner> for VolumeOwnerView {
    fn from(o: VolumeOwner) -> Self {
        match o {
            VolumeOwner::Instance {
                instance,
                delete_with_it,
            } => Self::Instance {
                instance,
                delete_with_it,
            },
            VolumeOwner::Image { image } => Self::Image { image },
        }
    }
}

/// The image that a volume is filled from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ImageStatusView {
    #[serde(default)]
    pub phase: ImagePhase,
    /// Size of the file to download, as the server of its URL told it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<ImageFormat>,
    /// Size of the disk that the image holds: boot disks made from it are at least this big.
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Its upload is complete and matches its checksum (for an image without a URL).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uploaded: bool,
    /// When the import last moved on.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub progress_time: Option<OffsetDateTime>,
    /// The operation of its create, until the image is ready or failed. While it is being deleted,
    /// the operation that is done once it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<Uuid>,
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
            pending_operation,
        } = s;
        Self {
            phase,
            download_bytes,
            format,
            size_bytes,
            message,
            uploaded,
            progress_time,
            pending_operation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationStatusView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<TenancyPhase>,
}

impl From<OrganizationStatus> for OrganizationStatusView {
    fn from(s: OrganizationStatus) -> Self {
        let OrganizationStatus { phase } = s;
        Self { phase }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FolderStatusView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<TenancyPhase>,
    /// The folders above it, nearest first; empty when it is directly under the organization. Only
    /// in the answer to a get.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestors: Option<Vec<Name>>,
}

impl From<FolderStatus> for FolderStatusView {
    fn from(s: FolderStatus) -> Self {
        let FolderStatus { phase, ancestors } = s;
        Self { phase, ancestors }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectStatusView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<TenancyPhase>,
    /// The folders above it, nearest first; empty when it is directly under the organization. Only
    /// in the answer to a get.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestors: Option<Vec<Name>>,
}

impl From<ProjectStatus> for ProjectStatusView {
    fn from(s: ProjectStatus) -> Self {
        let ProjectStatus { phase, ancestors } = s;
        Self { phase, ancestors }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IdentityProviderStatusView {
    /// Goes up by one each time the keys held of the provider are thrown away.
    #[serde(default)]
    pub keys_generation: u64,
    /// When it last went up.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub keys_time: Option<OffsetDateTime>,
    /// Whether the secret of the client `web_client_id` was given, never the secret. Of an
    /// organization's provider alone. Not there: none was given. The answer to a change can lack it
    /// too, when it could not be read after the change was made: read the provider then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_client_secret: Option<WebClientSecret>,
    /// When it was. Not there as `web_client_secret` is not, nor of one that cannot be read.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub web_client_secret_set_time: Option<OffsetDateTime>,
}

/// Without what is stored apart: the secret of the web client.
impl From<IdentityProviderStatus> for IdentityProviderStatusView {
    fn from(s: IdentityProviderStatus) -> Self {
        let IdentityProviderStatus {
            keys_generation,
            keys_time,
        } = s;
        Self {
            keys_generation,
            keys_time,
            web_client_secret: None,
            web_client_secret_set_time: None,
        }
    }
}

#[cfg(test)]
mod tests;
