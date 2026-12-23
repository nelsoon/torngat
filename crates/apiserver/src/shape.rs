//! What a handler takes and answers, read from its type.
//!
//! [`crate::routes`] takes a handler only if every type in it is known here ([`Typed`]), and keeps
//! their names in the table ([`crate::routes::Call::shape`]). A type is known once it is a [`Wire`]:
//! free JSON is not, so a handler that takes or answers it does not compile into the table.
//!
//! ```
//! # use axum::{Json, extract::rejection::JsonRejection};
//! # use torngat_api::{settings::TpmSettings, version::VersionInfo};
//! async fn known(_: Result<Json<TpmSettings>, JsonRejection>) -> Json<VersionInfo> {
//!     unimplemented!()
//! }
//! torngat_apiserver::routes::shape_of(&known);
//! ```
//!
//! ```compile_fail,E0277
//! # use axum::{Json, extract::rejection::JsonRejection};
//! # use torngat_api::{settings::TpmSettings, version::VersionInfo};
//! async fn free_answer(_: Result<Json<TpmSettings>, JsonRejection>) -> Json<serde_json::Value> {
//!     unimplemented!()
//! }
//! torngat_apiserver::routes::shape_of(&free_answer);
//! ```
//!
//! ```compile_fail,E0277
//! # use axum::{Json, extract::rejection::JsonRejection};
//! # use torngat_api::{settings::TpmSettings, version::VersionInfo};
//! async fn free_body(_: Result<Json<serde_json::Value>, JsonRejection>) -> Json<VersionInfo> {
//!     unimplemented!()
//! }
//! torngat_apiserver::routes::shape_of(&free_body);
//! ```

use std::any::type_name;

use axum::Json;
use axum::body::Body;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Extension, Path, Query, State};
use torngat_api::view::{Deleted, Empty, List, Upload, UploadPart};
use torngat_api::{
    admin, identity, image, join, network, node, placement, registration, settings, storage,
    tenancy, version,
};

use crate::answer::{Answer, Answered};
use crate::crud::{Input, Update};
use crate::{console, handlers, identity_providers, images, networks, platform};

/// The media type of a body or an answer that is not JSON.
pub(crate) const BYTES: &str = "application/octet-stream";

/// What a call takes and answers: the types by their full names in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub query: Option<&'static str>,
    /// `application/octet-stream` for a body that is not JSON.
    pub body: Option<&'static str>,
    /// `application/octet-stream` for an answer that is not JSON.
    pub answer: &'static str,
    pub form: Form,
}

/// How a successful answer is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Json,
    Bytes,
    /// `101`: the connection becomes a WebSocket.
    Upgrade,
}

/// A type of the API whose fields are known. Given here by name, never to a type that may hold
/// anything (`serde_json::Value`).
pub trait Wire {}

/// What a handler extracts from a request.
pub trait Extracted {
    /// Writes in `shape` what its caller sends for it, if anything but the path.
    fn note(_shape: &mut Shape) {}
}

impl<S> Extracted for State<S> {}
impl<P> Extracted for Path<P> {}
impl<E> Extracted for Extension<E> {}
/// The answer's form says it ([`Form::Upgrade`]).
impl Extracted for Result<WebSocketUpgrade, WebSocketUpgradeRejection> {}

impl<Q: Wire> Extracted for Result<Query<Q>, QueryRejection> {
    fn note(shape: &mut Shape) {
        shape.query = Some(type_name::<Q>());
    }
}

impl<B: Wire> Extracted for Result<Json<B>, JsonRejection> {
    fn note(shape: &mut Shape) {
        shape.body = Some(type_name::<B>());
    }
}

impl Extracted for Body {
    fn note(shape: &mut Shape) {
        shape.body = Some(BYTES);
    }
}

/// A handler whose types are known. `T` is what axum's `Handler` takes for the same function: what
/// it extracts.
pub trait Typed<T> {
    const ANSWER: Answer;

    fn shape() -> Shape;
}

/// The shape of a handler that takes nothing and answers `A`.
fn answers<A: Answered>() -> Shape {
    Shape {
        query: None,
        body: None,
        answer: A::holds(),
        form: A::FORM,
    }
}

/// Without an extractor.
impl<F, Fut> Typed<((),)> for F
where
    F: FnOnce() -> Fut,
    Fut: Future<Output: Answered>,
{
    const ANSWER: Answer = Fut::Output::ANSWER;

    fn shape() -> Shape {
        answers::<Fut::Output>()
    }
}

macro_rules! typed {
    ($($t:ident)+) => {
        impl<F, Fut, M, $($t: Extracted),+> Typed<(M, $($t,)+)> for F
        where
            F: FnOnce($($t),+) -> Fut,
            Fut: Future<Output: Answered>,
        {
            const ANSWER: Answer = Fut::Output::ANSWER;

            fn shape() -> Shape {
                let mut shape = answers::<Fut::Output>();
                $($t::note(&mut shape);)+
                shape
            }
        }
    };
}

typed!(A);
typed!(A B);
typed!(A B C);
typed!(A B C D);
typed!(A B C D E);
typed!(A B C D E G);

macro_rules! wire {
    ($($t:ty),+ $(,)?) => { $(impl Wire for $t {})+ };
}

impl<T: Wire> Wire for List<T> {}
impl<S: Wire> Wire for Input<S> {}
impl<S: Wire> Wire for Update<S> {}

// The queries.
wire!(
    admin::RemoveAdminKey,
    console::OutputQuery,
    console::SessionQuery,
    handlers::CreateQuery,
    handlers::DeleteQuery,
    handlers::ListQuery,
    identity_providers::CreateIdentityProviderQuery,
    images::CreateImageQuery,
    networks::CreateNetworkQuery,
    platform::host_networks::CreateHostNetworkQuery,
    platform::organizations::CreateOrganizationQuery,
    platform::placement::PlacementQuery,
    platform::pools::CreatePoolQuery,
    platform::provider_networks::CreateProviderNetworkQuery,
    platform::registrations::CreateQuery,
    platform::removals::RemovalsQuery,
    platform::volume_types::CreateTypeQuery,
    crate::storage::CreateVolumeQuery,
    crate::tenancy::CreateProjectQuery,
    crate::tenancy::delete::DeleteTenancyQuery,
);

// The bodies, some of them answers too.
wire!(
    admin::AdminKeyEntry,
    handlers::InstanceInput,
    handlers::InstanceUpdate,
    identity::IdentityProviderSpec,
    image::ImageSpec,
    join::CreateJoinTokenRequest,
    join::CreateRenewalTokenRequest,
    network::HostNetworkSpec,
    network::NetworkSpec,
    network::ProviderNetworkSpec,
    node::ForceRemoveRole,
    node::ForgetMember,
    node::WithdrawForce,
    platform::nodes::NodeUpdateBody,
    registration::CreateNodeRegistrationRequest,
    settings::BootSettings,
    settings::ImageSettings,
    settings::LevelHold,
    settings::NewNodesSettings,
    settings::NodeStreamsSettings,
    settings::NodeWritesChange,
    settings::TpmSettings,
    storage::StoragePoolSpec,
    storage::VolumeSpec,
    storage::VolumeTypeSpec,
    tenancy::OrganizationSpec,
    tenancy::ProjectSpec,
);

// The answers. A tenant's is `Show`, whose types `torngat_api` names (`Shown`).
wire!(
    admin::AdminKeyList,
    Deleted,
    Empty,
    image::Image,
    join::JoinTokenInfo,
    join::RenewalTokenInfo,
    network::HostNetwork,
    network::ProviderNetwork,
    node::MemberList,
    node::MemberStatus,
    node::Node,
    node::RoleRemoval,
    node::RoleRemovalList,
    placement::PlacedImage,
    placement::PlacedInstance,
    placement::PlacedVolume,
    registration::NodeRegistrationInfo,
    settings::LevelSettings,
    settings::NodeWritesSettings,
    storage::StoragePool,
    storage::VolumeType,
    tenancy::Organization,
    Upload,
    UploadPart,
    version::VersionInfo,
);
