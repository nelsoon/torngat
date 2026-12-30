//! What a handler takes and answers, read from its type.
//!
//! [`crate::routes`] takes a handler only if every type in it is known here ([`Typed`]), and keeps
//! their names in the table ([`crate::routes::Call::shape`]). A type is known once it is a [`Wire`]:
//! free JSON is not, so a handler that takes or answers it does not compile into the table. A change
//! ([`crate::merge::Update`]) names the type of its spec and keeps the spec as it was sent, until it
//! is merged into the stored one and read by that type (`a_change_alone_holds_free_json`).
//!
//! ```
//! # use axum::{Json, extract::rejection::JsonRejection};
//! # use torngat_api::settings::TpmSettings;
//! async fn known(_: Result<Json<TpmSettings>, JsonRejection>) -> Json<TpmSettings> {
//!     Json(TpmSettings { required: true })
//! }
//! torngat_apiserver::routes::shape_of(&known);
//! ```
//!
//! ```compile_fail,E0277
//! # use axum::{Json, extract::rejection::JsonRejection};
//! # use torngat_api::settings::TpmSettings;
//! async fn free_answer(_: Result<Json<TpmSettings>, JsonRejection>) -> Json<serde_json::Value> {
//!     Json(serde_json::json!({}))
//! }
//! torngat_apiserver::routes::shape_of(&free_answer);
//! ```
//!
//! ```compile_fail,E0277
//! # use axum::{Json, extract::rejection::JsonRejection};
//! # use torngat_api::settings::TpmSettings;
//! async fn free_body(_: Result<Json<serde_json::Value>, JsonRejection>) -> Json<TpmSettings> {
//!     Json(TpmSettings { required: true })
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
use serde::de::DeserializeOwned;
use torngat_api::view::{Deleted, Empty, List, Upload, UploadPart};
use torngat_api::{
    access, admin, compute, constraints, custom_constraint, deny, iam, identity, image, join,
    network, node, placement, registration, session, settings, storage, suspension, tag, tenancy,
    version,
};

use crate::answer::{Answer, Answered};
use crate::handlers::OrEmpty;
use crate::merge::{Flat, Input, Only, Tagged, Update};
use crate::query::Takes;
use crate::{
    console, custom_constraints, custom_roles, handlers, identity_providers, images, networks,
    platform, role_bindings, service_accounts,
};

/// The media type of a body or an answer that is not JSON.
pub(crate) const BYTES: &str = "application/octet-stream";
const JSON: &str = "application/json";
/// The media type of a change (RFC 7396). It is taken as `application/json` too.
pub(crate) const MERGE_PATCH: &str = "application/merge-patch+json";

/// What a call takes and answers: the types by their full names in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub query: Option<&'static str>,
    /// `application/octet-stream` for a body that is not JSON.
    pub body: Option<&'static str>,
    /// The body's media type.
    pub media: Option<&'static str>,
    /// A body that is left out is one with nothing in it.
    pub may_be_empty: bool,
    /// `application/octet-stream` for an answer that is not JSON.
    pub answer: &'static str,
    pub form: Form,
    #[cfg(feature = "describe")]
    pub schemas: crate::describe::Schemas,
}

/// How a successful answer is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Json,
    Bytes,
    /// `101`: the connection becomes a WebSocket.
    Upgrade,
}

/// Has a schema, in a build that describes the API; any type in another.
#[cfg(feature = "describe")]
pub trait Described: schemars::JsonSchema {}
#[cfg(feature = "describe")]
impl<T: schemars::JsonSchema> Described for T {}
#[cfg(not(feature = "describe"))]
pub trait Described {}
#[cfg(not(feature = "describe"))]
impl<T> Described for T {}

/// A type of the API whose fields are known. Given here by name, never to a type that may hold
/// anything (`serde_json::Value`), but for a change, which names the type it is read by. The
/// compiler sees the name only, not what is in the type: `a_change_alone_holds_free_json` looks.
pub trait Wire: Described {
    /// The media type it is sent as.
    const MEDIA: &'static str = JSON;

    /// The type's full name; of what only reads another type in a stricter way, that type's.
    fn name() -> &'static str {
        type_name::<Self>()
    }
}

/// What a handler extracts from a request.
pub trait Extracted: Takes {
    /// Writes in `shape` what its caller sends for it, if anything but the path.
    fn note(_shape: &mut Shape) {}
}

impl<S> Extracted for State<S> {}
impl<P> Extracted for Path<P> {}
impl<E> Extracted for Extension<E> {}
impl<E> Extracted for Option<Extension<E>> {}
/// The answer's form says it ([`Form::Upgrade`]).
impl Extracted for Result<WebSocketUpgrade, WebSocketUpgradeRejection> {}

impl<Q: Wire + DeserializeOwned> Extracted for Result<Query<Q>, QueryRejection> {
    fn note(shape: &mut Shape) {
        shape.query = Some(Q::name());
        #[cfg(feature = "describe")]
        {
            shape.schemas.query = Some(|g| Q::json_schema(g));
        }
    }
}

impl<B: Wire> Extracted for Result<Json<B>, JsonRejection> {
    fn note(shape: &mut Shape) {
        shape.body = Some(B::name());
        shape.media = Some(B::MEDIA);
        #[cfg(feature = "describe")]
        {
            shape.schemas.body = Some(|g| g.subschema_for::<B>());
        }
    }
}

impl<B: Wire> Extracted for OrEmpty<B> {
    fn note(shape: &mut Shape) {
        <Result<Json<B>, JsonRejection>>::note(shape);
        shape.may_be_empty = true;
    }
}

impl Extracted for Body {
    fn note(shape: &mut Shape) {
        shape.body = Some(BYTES);
        shape.media = Some(BYTES);
    }
}

/// A handler whose types are known. `T` is what axum's `Handler` takes for the same function: what
/// it extracts.
pub trait Typed<T> {
    const ANSWER: Answer;

    fn shape() -> Shape;

    /// The parameters of the query that it reads: of the first of its parts that reads one.
    fn query() -> &'static [&'static str] {
        &[]
    }

    /// Whether the type that it reads its query as refuses every other parameter itself.
    fn refuses_others() -> bool {
        false
    }
}

/// The shape of a handler that takes nothing and answers `A`.
fn answers<A: Answered>() -> Shape {
    Shape {
        query: None,
        body: None,
        media: None,
        may_be_empty: false,
        answer: A::holds(),
        form: A::FORM,
        #[cfg(feature = "describe")]
        schemas: crate::describe::Schemas {
            answer: A::SCHEMA,
            status: A::STATUS,
            ..Default::default()
        },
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

            fn query() -> &'static [&'static str] {
                let each = [$($t::parameters()),+];
                each.into_iter().find(|names| !names.is_empty()).unwrap_or_default()
            }

            fn refuses_others() -> bool {
                [$($t::refuses_others()),+].contains(&true)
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
impl<T: Wire> Wire for Only<T> {
    fn name() -> &'static str {
        T::name()
    }
}
impl<T: Wire> Wire for Tagged<T> {
    fn name() -> &'static str {
        T::name()
    }
}
/// What may be changed: the rest is compared with the object as it is read.
impl<U: Wire, V: Described> Wire for Flat<U, V> {
    fn name() -> &'static str {
        U::name()
    }
}
impl<S: Wire> Wire for Input<S> {}
impl<S: Wire> Wire for Update<S> {
    const MEDIA: &'static str = MERGE_PATCH;
}

// The queries.
wire!(
    admin::RemoveAdminKey,
    console::OutputQuery,
    console::SessionQuery,
    custom_constraints::CreateCustomConstraintQuery,
    crate::auth::passkey::AccountQuery,
    crate::auth::passkey::ChallengeQuery,
    custom_roles::CreateRoleQuery,
    custom_roles::RolesQuery,
    crate::deny_rules::CreateDenyRuleQuery,
    handlers::CreateQuery,
    handlers::DeleteQuery,
    handlers::ListQuery,
    identity_providers::CreateIdentityProviderQuery,
    images::CreateImageQuery,
    images::CreatePlatformImageQuery,
    networks::CreateNetworkQuery,
    platform::suspensions::SuspensionsQuery,
    platform::host_networks::CreateHostNetworkQuery,
    platform::organizations::CreateOrganizationQuery,
    platform::placement::PlacementQuery,
    platform::pools::CreatePoolQuery,
    platform::provider_networks::CreateProviderNetworkQuery,
    platform::quotas::QuotaQuery,
    platform::registrations::CreateQuery,
    platform::removals::RemovalsQuery,
    platform::volume_types::CreateTypeQuery,
    role_bindings::BindingsQuery,
    service_accounts::CreateServiceAccountQuery,
    crate::storage::CreateVolumeQuery,
    crate::tag_bindings::DeleteTagsQuery,
    crate::tenancy::CreateProjectQuery,
    crate::tenancy::ListInQuery,
    crate::tenancy::folders::CreateFolderQuery,
    crate::tenancy::delete::DeleteTenancyQuery,
    crate::groups::CreateGroupQuery,
    crate::users::CreateUserQuery,
);

// The bodies, some of them answers too.
wire!(
    admin::AdminKeyEntry,
    compute::InstanceSpec,
    constraints::PutConstraintsRequest,
    custom_constraint::CreateCustomConstraintRequest,
    custom_constraint::TestCustomConstraintRequest,
    custom_constraint::UpdateCustomConstraintRequest,
    access::ApproveAccessRequest,
    access::CreateAccessRequest,
    access::CreateEligibilityRequest,
    access::CreateSupportRequest,
    deny::CreateDenyRuleRequest,
    suspension::ChangeSuspension,
    suspension::ResumeRequest,
    suspension::ResumeSuspensionOf,
    suspension::NewSuspension,
    iam::CreateRoleBindingRequest,
    iam::CreateRoleRequest,
    iam::UpdateRoleRequest,
    identity::DisableIdentityProvider,
    identity::EnableIdentityProvider,
    identity::SetWebClientSecret,
    iam::CreateServiceAccountKeyRequest,
    iam::CreateServiceAccountRequest,
    iam::ServiceAccountSpec,
    identity::IdentityProviderSpec,
    image::ImageSpec,
    join::CreateJoinTokenRequest,
    join::CreateRenewalTokenRequest,
    network::HostNetworkSpec,
    network::NetworkSpec,
    network::ProviderNetworkSpec,
    torngat_api::troubleshoot::TroubleshootPolicyRequest,
    torngat_api::external::PutExternalAgreementRequest,
    torngat_api::external::AllowExternalRequest,
    torngat_api::external::NewExternalIdRequest,
    torngat_api::external::TrustAccountRequest,
    node::ForceRemoveRole,
    node::RemoveMember,
    node::NodeSpec,
    node::CancelForceRemoveRole,
    registration::CreateNodeRegistrationRequest,
    torngat_api::passkey::PasskeySignInRequest,
    torngat_api::passkey::RedeemProgramCode,
    torngat_api::passkey::NewSuperAdminCode,
    torngat_api::passkey::BeginPasskeyEnrolment,
    torngat_api::passkey::EnrolPasskey,
    torngat_api::passkey::ConfirmPasskeyEnrolment,
    torngat_api::passkey::RemoveSuperAdminPasskey,
    torngat_api::group::AddGroupMemberRequest,
    torngat_api::group::CreateGroupRequest,
    torngat_api::group::GroupSpec,
    torngat_api::group::RemoveGroupMemberRequest,
    torngat_api::group::RenameGroupRequest,
    torngat_api::user::CreateUserRequest,
    torngat_api::user::DisableUserRequest,
    torngat_api::user::EnableUserRequest,
    torngat_api::user::RevokeUserSessionsRequest,
    torngat_api::user::UserSpec,
    torngat_api::user::RenameUserRequest,
    torngat_api::user::ResetUserPasskeysRequest,
    torngat_api::user::RemoveUserPasskeyRequest,
    session::CreateSessionRequest,
    session::SwitchSessionRequest,
    session::ImpersonateRequest,
    settings::BootSettings,
    settings::ImageSettings,
    settings::LevelHold,
    settings::DefaultNodeRolesSettings,
    settings::NodeStreamsSettings,
    settings::NodeWritesChange,
    settings::TpmSettings,
    torngat_api::quota::PutQuotaRequest,
    torngat_api::quota::PutProjectQuotaRequest,
    storage::StoragePoolSpec,
    storage::VolumeSpec,
    storage::VolumeTypeSpec,
    tag::CreateTagBindingRequest,
    tag::CreateTagKeyRequest,
    tag::NewTagValue,
    tenancy::MoveRequest,
    tenancy::OrganizationSpec,
    tenancy::FolderSpec,
    tenancy::ProjectSpec,
);

// The answers. A tenant's is `Show`, whose types `torngat_api` names (`Shown`).
wire!(
    access::SupportRequest,
    admin::AdminKeyList,
    torngat_api::passkey::SuperAdminAccountStatus,
    torngat_api::quota::OrganizationQuota,
    torngat_api::quota::DefaultQuota,
    torngat_api::passkey::SuperAdminCode,
    Deleted,
    Empty,
    suspension::Suspension,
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    /// The types defined in the code of `api/` and of this crate, tests aside, with free JSON in
    /// them: of what a call takes or answers, a change alone (`Sent`, the parts of an `Update`).
    /// Not looked at: a type made by a macro, one after a file's first `#[cfg(test)]`, and one that
    /// names free JSON by another name.
    #[test]
    fn a_change_alone_holds_free_json() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut dirs = vec![root.join("src"), root.join("../../api/src")];
        let (mut found, mut defined) = (Vec::new(), 0);
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n != "tests") {
                        dirs.push(path);
                    }
                    continue;
                }
                if path.ends_with("tests.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                let code = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
                for (name, body) in types(code) {
                    defined += 1;
                    let mut words = body.split(|c: char| !c.is_alphanumeric() && c != '_');
                    if words.any(|w| matches!(w, "serde_json" | "Value" | "RawValue")) {
                        found.push(name.to_owned());
                    }
                }
            }
        }
        assert!(defined > 200, "{defined}: the types are not found");
        found.sort();
        // `Stored` reads a stored node registration, and refuses the fields it so finds.
        // `Distinct`, `Error`, `Known` and `Value` are of the reader of a change. `Flat` is a change
        // too, whose free part is what the server sets, compared with the object. `Gone` holds none:
        // it is a tag that was deleted, and `Value` one of its kinds.
        // `Check` and `Invalid` are of the checker of values against schemas, for tests only.
        let known = [
            "Check", "Distinct", "Error", "Flat", "Gone", "Invalid", "Known", "Sent", "Stored",
            "Value",
        ];
        assert_eq!(found, known);
    }

    /// The structures, enums and aliases of `code`, each with what is after its name.
    fn types(code: &str) -> Vec<(&str, &str)> {
        let mut found = Vec::new();
        let mut at = 0;
        for line in code.split_inclusive('\n') {
            let item = &code[at..];
            at += line.len();
            let word = line.trim_start();
            let indent = &line[..line.len() - word.len()];
            let word = word.strip_prefix("pub(crate) ").unwrap_or(word);
            let word = word.strip_prefix("pub ").unwrap_or(word);
            let kinds = ["struct ", "enum ", "type "];
            let Some(rest) = kinds.iter().find_map(|k| word.strip_prefix(k)) else {
                continue;
            };
            let after = |c: char| !c.is_alphanumeric() && c != '_';
            let name = &rest[..rest.find(after).unwrap()];
            // To the line that closes it at its own depth, if not this one.
            let end = if line.trim_end().ends_with([';', '}']) {
                line.len()
            } else {
                let ends = [format!("\n{indent}}}"), format!("\n{indent});")];
                let ends = ends.iter().filter_map(|e| Some(item.find(e)? + e.len()));
                ends.min().unwrap_or(item.len())
            };
            let head = line.len() - rest.len() + name.len();
            found.push((name, &item[head..end]));
        }
        found
    }

    #[test]
    fn the_types_of_a_text_are_found() {
        let code = "type A = Value;\n    struct B {\n        c: Value,\n    }\n\
                    pub struct C(\n    Value,\n);\npub enum D {\n    E,\n}\nfn f(_: Value) {}\n";
        let found: Vec<_> = types(code)
            .into_iter()
            .map(|(name, body)| (name, body.contains("Value")))
            .collect();
        assert_eq!(found, [("A", true), ("B", true), ("C", true), ("D", false)]);
    }
}
