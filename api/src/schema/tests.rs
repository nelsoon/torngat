//! Each schema against the reader and the writer of its type: what one takes the other takes.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use schemars::generate::Contract;
use serde::{Serialize, de::DeserializeOwned};

use super::*;
use crate::validate::{Invalid, validate};
use crate::view::catalog::*;
use crate::view::samples;
use crate::*;

/// A type with a schema.
struct Described {
    /// Its module and name.
    name: String,
    /// Its schema: a `$ref`, unless it is written where it is used.
    schema: Value,
    /// Reads a text, and writes back what it read. What may only be read is refused here, as what
    /// it stands for is not described.
    read: fn(&str) -> Result<Value, String>,
}

fn read<T: DeserializeOwned + Serialize>(text: &str) -> Result<Value, String> {
    let read: T = serde_json::from_str(text).map_err(|e| e.to_string())?;
    serde_json::to_value(read).map_err(|e| e.to_string())
}

macro_rules! described {
    ($($module:path: $($t:ident $(<$($of:ty),+>)?),+;)+) => {
        fn describe(g: &mut SchemaGenerator) -> Vec<Described> {
            let mut all = Vec::new();
            $({
                #[allow(unused_imports)]
                use $module::*;
                $(all.push(Described {
                    name: concat!(stringify!($module), "::", stringify!($t)).replace("crate::", ""),
                    schema: g.subschema_for::<$t$(<$($of),+>)?>().to_value(),
                    read: read::<$t$(<$($of),+>)?>,
                });)+
            })+
            all
        }
    };
}

// Of the one kind of object that `Object` is looked at with below.
type S = crate::compute::InstanceSpec;
type St = crate::compute::InstanceStatus;

// Every type of the crate that is read or written as JSON, but `NOT_DESCRIBED`.
described! {
    crate::access: Member, EligibilitySpec, CreateEligibilityRequest, EligibilityMeta,
        EligibilityStatus, Eligibility, AccessRequestKind, Actor, AskedAccess, ApprovedAccess,
        EndCause, EndedAccess, AccessRequestState, AccessRequest, CreateAccessRequest,
        ApproveAccessRequest, SupportRole, CreateSupportRequest, AdminKeyRef, ApprovedSupport, EndedSupport,
        SupportRequest;
    crate::admin: AdminKeyEntry, AdminKeyList, RemoveAdminKey;
    crate::compute: Capability, PowerState, BootDisk, ImageRef, DiskRef, InstanceSpec,
        InstancePhase, Runtime, InstanceStatus, Instance;
    crate::condition: Condition, ConditionTag, ConditionTagValue, NewCondition;
    crate::constraints: ConstraintsSpec, ComputeConstraints, ProjectImages, MaxInstance,
        StorageConstraints, NetworkConstraints, Constraints, PutConstraintsRequest,
        ConstraintViolated, Violation;
    crate::custom_constraint: ConstrainedKind, ConstrainedMethod, CustomConstraint, CreateCustomConstraintRequest,
        UpdateCustomConstraintRequest, CustomConstraintView, ConstraintFailed, Failure,
        TestCustomConstraintRequest, SampleObject, Sample<S>, SampleProject, ExistingObject,
        TestCustomConstraintResult, FormulaResult;
    crate::deny: DenyPrincipal, PermissionSet, NewDenyRuleSpec, CreateDenyRuleRequest,
        DenyRuleMeta, DenyRuleSpec, DenyRuleState, DenyRuleStatus, DenyRule, ExternalOrganization,
        NamedUserState, NamedUser;
    crate::error: ErrorBody, ErrorInfo, Status, ErrorDetail;
    crate::suspension: SuspensionLevel, SuspensionDeletes, NewSuspension, ChangeSuspension, ResumeRequest, ResumeSuspensionOf,
        Suspension, SuspensionChange, SuspensionTerms, Resumed, SuspendedInstances;
    crate::group: GroupSpec, CreateGroupRequest, RenameGroupRequest, AddGroupMemberRequest,
        RemoveGroupMemberRequest, GroupMeta, GroupStatus, Group, GroupMember;
    crate::iam: Node, NodeKind, Principal, Identity, AccountRef, AccountOwner, RoleBindingSpec,
        NewRoleBindingSpec, RoleName, RoleOwner, CreateRoleBindingRequest, Origin,
        RoleBindingMeta, NotApplied, RoleBindingStatus, RoleBinding, Policy, Role,
        CreateRoleRequest, UpdateRoleRequest, PermissionDenied, ServiceAccountMeta,
        UsableFrom, ServiceAccountSpec, ServiceAccountKey, ServiceAccountStatus, ServiceAccount,
        CreateServiceAccountRequest, CreateServiceAccountKeyRequest;
    crate::identity: SubjectClaim, TokenAlgorithm, IdentityProviderSpec, IdentityProviderStatus,
        IdentityProvider, DisableIdentityProvider, EnableIdentityProvider, SetWebClientSecret,
        WebClientSecret, SignInProviders,
        SignInProvider, Groups;
    crate::image: Checksum, ImageSource, ImageSpec, ImagePhase, ImageFormat, ImageStatus, Image;
    crate::join: CreateJoinTokenRequest, CreateRenewalTokenRequest, RenewalTokenInfo,
        JoinTokenInfo;
    crate::meta: Etag, Cell, ObjectMeta, Object<S, St>;
    crate::name: Name, Scope;
    crate::network: Cidr, IpRange, Binding, NetworkInterfaceSpec, NetworkInterfaceStatus, TrafficRole,
        HostNetworkSpec, HostNetworkStatus, PoolScope, IpPool, ProviderNetworkSpec, NodeEgress,
        NodeNetworks, NetworkSpec, NetworkStatus, InterfaceRef, InterfaceStatus, NetworkInterface,
        HostNetwork, ProviderNetwork, Network;
    crate::node: Role, MemberKind, MemberState, MemberStatus, MemberList, MemberHealth,
        RemovalState, RoleRemoval, ComputeRemoval, RemovalHolder, RoleRemovalList,
        ForceRemoveRole, CancelForceRemoveRole, RemoveMember, RaftRole, MemberInstruction, MemberAction,
        MemberLeader, ControllerList, ListedController, ListedKind, NodeSpec, Placement,
        PlacementFrom, NodePhase, NodeStatus, SchedulerStatus, SchedulerRunState, Reachability,
        ReachabilityState, ComputeReport, ComputeState, MembershipReport, UnknownParts,
        HeldMembership, ClearedMembership, ClearingMembership, ControllerKeys, BootCheck,
        BootResult, BootReason, HostStatus, SlotName, HostSlots, SlotContents, HostUpdate,
        NodeCertificate, Arch, Inventory, NumaNode, DeviceKind, Device, AttrValue, Node,
        HealthState, RoleStatus, RolePlacement, RoleHealth, LastHealth, HealthRemoval, HoldLevel;
    crate::operation: Operation, OperationError, OperationVerb;
    crate::external: PutExternalAgreementRequest, AgreementState, ExternalAgreement, ExternalId,
        AllowExternalRequest, NewExternalIdRequest, AllowedExternal, TrustAccountRequest,
        AccountTrust;
    crate::placement: PlacedKind, Placed<compute::InstancePhase>, Placed<storage::VolumePhase>,
        Placed<image::ImagePhase>;
    crate::quota: OrganizationQuota, DefaultQuota, PutQuotaRequest, QuotaName, QuotaLimit, Unlimited,
        QuotaLimits, QuotaUsage, OrganizationQuotaView, ProjectQuotaView, ProjectQuotaUsage,
        ProjectQuotaLimits, PutProjectQuotaRequest;
    crate::read: Consistency, ReadParams;
    crate::registration: CreateNodeRegistrationRequest, NodeRegistrationInfo;
    crate::scheduling: ResourceClaimSpec, DeviceRequest, Constraint, ResourceClaimStatus,
        Allocation, ResourceClaim;
    crate::passkey: AccountKind, ChallengePurpose, PasskeyChallenge, PasskeySignInRequest, NewSuperAdminCode, SuperAdminCode,
        ProgramCode, RedeemProgramCode, BeginPasskeyEnrolment, PasskeyEnrolment, EnrolPasskey,
        ConfirmPasskeyEnrolment, RemoveSuperAdminPasskey, SuperAdminAccount, SuperAdminAccountStatus,
        SuperAdminState, SuperAdminPasskey;
    crate::session: CreateSessionRequest, SwitchSessionRequest, ImpersonateRequest, SessionInfo, CreateSessionResponse,
        BrowserSession, BrowserInstructions, BrowserScope, BrowserScopeRule, BrowserCredential;
    crate::settings: TpmSettings, LevelSettings, LevelHold, BootSettings, NodeStreams,
        StreamsFrom, NodeStreamsSettings, BudgetMode, NodeWritesSettings, NodeWritesChange,
        DefaultNodeRolesSettings, ImageSettings;
    crate::storage: StorageDriver, StoragePoolSpec, StorageCapabilities, StoragePoolStatus,
        PoolHealthState, ScanKind, PoolScan, PoolHealth, VolumeTypeSpec, Limit, Burst, DiskLimits,
        VolumeSpec, VolumePhase, VolumeOwner, Fill, PoolRef, VolumeMode, VolumeUse, Grant, Held,
        VolumeStatus, StoragePool,
        VolumeType, Volume;
    crate::tag: NewTagValue, CreateTagKeyRequest, CreateTagBindingRequest, TagKey, TagValue,
        TagBinding;
    crate::tenancy: OrganizationSpec, FolderSpec, ProjectSpec, TenancyPhase, OrganizationStatus,
        FolderStatus, ProjectStatus, Organization, Folder, Project, MoveRequest;
    crate::troubleshoot: TroubleshootPolicyRequest, TroubleshootPolicyResult, TroubleshootAccess,
        UndecidedReason, TroubleshotPrincipal, TroubleshotRoleBinding, RoleBindingEffect,
        TroubleshotDenyRule, DenyRuleEffect, TroubleshotSuspension, NotChecked;
    crate::user: UserSpec, CreateUserRequest, CreateUserResponse, DisableUserRequest, EnableUserRequest,
        RevokeUserSessionsRequest, RenameUserRequest, ResetUserPasskeysRequest,
        ResetUserPasskeysResponse, RemoveUserPasskeyRequest, UserMeta, UserState, UserPasskey, UserStatus, User;
    crate::version: VersionInfo;
    crate::view: List<InstanceView>, Upload, UploadPart, Deleted, Empty, ViewMeta,
        InstanceStatusView, InterfaceStatusView, VolumeStatusView, VolumeOwnerView, FillView,
        ImageStatusView, NetworkStatusView, OrganizationStatusView, FolderStatusView,
        ProjectStatusView, IdentityProviderStatusView, SuspensionView,
        ActorView, ApprovedAccessView, EndedAccessView, AccessRequestView,
        View<compute::InstanceSpec, InstanceStatusView>, InstanceView, VolumeView, ImageView,
        NetworkView, OrganizationView, FolderView, ProjectView, IdentityProviderView,
        CatalogMeta, CatalogImage, CatalogImageSpec, CatalogImageStatus, CatalogVolumeType,
        CatalogVolumeTypeSpec, CatalogNetwork, CatalogNetworkSpec, CatalogPool;
    crate::whoami: WhoAmI, ActingService;
}

/// The types that no client sends or reads, and where they are instead.
const NOT_DESCRIBED: [(&str, &str); 14] = [
    ("constraints::ConstraintsRecord", "the store"),
    ("custom_constraint::CustomConstraintsRecord", "the store"),
    (
        "custom_constraint::Input",
        "the program that reads formulas",
    ),
    ("custom_constraint::RequestView", "in Input"),
    ("custom_constraint::StoredCustomConstraint", "the store"),
    ("node::HeldOrg", "in NodeHolds"),
    ("node::HeldProject", "in NodeHolds"),
    ("node::NodeHolds", "the control stream, to a node"),
    ("node::NodeRoles", "the control stream, to a node"),
    ("node::RemovalTold", "in NodeRoles"),
    ("registration::NodeRegistration", "the store"),
    ("settings::NodeWrites", "the store"),
    ("settings::NewNodes", "the store"),
    ("tenancy::Stored", "the store"),
];

/// The description of every type, of what is read or of what is written.
fn document(contract: Contract) -> (Value, Vec<Described>) {
    let settings = generator().settings().clone();
    let mut g = settings.with(|s| s.contract = contract).into_generator();
    let all = describe(&mut g);
    let schemas = g.take_definitions(true);
    (json!({"components": {"schemas": schemas}}), all)
}

/// Texts of every form a pattern or a format may ask for.
const TEXTS: [&str; 10] = [
    "a",
    "00112233445566778899aabbccddeeff",
    "platform.a",
    "10.0.0.0/24",
    "2026-12-23T01:02:03Z",
    "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d",
    "192.0.2.1",
    "192.0.2.1:7443",
    "1",
    "A text",
];

/// Values that `schema` takes: between them every field, alternative and bound, and the fields
/// that must be there alone.
fn values(document: &Value, schema: &Value) -> Vec<Value> {
    let each = |k: &str| {
        schema
            .get(k)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    let mut chosen: Vec<Value> = each("enum").chain(schema.get("const")).cloned().collect();
    if let Some(to) = schema.get("$ref").and_then(Value::as_str) {
        // A type of its own, tried whole where it is described: two are enough here.
        chosen.extend(values(document, document.pointer(&to[1..]).unwrap()));
        chosen.truncate(2);
    }
    for s in ["oneOf", "anyOf", "allOf"].into_iter().flat_map(each) {
        chosen.extend(values(document, s));
    }
    if !chosen.is_empty() && schema.get("properties").is_none() {
        return chosen;
    }
    let types = match schema.get("type") {
        Some(Value::Array(several)) => several.clone(),
        Some(one) => vec![one.clone()],
        None => vec!["boolean".into()],
    };
    let mut all = Vec::new();
    for t in types {
        match t.as_str().unwrap() {
            "null" => all.push(Value::Null),
            "boolean" => all.extend([json!(true), json!(false)]),
            "integer" => all.extend(["minimum", "maximum"].map(|k| schema[k].clone())),
            "number" => all.push(json!(2.5)),
            "string" => {
                let mut texts = TEXTS.iter().map(|t| json!(t));
                let fits = texts.find(|t| validate(document, schema, t).is_ok());
                all.push(fits.unwrap_or_else(|| panic!("no text for {schema}")));
            }
            "array" => {
                let items = values(document, &schema["items"]);
                if let Some(n) = schema.get("maxItems").and_then(Value::as_u64) {
                    all.push(vec![items[0].clone(); n.try_into().unwrap()].into());
                    continue;
                }
                all.push(items[..1].into());
                all.push(json!([]));
                all.extend(items[1..].iter().map(|v| json!([v])));
            }
            _ => all.extend(objects(document, schema)),
        }
    }
    // An object with alternatives, or another type, beside its own fields has the fields of both.
    for v in &mut chosen {
        let mut both = all[0].as_object().unwrap().clone();
        both.extend(v.as_object().unwrap().clone());
        *v = both.into();
    }
    if chosen.is_empty() { all } else { chosen }
}

/// A key each map with keys that are not any text reads: by the field that holds the map.
const KEYS: [(&str, &str); 3] = [
    ("allocations", "192.0.2.1"),
    ("hugepages", "1"),
    ("reservations", "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d"),
];

/// [`values`] of an object: every field, each field's other values, and the required ones alone.
fn objects(document: &Value, schema: &Value) -> Vec<Value> {
    let fields = schema.get("properties").and_then(Value::as_object);
    let of_each = |(k, s): (&String, &Value)| {
        let mut all = values(document, s);
        // The one entry of a map is of the key `a`.
        if let Some((_, key)) = KEYS.iter().find(|(field, _)| field == k) {
            for map in all.iter_mut().filter_map(Value::as_object_mut) {
                let entry = map.remove("a");
                map.extend(entry.map(|v| ((*key).to_owned(), v)));
            }
        }
        (k.clone(), all)
    };
    let of_each: Vec<_> = fields.into_iter().flatten().map(of_each).collect();
    let first = |(k, v): &(String, Vec<Value>)| (k.clone(), v[0].clone());
    let whole: Map<String, Value> = of_each.iter().map(first).collect();
    let mut all = vec![Value::Object(whole.clone())];
    for (k, others) in &of_each {
        all.extend(others[1..].iter().map(|v| {
            let mut o = whole.clone();
            o.insert(k.clone(), v.clone());
            Value::Object(o)
        }));
    }
    let required = schema.get("required").and_then(Value::as_array);
    let required = required.into_iter().flatten().filter_map(Value::as_str);
    let least = required.map(|k| (k.to_owned(), whole[k].clone())).collect();
    all.push(Value::Object(least));
    if let Some(more @ Value::Object(_)) = schema.get("additionalProperties") {
        all.insert(0, json!({"a": values(document, more).remove(0)}));
    }
    all
}

/// Every place in `v`, as a pointer.
fn places(v: &Value, at: &str, all: &mut Vec<String>) {
    all.push(at.into());
    if at.matches('/').count() == 2 {
        // What is deeper is of another type, or this one's again.
        return;
    }
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                places(v, &format!("{at}/{k}"), all);
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                places(v, &format!("{at}/{i}"), all);
            }
        }
        _ => {}
    }
}

/// `v` changed at one place in every way that may be wrong: a field more, no field, another type,
/// a number past its bound. Each with the place and what was done.
fn changed(v: &Value) -> Vec<(String, String, Value)> {
    let mut all = Vec::new();
    let mut at = Vec::new();
    places(v, "", &mut at);
    for at in at {
        let mut put = |how: &str, new: Value| {
            let mut v = v.clone();
            *v.pointer_mut(&at).unwrap() = new;
            all.push((at.clone(), how.to_owned(), v));
        };
        for other in [
            json!(null),
            json!(true),
            json!("?"),
            json!(-1),
            json!(1.5),
            json!([]),
            json!({}),
            json!(256),
            json!(65_536),
            json!(1_u64 << 32),
            // One past `u64`, as the number JSON has for it.
            json!(18_446_744_073_709_551_616.0),
        ] {
            put(&other.to_string(), other);
        }
        if let Some(Value::Object(fields)) = v.pointer(&at) {
            let mut more = fields.clone();
            more.insert("not_a_field".into(), json!(1));
            put("a field more", more.into());
            for k in fields.keys() {
                let mut less = fields.clone();
                less.remove(k);
                put(&format!("without {k}"), less.into());
            }
        }
    }
    all
}

/// Whether a reader may take, or refuse, what the schema does not when `value` is changed at `at`.
/// Nothing else may differ.
fn may_differ(at: &str, how: &str, value: &Value, reader_takes: bool) -> bool {
    if reader_takes {
        // The derive reads an object from a list of its fields too, and lets the variant without
        // fields of an enum with a tag have any.
        let of = value.pointer(at).unwrap();
        return (of.is_object() && how == "[]")
            || (how == "a field more" && of["kind"] == "platform");
    }
    // The description has no word for the type of a map's keys, nor for the least entries.
    let of_keys = |(field, _): &(&str, &str)| at.ends_with(&format!("/{field}"));
    (how == "a field more" && KEYS.iter().any(of_keys)) || (at == "/devices/0" && how == "[]")
}

/// Values made from each schema: its type reads them, and what it then writes is as described.
/// Then each changed at one place: the reader and the schema both take it, or both refuse it.
#[test]
fn a_schema_takes_what_its_reader_takes() {
    let (reads, all) = document(Contract::Deserialize);
    let (writes, _) = document(Contract::Serialize);
    let mut wrong = Vec::new();
    for t in &all {
        let own = t.schema.get("$ref").and_then(Value::as_str);
        let own = own.map_or(&t.schema, |to| reads.pointer(&to[1..]).unwrap());
        let taken = values(&reads, own);
        for v in &taken {
            match (t.read)(&v.to_string()).map(|back| validate(&writes, &t.schema, &back)) {
                Ok(Ok(())) => {}
                other => wrong.push(format!("{}: {other:?} of {v}", t.name)),
            }
        }
        // Of a plain object the whole one and the least one: the others differ in a field's value.
        let plain = own.get("properties").is_some() && own.get("oneOf").is_none();
        let ends = [&taken[..1], &taken[taken.len() - 1..]].concat();
        for v in if plain { &ends } else { &taken } {
            for (at, how, changed) in changed(v) {
                let read = (t.read)(&changed.to_string());
                let described = validate(&reads, &t.schema, &changed);
                assert!(
                    !matches!(described, Err(Invalid::Schema(_))),
                    "{described:?}"
                );
                if read.is_ok() != described.is_ok() && !may_differ(&at, &how, v, read.is_ok()) {
                    let name = &t.name;
                    wrong.push(format!("{name} {at}: {how}: {read:?}, {described:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The stored objects and the views with every field set, against the schema of what is written.
#[test]
fn every_sample_validates_against_its_schema() {
    fn check<T: Serialize + JsonSchema>(samples: impl IntoIterator<Item = T>) {
        let settings = generator().settings().clone();
        let mut g = settings.for_serialize().into_generator();
        let schema = g.subschema_for::<T>().to_value();
        let document = json!({"components": {"schemas": g.take_definitions(true)}});
        for sample in samples {
            let sample = serde_json::to_value(sample).unwrap();
            assert_eq!(validate(&document, &schema, &sample), Ok(()), "{sample}");
            // Not because it takes anything.
            assert!(validate(&document, &schema, &json!(1)).is_err());
        }
    }
    fn both<S, St, V>(samples: Vec<Object<S, St>>)
    where
        S: Clone + Serialize + JsonSchema,
        St: Clone + Serialize + JsonSchema + Into<V>,
        V: Serialize + JsonSchema + From<St>,
    {
        check(samples.iter().cloned().map(View::<S, V>::from));
        check(samples);
    }
    both::<_, _, view::InstanceStatusView>(samples::instances());
    both::<_, _, view::VolumeStatusView>(samples::volumes());
    both::<_, _, view::ImageStatusView>(samples::images());
    both::<_, _, view::NetworkStatusView>(samples::networks());
    both::<_, _, view::OrganizationStatusView>(samples::organizations());
    both::<_, _, view::FolderStatusView>(samples::folders());
    both::<_, _, view::ProjectStatusView>(samples::projects());
    both::<_, _, view::IdentityProviderStatusView>(samples::identity_providers());
    check([Operation::sample()]);
    check([samples::upload()]);
    check([samples::deleted()]);
    check(samples::scopes());
}

/// The types read by code of our own: a schema that a derive did not write takes the values the
/// reader takes and refuses those it refuses, but for what is named here.
#[test]
fn what_a_name_s_reader_refuses_its_schema_refuses() {
    let (reads, all) = document(Contract::Deserialize);
    let long = |n| json!("a".repeat(n));
    let platform = |n| json!(format!("platform.{}", "a".repeat(n)));
    let writes = |v| json!({"writes_per_second": v, "burst": 1, "mode": "count", "etag": null});
    let table = [
        (
            "name::Name",
            vec![json!("a"), json!("a-1"), long(63)],
            vec![
                json!(""),
                json!("A"),
                json!("a-"),
                json!("-a"),
                json!("1a"),
                json!("a.b"),
                json!("a_b"),
                json!("a\n"),
                json!("é"),
                json!(1),
                json!(null),
                long(64),
            ],
        ),
        (
            "iam::RoleName",
            vec![json!("platform.admin"), json!("platform"), platform(63)],
            vec![
                json!("platform."),
                json!("platform.platform.a"),
                json!("other.a"),
                json!("platform_a"),
                platform(64),
                long(64),
            ],
        ),
        // Any word, so that one of a later release is read; never `null`.
        (
            "iam::RoleOwner",
            vec![json!("organization"), json!("platform"), json!("later")],
            vec![json!(null), json!(1), json!({"organization": null})],
        ),
        (
            "network::Cidr",
            vec![
                json!("10.0.0.0/8"),
                json!("192.0.2.128/25"),
                json!("0.0.0.0/0"),
            ],
            vec![
                json!("10.0.0.0"),
                json!("10.0.0.0/"),
                json!("10.0.0.0/33"),
                json!("10.0.0/8"),
                json!("256.0.0.0/8"),
                json!("010.0.0.0/8"),
                json!("::/0"),
                json!(" 10.0.0.0/8"),
            ],
        ),
        (
            "network::IpRange",
            vec![
                json!("203.0.113.0/24"),
                json!("128.0.0.0/1"),
                json!("2001:db8:12::/48"),
                json!("2001:db8::7/128"),
            ],
            vec![
                json!("0.0.0.0/0"),
                json!("::/0"),
                json!("203.0.113.0"),
                json!("203.0.113.0/024"),
                json!("203.0.113.0/33"),
                json!("203.0.113.7/24"),
                json!("::ffff:203.0.113.0/120"),
                json!("app/24"),
                json!(24),
                json!(null),
            ],
        ),
        (
            "settings::BudgetMode",
            vec![json!("count"), json!("enforce")],
            vec![json!({"count": null}), json!("Count"), json!(null)],
        ),
        (
            "settings::NodeWritesChange",
            vec![json!({}), writes(json!(1)), json!({"etag": "\"7\""})],
            vec![
                writes(json!(null)),
                writes(json!("1")),
                json!({"defaults": []}),
                json!({"version": 1}),
                json!([]),
                json!(null),
            ],
        ),
        (
            "node::UnknownParts",
            vec![
                json!({}),
                json!({"unknown_parts": true}),
                json!({"later": 1}),
            ],
            vec![json!([]), json!(true), json!(null)],
        ),
    ];
    for (name, taken, refused) in table {
        let t = all.iter().find(|t| t.name == name).unwrap();
        for (values, takes) in [(taken, true), (refused, false)] {
            for v in values {
                assert_eq!((t.read)(&v.to_string()).is_ok(), takes, "{name} reads {v}");
                let described = validate(&reads, &t.schema, &v);
                assert_eq!(described.is_ok(), takes, "{name}: {v}: {described:?}");
            }
        }
    }
    // What the keywords cannot say, the descriptions do in words.
    for (name, v) in [
        ("network::Cidr", json!("10.0.0.1/8")),
        // The first of a pair is a name.
        (
            "scheduling::Allocation",
            json!({"node": "a", "devices": [["A B", "d"]]}),
        ),
        (
            "scheduling::Allocation",
            json!({"node": "a", "devices": [["a"]]}),
        ),
    ] {
        let t = all.iter().find(|t| t.name == name).unwrap();
        assert!((t.read)(&v.to_string()).is_err(), "{v}");
        assert_eq!(validate(&reads, &t.schema, &v), Ok(()), "{v}");
    }
}

/// The files of the crate but this module's, without their tests.
fn sources() -> Vec<(String, String)> {
    fn read(dir: &Path, all: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(&path, all);
            } else if !path.ends_with("schema.rs") && !path.ends_with("tests.rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let text = text.split("#[cfg(test)]\nmod tests").next().unwrap();
                all.push((path.display().to_string(), text.to_owned()));
            }
        }
    }
    let mut all = Vec::new();
    read(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
        &mut all,
    );
    assert!(all.len() > 20, "{}", all.len());
    all
}

/// The name of the type that a line declares at the left margin.
fn declared(line: &str) -> Option<&str> {
    let line = line.strip_prefix("pub ").unwrap_or(line);
    let name = line
        .strip_prefix("struct ")
        .or_else(|| line.strip_prefix("enum "))?;
    name.split(|c: char| !c.is_alphanumeric()).next()
}

/// The types of a file that are read or written as JSON, by a derive or by code of our own.
fn serde_types(text: &str) -> Vec<&str> {
    let mut all = Vec::new();
    let (mut in_derive, mut serde) = (false, false);
    for line in text.lines() {
        if line.starts_with("#[derive(") {
            in_derive = true;
        }
        serde |= in_derive && line.contains("erialize");
        in_derive &= !line.ends_with(")]");
        let ours = line.strip_prefix("impl").and_then(|l| {
            let (what, of) = l.split_once(" for ")?;
            let of = of.split(|c: char| !c.is_alphanumeric()).next()?;
            (what.ends_with("Serialize") || what.contains("Deserialize<")).then_some(of)
        });
        let derived = declared(line);
        all.extend(ours.or(derived.filter(|_| serde)));
        serde &= derived.is_none() && !line.is_empty();
    }
    all
}

/// A derive is one line, or more when `rustfmt` wraps it.
#[test]
fn a_wrapped_derive_is_seen() {
    let text = "
#[derive(
    Debug, Clone, Serialize,
)]
#[serde(rename_all = \"snake_case\")]
pub enum Wrapped {
}

#[derive(Debug)]
struct Plain;
#[derive(Deserialize)]
struct Short;

impl Serialize for Own {
impl<'de> Deserialize<'de> for Own {";
    assert_eq!(serde_types(text), ["Wrapped", "Short", "Own", "Own"]);
}

/// The enums that read a value they do not know, and the values of today. One added to an enum is
/// added here: the description has it. `unknown`, which stands for such a value,
/// is not one to expect.
const OPEN: [(&str, &[&str]); 21] = [
    ("AccessRequestKind", &["member", "support"]),
    (
        "AccessRequestState",
        &["pending", "active", "ended", "unreadable"],
    ),
    ("AgreementState", &["agreed", "waiting"]),
    ("ComputeState", &["active", "held", "off"]),
    (
        "DenyRuleEffect",
        &[
            "denies",
            "condition_false",
            "condition_needs_tag",
            "condition_unanswered",
            "condition_not_needed",
        ],
    ),
    ("DenyRuleState", &["active", "node_gone", "unreadable"]),
    (
        "EndCause",
        &[
            "denied",
            "cancelled",
            "unanswered",
            "expired",
            "ended",
            "binding_removed",
        ],
    ),
    (
        "HealthState",
        &["starting", "ready", "error", "removing", "off"],
    ),
    ("HoldLevel", &["stopped"]),
    ("ListedKind", &["controller"]),
    ("NamedUserState", &["active", "disabled", "gone"]),
    (
        "NotApplied",
        &[
            "provider_disabled",
            "unreadable",
            "another_incarnation",
            "unknown_role",
            "role_replaced",
            "role_unreadable",
            "misplaced_role",
            "misplaced_account",
            "account_gone",
            "provider_gone",
            "user_gone",
            "user_disabled",
            "group_gone",
            "external_not_allowed",
        ],
    ),
    (
        "NotChecked",
        &[
            "sign_in",
            "constraints_and_quotas",
            "resource",
            "giving_a_role",
            "other_permissions",
        ],
    ),
    ("OperationVerb", &["create", "delete", "start", "stop"]),
    ("Origin", &["direct", "setup_code", "recovery", "approval"]),
    ("PlacementFrom", &["node", "role", "health"]),
    ("ReachabilityState", &["online", "offline"]),
    (
        "RoleBindingEffect",
        &[
            "gives",
            "condition_false",
            "condition_needs_tag",
            "condition_unanswered",
            "condition_not_needed",
            "group_not_stated",
            "not_applied",
            "earlier_principal",
            "role_lacks_permission",
        ],
    ),
    ("SchedulerRunState", &["placing", "paused"]),
    (
        "TroubleshootAccess",
        &[
            "allowed",
            "denied",
            "suspended",
            "undecided",
            "depends_on_groups",
        ],
    ),
    (
        "UndecidedReason",
        &[
            "condition_unanswered",
            "deny_rules_unreadable",
            "record_unreadable",
            "limit_exceeded",
        ],
    ),
];

/// E5: an enum that reads a value it does not know is described open, its values in words.
#[test]
fn an_open_enum_is_described_open() {
    let (reads, all) = document(Contract::Deserialize);
    let mut open = BTreeSet::new();
    for (file, text) in sources() {
        for (at, _) in text.match_indices("#[serde(other)]") {
            let name = text[..at].lines().rev().find_map(declared).unwrap();
            let t = all.iter().find(|t| t.name.ends_with(&format!("::{name}")));
            let t = t.unwrap_or_else(|| panic!("{file}: {name} has no schema"));
            let own = reads
                .pointer(&t.schema["$ref"].as_str().unwrap()[1..])
                .unwrap();
            let keywords: Vec<_> = own.as_object().unwrap().keys().collect();
            assert_eq!(
                keywords,
                ["description", "type"],
                "{file}: {name} reads any value: give it `schemars(transform = crate::schema::open)`"
            );
            let about = own["description"].as_str().unwrap();
            let known = about.split("Known values: ").nth(1).unwrap();
            let known: Vec<_> = known.split('`').skip(1).step_by(2).collect();
            open.insert((name.to_owned(), known.join(" ")));
        }
    }
    let of_today = OPEN.map(|(name, values)| (name.to_owned(), values.join(" ")));
    assert_eq!(open, BTreeSet::from(of_today));
}

/// E6: a type whose reader refuses a field it does not know says so, and no other. That closes a
/// few types that are only answered too (`AdminKeyList`, `LevelSettings`): what a
/// client is told of an answer is left open where the description is made, not here.
#[test]
fn a_strict_reader_is_described_strict() {
    let (reads, _) = document(Contract::Deserialize);
    let schemas = reads["components"]["schemas"].as_object().unwrap();
    let closed = |name: &str| schemas[name].get("additionalProperties") == Some(&json!(false));
    for name in [
        "CreateNodeRegistrationRequest",
        "NodeWritesChange",
        "PutConstraintsRequest",
        "CreateDenyRuleRequest",
    ] {
        assert!(closed(name), "{name}");
    }
    for name in [
        "Instance",
        "InstanceView",
        "Operation",
        "NodeStatus",
        "VersionInfo",
        // A query, whose reader takes the read parameters too (#145). The server itself refuses any
        // other name in it: `every_route_refuses_a_parameter_it_does_not_take_and_one_twice` in
        // `crates/apiserver/tests/boundary.rs`.
        "RemoveAdminKey",
    ] {
        assert!(!closed(name), "{name}");
    }
}

/// Every type that is read or written as JSON has a schema, or is named as one that no client
/// sees.
#[test]
fn every_type_is_described() {
    let (_, all) = document(Contract::Deserialize);
    let described: BTreeSet<&str> = all.iter().map(|t| t.name.as_str()).collect();
    let mut left: BTreeMap<_, _> = NOT_DESCRIBED.into_iter().collect();
    let mut found = 0;
    for (file, text) in sources() {
        let module = file.rsplit_once("/src/").unwrap().1;
        let module = module.split(['/', '.']).next().unwrap();
        for name in serde_types(&text) {
            found += 1;
            let name = format!("{module}::{name}");
            assert!(
                described.contains(name.as_str()) || left.remove(name.as_str()).is_some(),
                "{file}: {name} is read or written as JSON and has no schema: derive \
                 `schemars::JsonSchema` with the feature `schema` and add it to `described!` in \
                 api/src/schema/tests.rs, or name it in `NOT_DESCRIBED` there if no client sees it"
            );
        }
    }
    assert!(found > 180, "{found}");
    assert!(left.is_empty(), "gone, or named twice: {left:?}");
}

/// Each name is of one type: `schemars` numbers the second of two that are the same.
#[test]
fn a_schema_s_name_is_of_one_type() {
    for contract in [Contract::Deserialize, Contract::Serialize] {
        let (document, _) = document(contract);
        for name in document["components"]["schemas"]
            .as_object()
            .unwrap()
            .keys()
        {
            let plain = name.chars().all(|c| c.is_ascii_alphabetic());
            assert!(
                plain,
                "{name}: two types have this name, or it is no plain one: rename one"
            );
        }
    }
}
