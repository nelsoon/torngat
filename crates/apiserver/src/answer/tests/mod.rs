//! The walk (#145): a request to every tenant's route of the table, on stored objects with every
//! field set (`torngat_api::view::samples`), whatever comes back held against the pinned lists of
//! what a tenant reads. A route that [`row`] does not know fails it.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{HeaderMap, Request, header};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use torngat_accounts::testing as passkeys;
use torngat_accounts::{
    CodeKind, CodeRecord, EnrolmentCode, Found, Group as LocalGroup, User as LocalUser,
};
use torngat_api::access::{Actor, Member};
use torngat_api::compute::{Instance, PowerState};
use torngat_api::condition::{Condition, ConditionTag, ConditionTagValue};
use torngat_api::constraints::{Constraints, ConstraintsRecord, ConstraintsSpec};
use torngat_api::custom_constraint::views::VIEW;
use torngat_api::custom_constraint::{CustomConstraint, CustomConstraintsRecord, LANGUAGE, StoredCustomConstraint};
use torngat_api::deny::{DenyPrincipal, NewDenyRuleSpec};
use torngat_api::iam::{
    AccountOwner, Identity, Node, Origin, RoleBinding, RoleName, ServiceAccount,
};
use torngat_api::identity::IdentityProvider;
use torngat_api::image::{Checksum, Image, ImagePhase};
use torngat_api::network::{Network, ProviderNetwork};
use torngat_api::external::AccountTrust;
use torngat_api::storage::{Volume, VolumeType};
use torngat_api::tag::TagValue;
use torngat_api::tenancy::{Folder, Organization, Project, State, StateKey};
use torngat_api::view::samples::{self, MARKERS, paths};
use torngat_api::{Name, Object, Operation};
use torngat_iam::{
    AccessRequestRecord, AccountKeyCount, AccountRecord, BindingRecord, DenyRuleRecord,
    EligibilityRecord, FolderTree, Format, Formula, FormulaEnv, NamedTag, NamedValue,
    StoredAgreement, StoredAllowed, StoredRole, StoredTagKey, StoredTagValue, StoredTrust, Tags,
    encode_tags, folder_tree_path,
};
use torngat_seam::holds::{self, Hold};
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt as _;
use uuid::Uuid;

use super::Answer;
use crate::load::tests::As;
use crate::routes::{Access, Route, Verb, table};
use crate::testing::FormulaProgram;
use crate::{AppState, Consoles, Listener, testing};

const FOLDER: &str = "/v1/orgs/{org}/folders/{folder}";
const PROJECT: &str = "/v1/orgs/{org}/projects/{project}";
const INSTANCE: &str = "/v1/orgs/{org}/projects/{project}/instances/{instance}";
const PROVIDERS: &str = "/v1/orgs/{org}/identityProviders";
const PROVIDER: &str = "/v1/orgs/{org}/identityProviders/{provider}";
const USER: &str = "/v1/orgs/{org}/users/{user}";
const GROUP: &str = "/v1/orgs/{org}/groups/{group}";
const ALLOWED_ORGANIZATION: &str =
    "/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}";
/// The role binding on the organization, and on the project ([`samples::role_binding`]). Beside it is
/// one that gives `viewer`.
const BINDING: &str = "00000000-0000-0000-0000-00000000000a";
/// What the guest wrote on its console.
const GUEST: &[u8] = b"login: ";
/// The part that is uploaded.
const PART: &str = "hello";
/// Why somebody has a permission or does not, without what each role binding is
/// ([`samples::ROLE_BINDING_SHOWN`]) but for the folder that it can be on.
const TROUBLESHOT: &[&str] = &[
    "access",
    "custom_roles[]",
    "deny_rules[].effect",
    "deny_rules[].missing_tags[]",
    "deny_rules[].name",
    "suspension.level",
    "suspension.node.kind",
    "suspension.node.org",
    "suspension.node.project",
    "suspension.reason",
    "suspension.uid",
    "not_checked[]",
    "principal.belongs",
    "principal.disabled",
    "principal.groups_stated",
    "principal.withheld",
    "role_bindings[].effect",
    "role_bindings[].missing_tags[]",
    "role_bindings[].role_binding.metadata.node.folder",
    "roles[]",
    "time",
    "truncated",
    "undecided",
];
const ACCOUNT_TRUST: &str = "/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}";
/// In each parameter of a path: the names of the samples.
const NAMES: [(&str, &str); 24] = [
    ("{user}", "marie"),
    ("{group}", "ops"),
    ("{folder}", "sites"),
    ("{other}", "partner"),
    ("{trusted}", "prog"),
    ("{constraint}", "prod-size"),
    ("{org}", "acme"),
    ("{project}", "web"),
    ("{provider}", "corp"),
    ("{instance}", "vm"),
    ("{volume}", "vm-boot"),
    ("{image}", "debian"),
    ("{network}", "net"),
    ("{type}", "fast"),
    ("{part}", "1"),
    ("{binding}", BINDING),
    ("{role}", "viewer"),
    ("{account}", "app"),
    ("{rule}", "suspension"),
    // Its uid ([`samples::eligibility`]).
    ("{eligibility}", "00000000-0000-0000-0000-000000000013"),
    // Its uid ([`samples::access_request`]).
    ("{request}", "00000000-0000-0000-0000-000000000014"),
    // A tag's; a service account's is [`ACCOUNT_KEY`].
    ("{key}", "env"),
    ("{value}", "prod"),
    // `Operation::sample`'s.
    ("{operation}", "00000000-0000-0000-0000-000000000005"),
];

/// The sample's, in the path of a service account.
const ACCOUNT_KEY: &str = "ci";

/// What an error says, its `details` too: the permission that is lacking, the bound that held the
/// request back, the role binding that gives the same, the limits it goes over, or the name that a
/// key has already.
const ERROR_SHOWN: [&str; 18] = [
    "error.code",
    "error.details[].@type",
    "error.details[].decided_by",
    "error.details[].domain",
    "error.details[].metadata.key",
    "error.details[].metadata.place",
    "error.details[].metadata.role_binding",
    "error.details[].permission",
    "error.details[].reason",
    "error.details[].resource",
    "error.details[].roles[]",
    "error.details[].violations[].constraint",
    "error.details[].violations[].field",
    "error.details[].violations[].limit",
    "error.details[].violations[].message",
    "error.details[].violations[].set_on",
    "error.message",
    "error.status",
];

/// The objects there are when a request is sent.
struct Stored {
    organization: Organization,
    /// The one that the project is in, itself in another.
    folder: Folder,
    project: Project,
    providers: Vec<IdentityProvider>,
    instances: Vec<Instance>,
    volumes: Vec<Volume>,
    images: Vec<Image>,
    networks: Vec<Network>,
    /// The platform's, two of each: the first an item of the catalog, the other none, with a name
    /// that no answer may say.
    platform_images: Vec<Image>,
    volume_types: Vec<VolumeType>,
    provider_networks: Vec<ProviderNetwork>,
    /// On the project.
    suspension: Option<Hold>,
    /// Whether there are role bindings, which name the provider, and tags, which name the tag key.
    bindings: bool,
    /// The constraints of the organization, if some are set.
    limits: Option<ConstraintsSpec>,
    /// Whether its custom constraint, which is always there, can be read.
    custom_constraints_read: bool,
    /// Whether the organization has a super admin, with two passkeys.
    super_admin: bool,
    /// Whether the request for a role for a time has no answer yet.
    request_waits: bool,
    /// Whether the local user is disabled.
    user_disabled: bool,
    /// The group of local users has no member.
    group_empty: bool,
}

/// The record of the trust `shown`, of an organization and an account that have uids.
fn stored_trust(shown: AccountTrust) -> StoredTrust {
    StoredTrust {
        organization: shown.organization,
        organization_uid: Uuid::from_u128(0x70),
        account: shown.account,
        account_uid: Uuid::from_u128(0x71),
        reference: shown.reference,
        create_time: shown.create_time,
        created_by: shown.created_by,
    }
}

/// The record of the condition `shown`.
fn stored_condition(shown: Condition) -> torngat_iam::Condition {
    let value = |v: ConditionTagValue| NamedValue {
        name: v.name,
        uid: v.uid,
    };
    let tag = |t: ConditionTag| NamedTag {
        key: t.key,
        key_uid: t.key_uid,
        values: t.values.into_iter().map(value).collect(),
    };
    torngat_iam::Condition {
        title: shown.title,
        formula: Formula {
            env: FormulaEnv::Condition1,
            text: shown.formula,
            tags: shown.tags.into_iter().map(tag).collect(),
        },
    }
}

/// The suspension that [`samples::suspension`] shows whole.
fn hold() -> Hold {
    let f = samples::suspension();
    Hold {
        v: holds::VERSION,
        uid: f.uid.unwrap(),
        node_uid: f.object_uid.unwrap(),
        level: holds::Level::Stopped,
        deletes: holds::Deletes::Refused,
        reason: f.reason.unwrap(),
        by: f.by.unwrap(),
        time: f.time.unwrap(),
        changes: vec![],
        lifted: None,
    }
}

fn json_of(v: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// The name and the stored value of each of `objects`.
fn each<S: Serialize, St: Serialize>(objects: &[Object<S, St>]) -> Vec<(String, Vec<u8>)> {
    let one = |o: &Object<S, St>| (o.metadata.name.to_string(), json_of(o));
    objects.iter().map(one).collect()
}

/// `all` under names of their own: the first keeps the sample's.
fn named<S, St>(mut all: Vec<Object<S, St>>) -> Vec<Object<S, St>> {
    for (i, o) in all.iter_mut().enumerate().skip(1) {
        o.metadata.name = Name::new(format!("{}-{i}", o.metadata.name)).unwrap();
    }
    all
}

/// `object` as an item named `name`, and as one that `hide` makes none.
fn catalog<S: Clone, St: Clone>(
    mut object: Object<S, St>,
    name: &str,
    hide: fn(&mut Object<S, St>),
) -> Vec<Object<S, St>> {
    object.metadata.delete_time = None;
    object.metadata.name = Name::new(name).unwrap();
    let mut hidden = object.clone();
    hidden.metadata.name = Name::new("marker-node").unwrap();
    hide(&mut hidden);
    vec![object, hidden]
}

impl Stored {
    /// Each sample with each variant, every field set: each is being deleted too.
    fn whole() -> Self {
        Self {
            organization: samples::organization(),
            folder: samples::folder(),
            project: samples::project(),
            providers: named(samples::identity_providers()),
            instances: named(samples::instances()),
            volumes: named(samples::volumes()),
            images: named(samples::images()),
            networks: named(samples::networks()),
            platform_images: catalog(samples::platform_image(), "debian", |i| {
                i.status.phase = ImagePhase::Failed;
            }),
            volume_types: catalog(samples::volume_type(), "fast", |t| {
                t.metadata.delete_time = t.metadata.create_time;
            }),
            provider_networks: catalog(samples::provider_network(), "net", |n| {
                n.spec.tenants = false;
            }),
            suspension: None,
            bindings: true,
            limits: None,
            custom_constraints_read: true,
            super_admin: false,
            request_waits: false,
            user_disabled: false,
            group_empty: false,
        }
    }

    /// [`Stored::live`], with limits that its objects are over.
    fn limited() -> Self {
        Self::with(|s| s.limits = samples::constraints().spec)
    }

    /// The first of each, not being deleted, so that it can be changed.
    fn live() -> Self {
        fn first<S, St>(mut all: Vec<Object<S, St>>) -> Vec<Object<S, St>> {
            all.truncate(1);
            all[0].metadata.delete_time = None;
            all
        }
        let mut s = Self::whole();
        s.organization.metadata.delete_time = None;
        s.folder.metadata.delete_time = None;
        s.project.metadata.delete_time = None;
        Self {
            providers: first(s.providers),
            instances: first(s.instances),
            volumes: first(s.volumes),
            images: first(s.images),
            networks: first(s.networks),
            // As a new provider asks for.
            super_admin: true,
            ..s
        }
    }

    /// [`Stored::live`], changed by `change`.
    fn with(change: fn(&mut Self)) -> Self {
        let mut s = Self::live();
        change(&mut s);
        s
    }

    /// The image waits for its upload.
    fn uploading() -> Self {
        Self::with(|s| {
            let image = &mut s.images[0];
            image.spec.source.url = None;
            let sum = torngat_pki::hex(&Sha256::digest(PART));
            image.spec.source.checksum = Checksum::Sha256(sum);
            image.status.uploaded = false;
            image.status.phase = ImagePhase::Pending;
            (image.status.node, image.status.node_uid) = (None, None);
        })
    }

    /// What the other organization stores of the account that `account` trusts: that it is there, lets its
    /// own out, and allows this one here.
    fn trusted(&self, account: &AccountRecord, put: &mut impl FnMut(&str, &[&str], Vec<u8>)) {
        let trust = &account.trusts[0];
        let (org, name) = (trust.organization.as_str(), trust.account.as_str());
        let acme = self.organization.metadata.name.clone();
        let here = acme.as_str();
        let state = StateKey {
            uid: trust.organization_uid,
            state: State::Active,
        };
        let state = state.encode().unwrap();
        put("tenancy", &["state", "organizations", org], state);
        let agreement = StoredAgreement {
            v: Format,
            organization: acme.clone(),
            inbound_access: false,
            outbound_access: true,
            update_time: trust.create_time,
            updated_by: MARKERS[0].to_owned(),
        };
        let agreement = agreement.encode().unwrap();
        put("iam", &["orgs", org, "outside", here], agreement);
        let theirs = AccountRecord {
            uid: trust.account_uid,
            owner: AccountOwner::Organization {
                org: trust.organization.clone(),
            },
            owner_uid: trust.organization_uid,
            name: trust.account.clone(),
            keys: Vec::new(),
            trusts: Vec::new(),
            ..account.clone()
        };
        let theirs = json_of(&theirs);
        put("iam", &["orgs", org, "serviceaccounts", name], theirs);
        let allowed = StoredAllowed {
            v: Format,
            account: trust.account.clone(),
            organization: acme.clone(),
            account_uid: trust.account_uid,
            reference: trust.reference.clone(),
            reference_time: trust.create_time,
            reference_by: MARKERS[0].to_owned(),
        };
        let allowed = allowed.encode().unwrap();
        put(
            "iam",
            &["orgs", org, "outsideaccounts", name, here],
            allowed,
        );
    }

    /// The keys and values it is stored as, with the operation [`Operation::sample`].
    fn rows(&self) -> BTreeMap<Key, Vec<u8>> {
        const ORG: [&str; 2] = ["organizations", "acme"];
        const WEB: [&str; 4] = ["orgs", "acme", "projects", "web"];
        let mut rows = BTreeMap::new();
        let mut put = |keyspace: &str, segs: &[&str], value: Vec<u8>| {
            rows.insert(Key::new(keyspace, segs.iter().copied()).unwrap(), value);
        };
        for (record, of, uid) in [
            (
                &ORG[..],
                json_of(&self.organization),
                self.organization.metadata.uid,
            ),
            (
                &["orgs", "acme", "folders", "sites"],
                json_of(&self.folder),
                self.folder.metadata.uid,
            ),
            (&WEB[..], json_of(&self.project), self.project.metadata.uid),
        ] {
            let state = StateKey {
                uid,
                state: State::Active,
            };
            put("tenancy", record, of);
            put(
                "tenancy",
                &[&["state"], record].concat(),
                state.encode().unwrap(),
            );
        }
        // Where the folder is, and the state of the one above it.
        let (org, uid) = (Name::new("acme").unwrap(), Uuid::from_u128(6));
        let (folder, above) = (&self.folder.metadata, &self.folder.spec.parent);
        let mut tree = FolderTree::default();
        tree.add(above.clone().unwrap(), uid, None).unwrap();
        let placed = tree.add(folder.name.clone(), folder.uid, above.clone());
        placed.unwrap();
        let (keyspace, path) = folder_tree_path(&org);
        put(keyspace, &path, tree.encode().unwrap().unwrap());
        let state = StateKey {
            uid,
            state: State::Active,
        };
        let above = above.as_ref().unwrap().as_str();
        let at = ["state", "orgs", "acme", "folders", above];
        put("tenancy", &at, state.encode().unwrap());
        if self.super_admin {
            let (site, mut first) = (passkeys::site(), passkeys::Device::es256());
            let (at, uid) = (crate::handlers::now(), self.organization.metadata.uid);
            let (code, account) = passkeys::opened(&site, &mut first, uid, at);
            let mut second = passkeys::Device::es256();
            second.id = vec![2; 32];
            let second = passkeys::passkey(&site, &second);
            let (account, _) = account.added(second, "safe", at).unwrap();
            let acme = Name::new("acme").unwrap();
            let (keyspace, path) = torngat_iam::super_admin_code_path(&acme);
            put(keyspace, &path, code.encode().unwrap());
            let (keyspace, path) = torngat_iam::super_admin_path(&acme);
            put(keyspace, &path, account.encode().unwrap());
        }
        // A local user with a passkey, and a new code that they did not use.
        let (at, of) = (crate::handlers::now(), self.organization.metadata.uid);
        let user = LocalUser::new(of, Uuid::from_u128(21), "marie", "Marie", MARKERS[0], at);
        let mut user = user.unwrap();
        if self.user_disabled {
            user = user.disabled().unwrap();
        }
        let group = LocalGroup::new(of, Uuid::from_u128(23), "ops", "Ops", MARKERS[0], at);
        let group = group.unwrap();
        if !self.group_empty {
            user = user.added_to(group.uid()).unwrap().unwrap();
        }
        let of_it = group.uid().to_string();
        let id = user.uid().to_string();
        let code = |uid, kind| {
            let lasts = EnrolmentCode::DEFAULT_TTL;
            CodeRecord::for_account(of, uid, kind, lasts, at).unwrap()
        };
        let opened = |uid| {
            let (first, record) = code(uid, CodeKind::First);
            let key = passkeys::passkey(&passkeys::site(), &passkeys::Device::es256());
            let opened = record.enrolled(&first, &Found::Nothing, key, "laptop", at);
            opened.unwrap().0.encode()
        };
        let (_, waits) = code(user.uid(), CodeKind::Recovery);
        for (kind, name, value) in [
            ("users", &id[..], user.encode()),
            ("usernames", user.name(), user.at_name()),
            ("accounts", &id, opened(user.uid())),
            ("codes", &id, waits.encode()),
            ("groups", &of_it, group.encode()),
            ("groupnames", group.name(), group.at_name()),
        ] {
            put(
                "iam",
                &["orgs", "acme", "local", kind, name],
                value.unwrap(),
            );
        }
        // Another, disabled, whom what names people names below.
        let mark = LocalUser::new(of, Uuid::from_u128(22), "mark", "Mark", MARKERS[0], at);
        let mut mark = mark.unwrap().disabled().unwrap();
        if !self.group_empty {
            mark = mark.added_to(group.uid()).unwrap().unwrap();
        }
        let named = Identity::at_home(Name::new("local").unwrap(), of, mark.uid().to_string());
        for (kind, name, value) in [
            ("users", &named.id[..], mark.encode()),
            ("usernames", mark.name(), mark.at_name()),
            ("accounts", &named.id, opened(mark.uid())),
        ] {
            let at = ["orgs", "acme", "local", kind, name];
            put("iam", &at, value.unwrap());
        }
        for (keyspace, kind, objects) in [
            ("compute", "instances", each(&self.instances)),
            ("storage", "volumes", each(&self.volumes)),
            ("images", "images", each(&self.images)),
            ("network", "networks", each(&self.networks)),
        ] {
            for (name, value) in objects {
                put(keyspace, &[&WEB[..], &[kind, &name]].concat(), value);
            }
        }
        for (keyspace, kind, objects) in [
            ("images", "images", each(&self.platform_images)),
            ("platform", "volumetypes", each(&self.volume_types)),
            (
                "platform",
                "providernetworks",
                each(&self.provider_networks),
            ),
        ] {
            for (name, value) in objects {
                put(keyspace, &[kind, &name], value);
            }
        }
        for (name, value) in each(&self.providers) {
            put("iam", &["orgs", "acme", "providers", &name], value);
        }
        // The secret of the web client of one, set for another client, by somebody no answer names.
        if let Some(provider) = self.providers.first() {
            let uid = provider.metadata.uid.to_string();
            let secret = json!({"v": 1, "platform_key": "marker-key", "sealed": "00", "binding": "00",
                "set_time": "2026-12-27T10:00:00Z", "set_by": "marker-node"});
            let at = ["orgs", "acme", "providersecrets", &uid];
            put("iam", &at, json_of(&secret));
        }
        if let Some(hold) = &self.suspension {
            put("holds", &[&["orgs"], &WEB[1..]].concat(), json_of(hold));
        }
        // An own role under a predefined one's name, with a permission that is set aside.
        let time = samples::role_binding().metadata.create_time.unwrap();
        let role = StoredRole {
            v: Format,
            uid: Uuid::from_u128(13),
            name: RoleName::new("viewer").unwrap(),
            title: "Viewer".to_owned(),
            description: "Reads networks".to_owned(),
            permissions: ["network.networks.get", "later.things.get"]
                .map(str::to_owned)
                .into(),
            create_time: time,
            created_by: MARKERS[0].to_owned(),
            update_time: time,
            updated_by: MARKERS[0].to_owned(),
        };
        let role = role.encode().unwrap().unwrap();
        put("iam", &["orgs", "acme", "roles", "viewer"], role);
        // Of its people who may be named, only in an exception: the provider can be deleted.
        let rule = samples::deny_rule();
        let mut shown = rule.spec.unwrap();
        shown.except.push(DenyPrincipal::User(named.clone()));
        let spec = NewDenyRuleSpec {
            principals: vec![DenyPrincipal::Users {}],
            except: shown.except,
            permissions: shown.permissions,
            sets: shown.sets,
            condition: None,
        };
        let rule = DenyRuleRecord {
            v: Format,
            uid: rule.metadata.uid.unwrap(),
            name: Name::new("suspension").unwrap(),
            node: rule.metadata.node.unwrap(),
            node_uid: self.project.metadata.uid,
            spec,
            create_time: time,
            created_by: MARKERS[0].to_owned(),
            condition: shown.condition.map(stored_condition),
        };
        let rule = rule.encode().unwrap();
        put("iam", &["orgs", "acme", "denyrules", "suspension"], rule);
        let one = samples::eligibility();
        let mut spec = one.spec.unwrap();
        spec.principal = Member::User(named.clone());
        spec.approvers.push(Member::User(named.clone()));
        let record = EligibilityRecord {
            v: Format,
            uid: one.metadata.uid.parse().unwrap(),
            node: one.metadata.node.unwrap(),
            node_uid: self.project.metadata.uid,
            spec,
            create_time: time,
            created_by: MARKERS[0].to_owned(),
        };
        let at = ["orgs", "acme", "eligible", &one.metadata.uid];
        put("iam", &at, record.encode().unwrap());
        let one = samples::access_request();
        let there = self.project.metadata.uid;
        let mut record = AccessRequestRecord {
            v: Format,
            uid: one.uid.parse().unwrap(),
            org_uid: self.organization.metadata.uid,
            request_time: one.request_time.unwrap(),
            kind: one.kind.unwrap(),
            asker: Actor::User(named.clone()),
            eligibility: one.eligibility,
            reason: one.reason.unwrap(),
            reference: one.reference,
            asked: one.asked.unwrap(),
            answer_by: one.answer_by.unwrap(),
            approved: one.approved,
            ended: one.ended,
        };
        record.asked.node_uid = there;
        if let Some(approved) = &mut record.approved {
            approved.node_uid = there;
        }
        if self.request_waits {
            (record.approved, record.ended) = (None, None);
            record.request_time = time::OffsetDateTime::now_utc();
            record.answer_by = record.request_time + time::Duration::HOUR;
        }
        let at = ["orgs", "acme", "requests", &one.uid];
        put("iam", &at, record.encode().unwrap());
        if let Some(limits) = self.limits.clone() {
            let Constraints {
                update_time: Some(at),
                ..
            } = samples::constraints()
            else {
                panic!("the sample has every field")
            };
            let record = ConstraintsRecord::new(limits, at, "test".to_owned());
            let value = record.encode().unwrap();
            put("iam", &["orgs", "acme", "constraints"], value);
        }
        let mut custom = CustomConstraintsRecord::default();
        let limit = samples::custom_constraint();
        custom.insert(StoredCustomConstraint {
            limit: CustomConstraint {
                name: limit.name,
                kind: limit.kind,
                on: limit.on,
                expression: limit.expression,
                message: limit.message,
            },
            language: LANGUAGE.to_owned(),
            view: VIEW,
            names: vec![MARKERS[0].to_owned()],
            depth: 4,
            nodes: 5,
            checked_with: MARKERS[0].to_owned(),
            create_time: time,
            created_by: MARKERS[0].to_owned(),
            update_time: time,
            updated_by: MARKERS[0].to_owned(),
        });
        let mut custom = custom.encode().unwrap();
        if !self.custom_constraints_read {
            custom.truncate(1);
        }
        put("iam", &["orgs", "acme", "customlimits"], custom);
        let tag = samples::tag_key();
        let value = |v: TagValue| StoredTagValue {
            uid: v.uid,
            name: v.name,
            description: v.description,
        };
        let tag = StoredTagKey {
            v: Format,
            uid: tag.uid.unwrap(),
            name: tag.name,
            description: tag.description,
            values: tag.values.into_iter().map(value).collect(),
            create_time: time,
            created_by: MARKERS[0].to_owned(),
        };
        put(
            "iam",
            &["orgs", "acme", "tag-keys", "env"],
            tag.encode().unwrap(),
        );
        let outside = samples::external_agreement();
        let agreement = StoredAgreement {
            v: Format,
            organization: outside.name,
            inbound_access: outside.inbound_access.unwrap(),
            outbound_access: outside.outbound_access.unwrap(),
            update_time: time,
            updated_by: MARKERS[0].to_owned(),
        };
        put(
            "iam",
            &["orgs", "acme", "outside", "partner"],
            agreement.encode().unwrap(),
        );
        let tags = Tags::from([(tag.uid, tag.values[0].uid)]);
        for (of, uid) in [
            (&WEB[..2], self.organization.metadata.uid),
            (&WEB[..], self.project.metadata.uid),
        ] {
            if !self.bindings {
                break;
            }
            let tags = encode_tags(uid, &tags, MARKERS[0], time).unwrap();
            put("iam", &[of, &["tags"]].concat(), tags);
        }
        let acme = Node::Organization {
            org: Name::new("acme").unwrap(),
        };
        let sites = Node::Folder {
            org: Name::new("acme").unwrap(),
            folder: self.folder.metadata.name.clone(),
        };
        for (of, node, uid) in [
            (&WEB[..2], acme, self.organization.metadata.uid),
            (
                &["orgs", "acme", "folders", "sites"],
                sites,
                self.folder.metadata.uid,
            ),
            (
                &WEB[..],
                samples::role_binding().metadata.node,
                self.project.metadata.uid,
            ),
        ] {
            if !self.bindings {
                break;
            }
            let RoleBinding { metadata, spec, .. } = samples::role_binding();
            let spec = spec.unwrap();
            let mut stored = BindingRecord {
                v: Format,
                uid: metadata.uid.parse().unwrap(),
                node,
                node_uid: Some(uid),
                role: spec.role,
                role_owner: spec.role_owner,
                role_uid: spec.role_uid,
                principal: spec.principal,
                create_time: metadata.create_time.unwrap(),
                created_by: metadata.created_by.unwrap(),
                origin: Origin::Direct,
                request: None,
                condition: spec.condition.map(stored_condition),
            };
            let mut put_stored = |b: &BindingRecord| {
                let value = b.encode().unwrap().unwrap();
                put(
                    "iam",
                    &[of, &["bindings", &b.uid.to_string()]].concat(),
                    value,
                );
            };
            put_stored(&stored);
            stored.uid = Uuid::from_u128(12);
            stored.role = RoleName::new("viewer").unwrap();
            // To the organization's own person of the name, as a request can give it.
            if let torngat_api::iam::Principal::User(who) = &mut stored.principal {
                (who.organization, who.organization_uid) = (None, None);
            }
            (stored.role_owner, stored.role_uid) = (None, None);
            stored.condition = None;
            put_stored(&stored);
            stored.uid = Uuid::from_u128(14);
            stored.principal = torngat_api::iam::Principal::User(named.clone());
            put_stored(&stored);
        }
        let ServiceAccount {
            metadata,
            spec,
            status,
        } = samples::service_account();
        let spec = spec.unwrap();
        let account = AccountRecord {
            v: Format,
            uid: metadata.uid.unwrap(),
            owner: AccountOwner::Organization {
                org: Name::new("acme").unwrap(),
            },
            owner_uid: self.organization.metadata.uid,
            name: metadata.name,
            disabled: spec.disabled,
            usable_from: spec.usable_from,
            // Stored as it is shown.
            keys: serde_json::from_slice(&json_of(&status.keys)).unwrap(),
            create_time: metadata.create_time.unwrap(),
            created_by: metadata.created_by.unwrap(),
            trusts: status.trusts.into_iter().map(stored_trust).collect(),
        };
        self.trusted(&account, &mut put);
        let key = &account.keys[0];
        let (_, hex) = key.fingerprint.split_once(':').unwrap();
        let mut put_iam = |family: &str, name: &[&str], value: Vec<u8>| {
            put("iam", &[&WEB[..2], &[family], name].concat(), value);
        };
        put_iam("serviceaccounts", &["app"], json_of(&account));
        let (first, last) = hex.split_at(32);
        put_iam(
            "accountkeys",
            &[first, last],
            json_of(&account.key_record(key)),
        );
        let count = AccountKeyCount { v: Format, keys: 1 };
        put_iam("accountkeycount", &[], json_of(&count));
        let allowed = samples::allowed_outside();
        let record = StoredAllowed {
            v: Format,
            account: account.name.clone(),
            organization: allowed.name,
            account_uid: account.uid,
            reference: allowed.reference.unwrap(),
            reference_time: time,
            reference_by: MARKERS[0].to_owned(),
        };
        let record = record.encode().unwrap();
        put_iam("outsideaccounts", &["app", "partner"], record);
        let mut op = Operation::sample();
        op.project_uid = Some(self.project.metadata.uid);
        let id = op.id.to_string();
        put(
            "ops",
            &[&["operations"], &WEB[..], &[&id]].concat(),
            json_of(&op),
        );
        rows
    }
}

/// What is sent to a route, and what is stored then.
struct Ask {
    on: Stored,
    query: String,
    body: String,
}

fn ask(on: Stored, query: &str, body: impl ToString) -> Ask {
    Ask {
        on,
        query: query.to_owned(),
        body: body.to_string(),
    }
}

/// A route's requests.
struct Row {
    /// The pinned list of what its answer may hold.
    shown: BTreeSet<String>,
    /// Exactly what the answer holds of it, where it is of stored objects.
    all: Option<BTreeSet<String>>,
    /// The request it answers with `200`.
    ok: Option<Ask>,
    /// Requests of its own that it refuses, and the status each gets.
    refused: Vec<(u16, Ask)>,
}

impl Row {
    fn new(shown: &[&[&str]], ok: Ask) -> Self {
        Self {
            shown: set(&shown.concat()),
            all: None,
            ok: Some(ok),
            refused: Vec::new(),
        }
    }

    /// Answers `objects`, stored so, each with all of its fields that are shown.
    fn of(mut self, objects: &[impl Serialize]) -> Self {
        let objects = objects.iter().map(|o| serde_json::to_value(o).unwrap());
        let stored: BTreeSet<_> = objects.flat_map(|o| paths(&o)).collect();
        let hidden: Vec<_> = stored.difference(&self.shown).collect();
        assert!(!hidden.is_empty(), "nothing stored that is not shown");
        self.all = Some(stored.intersection(&self.shown).cloned().collect());
        self
    }

    fn refuses(mut self, status: u16, ask: Ask) -> Self {
        self.refused.push((status, ask));
        self
    }
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|p| (*p).to_owned()).collect()
}

/// The requests of a kind's five routes that are alike: `None` for a delete, which each kind has
/// its own rules for.
fn alike<S: Serialize, St: Serialize>(
    verb: Verb,
    single: bool,
    shown: &[&str],
    objects: &[Object<S, St>],
    (new, spec): (&str, Value),
) -> Option<Row> {
    let row = |ok| Row::new(&[samples::META_SHOWN, shown], ok);
    let sent = json!({"spec": spec, "labels": {"env": "dev"}});
    let stale = crate::revision::etag(testing::cluster(), 1).0;
    let labels = json!({"labels": {"env": "dev"}});
    let changed = json!({"labels": {"env": "dev"}, "etag": stale});
    Some(match (verb, single) {
        (Verb::Get, true) => row(ask(Stored::whole(), "", "")).of(&objects[..1]),
        (Verb::Get, false) => row(ask(Stored::whole(), "page_size=1", "")).of(objects),
        (Verb::Post, false) => row(ask(Stored::live(), &format!("{new}=new"), &sent)).refuses(
            409,
            ask(
                Stored::live(),
                &format!("{new}={}", objects[0].metadata.name),
                &sent,
            ),
        ),
        (Verb::Patch, true) => row(ask(Stored::live(), "", labels))
            .refuses(409, ask(Stored::live(), "", changed))
            .refuses(400, ask(Stored::live(), "", "{")),
        _ => return None,
    })
}

/// The requests of `route`. `None`: nobody wrote them.
fn row(route: &Route) -> Option<Row> {
    let whole = Stored::whole();
    let single = route.path.ends_with('}');
    let below = |collection: &str| {
        let rest = route.path.strip_prefix(PROJECT);
        let rest = rest.and_then(|r| r.strip_prefix(collection));
        rest.is_some_and(|r| r.is_empty() || (single && r.matches('/').count() == 1))
    };
    let operation = |ok| Row::new(&[samples::OPERATION_SHOWN], ok);
    let nothing = |ok| Row::new(&[&[""]], ok);
    let live = Stored::live;
    let with = Stored::with;
    let stale = {
        let etag = crate::revision::etag(testing::cluster(), 1).0;
        format!("etag=%22{}%22", etag.trim_matches('"'))
    };

    if below("/instances") {
        let new = ("instance_id", json!({"vcpus": 1, "memory_mib": 512}));
        let no_disks = json!({"spec": {"disks": []}});
        return Some(match route.verb {
            // A start: of one that is stopped, with no operation open.
            Verb::Post if single => {
                let stopped = with(|s| {
                    s.instances[0].spec.power_state = PowerState::Stopped;
                    s.instances[0].status.pending_operation = None;
                    s.instances[0].status.start_asked = false;
                });
                operation(ask(stopped, "", "")).refuses(409, ask(live(), "", ""))
            }
            Verb::Post => {
                let sent = json!({"spec": new.1});
                let id = Uuid::from_u128(9);
                let query = format!("instance_id=new&request_id={id}");
                operation(ask(live(), &query, &sent))
                    .refuses(409, ask(live(), "instance_id=vm", &sent))
            }
            Verb::Delete => operation(ask(live(), "", "")).refuses(409, ask(live(), &stale, "")),
            verb => {
                let shown = samples::INSTANCE_SHOWN;
                let row = alike(verb, single, shown, &whole.instances, new)?;
                match verb {
                    // Its disks do not change while it runs on its node.
                    Verb::Patch => row.refuses(400, ask(live(), "", no_disks)),
                    _ => row,
                }
            }
        });
    }
    if below("/volumes") {
        let shown = samples::VOLUME_SHOWN;
        let new = ("volume_id", json!({"volume_type": "fast", "size_gib": 1}));
        if route.verb == Verb::Delete {
            let free = with(|s| {
                s.volumes[0].spec.delete_protection = false;
                s.volumes[0].status.attached_to = None;
                // Only one that is being deleted has it.
                s.volumes[0].status.pending_operation = None;
            });
            let attached = with(|s| s.volumes[0].spec.delete_protection = false);
            return Some(
                operation(ask(free, "", ""))
                    .refuses(400, ask(live(), "", ""))
                    .refuses(400, ask(attached, "", ""))
                    .refuses(409, ask(live(), &stale, "")),
            );
        }
        // Below what it was given, which is not said.
        let smaller = json!({"spec": {"volume_type": "fast", "size_gib": 11}});
        let more = json!({"spec": {"volume_type": "fast", "size_gib": 200}});
        let row = alike(route.verb, single, shown, &whole.volumes, new)?;
        return Some(match route.verb {
            Verb::Patch => row.refuses(400, ask(live(), "", smaller)),
            Verb::Post => {
                let over = ask(Stored::limited(), "volume_id=new", more);
                row.refuses(400, over)
            }
            _ => row,
        });
    }
    if below("/images") {
        let shown = samples::IMAGE_SHOWN;
        let source = &whole.images[0].spec.source;
        let new = ("image_id", json!({"volume_type": "fast", "source": source}));
        if route.verb == Verb::Delete {
            let copied = with(|s| s.volumes[0].status.filled = false);
            return Some(
                operation(ask(live(), "", ""))
                    .refuses(400, ask(copied, "", ""))
                    .refuses(409, ask(live(), &stale, "")),
            );
        }
        if route.verb == Verb::Post && !single {
            let sent = json!({"spec": new.1, "labels": {"env": "dev"}});
            let query = format!("image_id=new&request_id={}", Uuid::from_u128(9));
            return Some(
                operation(ask(live(), &query, &sent))
                    .refuses(409, ask(live(), "image_id=debian", &sent)),
            );
        }
        return alike(route.verb, single, shown, &whole.images, new);
    }
    if below("/networks") {
        let shown = samples::NETWORK_SHOWN;
        let new = ("network_id", json!({"private": {"cidr": "10.0.0.0/24"}}));
        if route.verb == Verb::Delete {
            let unused = with(|s| {
                s.instances.clear();
                s.networks[0].status.allocations.clear();
            });
            return Some(
                nothing(ask(unused, "", ""))
                    .refuses(400, ask(live(), "", ""))
                    .refuses(409, ask(live(), &stale, "")),
            );
        }
        return alike(route.verb, single, shown, &whole.networks, new);
    }

    if matches!(route.path, PROVIDERS | PROVIDER) {
        let apart = samples::IDENTITY_PROVIDER_APART;
        let shown = &[samples::IDENTITY_PROVIDER_SHOWN, apart].concat();
        let spec = json!({"issuer": "https://other.example", "audiences": ["torngat"]});
        if route.verb == Verb::Delete {
            let enabled = with(|s| s.providers[0].spec.disabled = false);
            return Some(
                nothing(ask(with(|s| s.bindings = false), "", ""))
                    .refuses(400, ask(live(), "", ""))
                    .refuses(400, ask(enabled, "", ""))
                    .refuses(409, ask(live(), &stale, "")),
            );
        }
        if route.verb == Verb::Post && single {
            let etag = json!({"etag": "a"});
            let stop = ask(live(), "", "");
            return Some(
                Row::new(&[samples::META_SHOWN, shown], stop).refuses(400, ask(live(), "", etag)),
            );
        }
        let new = ("identity_provider_id", spec);
        let mut row = alike(route.verb, single, shown, &whole.providers, new)?;
        if let Some(all) = &mut row.all {
            all.extend(set(apart));
        }
        return Some(row);
    }

    // An item, alone or in a list that says nothing of the other.
    let item = |shown| {
        let query = if single { "" } else { "page_size=1" };
        Row::new(
            &[samples::CATALOG_META_SHOWN, shown],
            ask(live(), query, ""),
        )
    };
    match route.path {
        "/v1/orgs/{org}/catalog/images" | "/v1/orgs/{org}/catalog/images/{image}" => {
            return Some(item(samples::CATALOG_IMAGE_SHOWN).of(&whole.platform_images));
        }
        "/v1/orgs/{org}/catalog/volumeTypes" | "/v1/orgs/{org}/catalog/volumeTypes/{type}" => {
            return Some(item(samples::CATALOG_VOLUME_TYPE_SHOWN).of(&whole.volume_types));
        }
        "/v1/orgs/{org}/catalog/networks" | "/v1/orgs/{org}/catalog/networks/{network}" => {
            return Some(item(samples::CATALOG_NETWORK_SHOWN).of(&whole.provider_networks));
        }
        _ => {}
    }

    if route.path.starts_with("/v1/orgs/{org}/roles") {
        let row = |ok| Row::new(&[samples::ROLE_SHOWN], ok);
        let asked = json!({"title": "New", "permissions": ["network.networks.get"]});
        let stale_too =
            json!({"title": "New", "etag": crate::revision::etag(testing::cluster(), 1)});
        return Some(match route.verb {
            Verb::Get => {
                // Who made it is not said, and it can be read.
                let mut all = set(samples::ROLE_SHOWN);
                for not in ["created_by", "updated_by", "unreadable"] {
                    assert!(all.remove(not), "{not}");
                }
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            Verb::Post => row(ask(live(), "role_id=new", &asked))
                .refuses(400, ask(live(), "role_id=new", "{"))
                .refuses(409, ask(live(), "role_id=viewer", &asked)),
            Verb::Patch => row(ask(live(), "", &asked))
                .refuses(400, ask(live(), "", "{"))
                .refuses(409, ask(live(), "", stale_too)),
            Verb::Delete => nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route.path.starts_with("/v1/orgs/{org}/denyRules") {
        let row = |ok| Row::new(&[samples::DENY_RULE_SHOWN], ok);
        let asked = json!({
            "node": {"kind": "organization", "org": "acme"},
            "spec": {"principals": [{"kind": "all"}], "sets": ["changes"]},
        });
        return Some(match route.verb {
            Verb::Get => {
                // The stored one is about every user.
                let mut all = set(samples::DENY_RULE_SHOWN);
                let about = |p: &String| p.starts_with("spec.principals[].");
                all.retain(|p| !about(p) || p.ends_with("[].kind"));
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            Verb::Post => row(ask(live(), "deny_rule_id=new", &asked))
                .refuses(400, ask(live(), "deny_rule_id=new", "{"))
                .refuses(409, ask(live(), "deny_rule_id=suspension", &asked)),
            Verb::Delete => nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route.path.starts_with("/v1/orgs/{org}/eligibilities") {
        let row = |ok| Row::new(&[samples::ELIGIBILITY_SHOWN], ok);
        let named = |id: &str| json!({"kind": "user", "provider": "corp", "id": id});
        let asked = json!({
            "node": {"kind": "organization", "org": "acme"},
            "spec": {
                "role": "viewer", "max_seconds": 3600,
                "principal": named("ann"), "approvers": [named("bob")],
            },
        });
        let enabled = with(|s| s.providers[0].spec.disabled = false);
        return Some(match route.verb {
            Verb::Get => Row {
                all: Some(set(samples::ELIGIBILITY_SHOWN)),
                ..row(ask(live(), "", ""))
            },
            Verb::Post => row(ask(enabled, "", &asked))
                .refuses(400, ask(live(), "", &asked))
                .refuses(400, ask(live(), "", "{")),
            Verb::Delete => nothing(ask(live(), "", "")),
            _ => return None,
        });
    }

    if route.path.starts_with("/v1/orgs/{org}/accessRequests") {
        let row = |ok| Row::new(&[samples::ACCESS_REQUEST_SHOWN], ok);
        let by = Uuid::from_u128(19);
        let asked = json!({"eligibility": by, "reason": "the disk is full"});
        let one = route.path.ends_with("/{request}");
        return Some(match (route.verb, one) {
            (Verb::Get, _) => Row {
                all: Some(set(samples::ACCESS_REQUEST_SHOWN)),
                ..row(ask(live(), "", ""))
            },
            // An eligibility names a person, and this walk is an administrator's key: what who asks is
            // answered is in `only_the_eligible_ask`.
            (Verb::Post, false) => Row {
                ok: None,
                ..row(ask(live(), "", ""))
                    .refuses(403, ask(live(), "", &asked))
                    .refuses(400, ask(live(), "", "{"))
            },
            (Verb::Post, true) => {
                row(ask(with(|s| s.request_waits = true), "", "")).refuses(400, ask(live(), "", ""))
            }
            _ => return None,
        });
    }

    if route.path.contains("/tagBindings") {
        let row = |ok| Row::new(&[samples::TAG_BINDING_SHOWN], ok);
        let prod = json!({"key": "env", "value": "prod"});
        return Some(match route.verb {
            Verb::Get => {
                let mut all = set(samples::TAG_BINDING_SHOWN);
                if !route.path.starts_with(PROJECT) {
                    all.remove("node.project");
                }
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            Verb::Post => row(ask(live(), "", prod))
                .refuses(400, ask(live(), "", "{"))
                .refuses(400, ask(live(), "", json!({"key": "env", "value": "none"}))),
            Verb::Delete if single => nothing(ask(live(), "", "")),
            Verb::Delete => nothing(ask(live(), "all=true", "")).refuses(400, ask(live(), "", "")),
            _ => return None,
        });
    }

    if route.path.starts_with("/v1/orgs/{org}/tagKeys") {
        let row = |ok| Row::new(&[samples::TAG_KEY_SHOWN], ok);
        let (there, new) = if route.path.ends_with("/values") {
            ("prod", "dev")
        } else {
            ("env", "tier")
        };
        return Some(match route.verb {
            Verb::Get => {
                // It can be read.
                let mut all = set(samples::TAG_KEY_SHOWN);
                assert!(all.remove("unreadable"));
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            Verb::Post => row(ask(live(), "", json!({ "name": new })))
                .refuses(400, ask(live(), "", "{"))
                .refuses(409, ask(live(), "", json!({ "name": there }))),
            Verb::Delete => nothing(ask(with(|s| s.bindings = false), "", ""))
                .refuses(400, ask(live(), "", ""))
                .refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route
        .path
        .starts_with("/v1/orgs/{org}/externalOrganizations")
    {
        let row = |ok| Row::new(&[samples::EXTERNAL_AGREEMENT_SHOWN], ok);
        // It can be read.
        let mut all = set(samples::EXTERNAL_AGREEMENT_SHOWN);
        assert!(all.remove("unreadable"));
        let row = |ok| Row {
            all: Some(all.clone()),
            ..row(ok)
        };
        let asked = json!({"inbound_access": true, "outbound_access": true});
        let mut stale_too = asked.clone();
        stale_too["etag"] = json!(crate::revision::etag(testing::cluster(), 1));
        return Some(match route.verb {
            Verb::Get => row(ask(live(), "", "")),
            Verb::Put => row(ask(live(), "", asked))
                .refuses(400, ask(live(), "", "{"))
                .refuses(409, ask(live(), "", stale_too)),
            Verb::Delete => nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    // What a predefined role has: nothing of it is stored.
    if route.path.starts_with("/v1/roles") {
        let query = if single { "" } else { "page_size=1" };
        let mut row = Row::new(&[samples::ROLE_SHOWN], ask(live(), query, ""));
        let has = [
            "description",
            "granted_on[]",
            "name",
            "permissions[]",
            "title",
        ];
        row.all = Some(set(&has));
        return (route.verb == Verb::Get).then_some(row);
    }

    if route.path == "/v1/orgs/{org}/constraints" {
        let row = |ok| Row::new(&[samples::CONSTRAINTS_SHOWN], ok);
        let etag = |revision| crate::revision::etag(testing::cluster(), revision);
        let sent = |etag| json!({"spec": {}, "etag": etag});
        return Some(match route.verb {
            Verb::Get => {
                let mut row = row(ask(Stored::limited(), "", ""));
                let mut all = row.shown.clone();
                all.remove("unreadable");
                row.all = Some(all);
                row
            }
            Verb::Put => row(ask(live(), "", sent(etag(0))))
                .refuses(400, ask(live(), "", json!({"spec": {}})))
                .refuses(409, ask(Stored::limited(), "", sent(etag(1)))),
            _ => return None,
        });
    }

    if route.path == "/v1/orgs/{org}/policy:troubleshoot" {
        let on = json!({"kind": "project", "org": "acme", "project": "web"});
        let asked = |provider: &str| {
            let who = json!({"kind": "user", "provider": provider, "id": "ann"});
            json!({"principal": who, "permission": "network.networks.create", "node": on})
        };
        // Of nobody with a `user_name`: `what_is_told_of_a_local_user_is_what_their_own_request_gets`.
        let mut row = Row::new(&[TROUBLESHOT], ask(live(), "", asked("corp")));
        let of_binding = samples::ROLE_BINDING_SHOWN.iter();
        let of_binding = of_binding.map(|p| format!("role_bindings[].role_binding.{p}"));
        row.shown.extend(of_binding);
        return Some(row.refuses(400, ask(live(), "", asked("none"))));
    }

    if route.path == "/v1/orgs/{org}/constraints/custom:test" {
        let spec = json!({"volume_type": "fast", "size_gib": 1});
        let sent = json!({
            "expression": "true", "project": {"name": "web"},
            "object": {"volume": {"name": "new", "spec": spec}},
        });
        let row = Row::new(&[&["result"]], ask(live(), "", sent));
        return Some(row.refuses(400, ask(live(), "", json!({"expression": "true"}))));
    }

    if route.path.starts_with("/v1/orgs/{org}/constraints/custom") {
        let row = |ok| Row::new(&[samples::CUSTOM_CONSTRAINT_SHOWN], ok);
        let sent = json!({
            "kind": "volume", "on": ["create"], "expression": "true", "message": "Yes.",
        });
        let stale_too = json!({"etag": crate::revision::etag(testing::cluster(), 1)});
        let unread = || with(|s| s.custom_constraints_read = false);
        return Some(match route.verb {
            Verb::Get => {
                let row = row(ask(live(), "", "")).refuses(503, ask(unread(), "", ""));
                Row {
                    all: Some(row.shown.clone()),
                    ..row
                }
            }
            Verb::Post => row(ask(live(), "custom_constraint_id=new", &sent))
                .refuses(400, ask(live(), "custom_constraint_id=new", "{"))
                .refuses(409, ask(live(), "custom_constraint_id=prod-size", &sent)),
            Verb::Patch => row(ask(live(), "", json!({"expression": "true"})))
                .refuses(400, ask(live(), "", json!({"kind": "volume"})))
                .refuses(409, ask(live(), "", stale_too)),
            Verb::Delete if single => {
                nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, ""))
            }
            Verb::Delete => nothing(ask(unread(), "", "")).refuses(400, ask(live(), "", "")),
            _ => return None,
        });
    }

    if route.path == "/v1/orgs/{org}/superAdmin" {
        // There is none. What is told of one: `an_empty_organization_gets_its_super_admin`.
        let none = ["passkeys"];
        let shown = [samples::SUPER_ADMIN_ACCOUNT_SHOWN, &none];
        let mut row = Row::new(&shown, ask(with(|s| s.super_admin = false), "", ""));
        row.all = Some(set(&["changes", "passkeys", "state", "uses"]));
        return (route.verb == Verb::Get).then_some(row);
    }

    if route.path.ends_with("/quota") {
        let of_project = route.path.contains("{project}");
        let shown = match of_project {
            true => samples::PROJECT_QUOTA_SHOWN,
            false => samples::ORGANIZATION_QUOTA_SHOWN,
        };
        // It has no limits of its own, and is over none.
        let none = ["limits"];
        let mut row = Row::new(&[shown, &none], ask(live(), "", ""));
        let all = shown
            .iter()
            .filter(|f| !f.starts_with("limits.") && !["over[]", "unreadable"].contains(f));
        row.all = Some(set(&all.chain(&none).copied().collect::<Vec<_>>()));
        // A project's are set too, and taken off: the answer is what a read of it says then.
        let etag = |revision| crate::revision::etag(testing::cluster(), revision);
        let put = |revision| json!({"limits": {}, "etag": etag(revision)});
        return match (route.verb, of_project) {
            (Verb::Get, _) => Some(row),
            (Verb::Put, true) => {
                row.ok = Some(ask(live(), "", put(0)));
                let none = json!({"limits": {"projects": 1}, "etag": etag(0)});
                let row = row.refuses(400, ask(live(), "", none));
                Some(row.refuses(409, ask(live(), "", put(1))))
            }
            (Verb::Delete, true) => Some(row),
            _ => None,
        };
    }

    if route.path == crate::super_admin::REMOVE {
        let of = |name: &str| ask(live(), "", json!({"name": name}));
        let row = nothing(of("safe")).refuses(404, of("cellar"));
        return Some(row.refuses(400, ask(live(), "", "{}")));
    }

    if route.path.ends_with("/policy") {
        // The project is in the folder.
        let of_folder = ["bindings[].metadata.node.folder", "node.folder"];
        let of_folder = match &route.path {
            path if path.starts_with(FOLDER) => &of_folder[..],
            path if path.starts_with(PROJECT) => &of_folder[..1],
            _ => &[],
        };
        let shown = [samples::POLICY_SHOWN, of_folder];
        let mut row = Row::new(&shown, ask(live(), "", ""));
        let mut all = row.shown.clone();
        all.remove("bindings[].metadata.request");
        if !route.path.starts_with(PROJECT) {
            all.remove("node.project");
            all.remove("bindings[].metadata.node.project");
        }
        row.all = Some(all);
        return (route.verb == Verb::Get).then_some(row);
    }

    if route.path.contains("/roleBindings") {
        let of_folder: &[_] = match route.path.starts_with(FOLDER) {
            true => &["metadata.node.folder"],
            false => &[],
        };
        let shown = [samples::ROLE_BINDING_SHOWN, of_folder];
        let row = |ok| Row::new(&shown, ok);
        let give = |id: &str| {
            let principal = json!({"kind": "user", "provider": "corp", "id": id});
            json!({"spec": {"role": "viewer", "principal": principal}})
        };
        let enabled = || with(|s| s.providers[0].spec.disabled = false);
        return Some(match route.verb {
            Verb::Get => {
                let mut all = set(&shown.concat());
                // `an_approval_s_role_binding_names_its_request`.
                all.remove("metadata.request");
                // The one read by its id is of somebody of another organization, who has no name here.
                if route.path.ends_with("/{binding}") {
                    all.remove("status.user_name");
                }
                if !route.path.starts_with(PROJECT) {
                    all.remove("metadata.node.project");
                }
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            Verb::Post => row(ask(enabled(), "", give("bob")))
                .refuses(400, ask(live(), "", give("bob")))
                .refuses(400, ask(enabled(), "", "{"))
                .refuses(409, ask(enabled(), "", give("ann"))),
            Verb::Delete => nothing(ask(live(), "", "")),
            _ => return None,
        });
    }

    if route
        .path
        .contains("/serviceAccounts/{account}/externalOrganizations")
    {
        // It can be read.
        let mut all = set(samples::ALLOWED_EXTERNAL_SHOWN);
        assert!(all.remove("unreadable"));
        let row = |ok| Row {
            all: Some(all.clone()),
            ..Row::new(&[samples::ALLOWED_EXTERNAL_SHOWN], ok)
        };
        let seen = json!({"etag": crate::revision::etag(testing::cluster(), 1)});
        return Some(match route.verb {
            Verb::Get => row(ask(live(), "", "")),
            Verb::Put | Verb::Post => row(ask(live(), "", "{}"))
                .refuses(400, ask(live(), "", "{"))
                .refuses(409, ask(live(), "", seen)),
            Verb::Delete => nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route.path == ACCOUNT_TRUST {
        let of_trust = samples::SERVICE_ACCOUNT_SHOWN.iter();
        let of_trust = of_trust.filter_map(|s| s.strip_prefix("status.trusts[]."));
        let of_trust: Vec<_> = of_trust.collect();
        let asked = json!({"reference": samples::account_trust().reference});
        let mut stale_too = asked.clone();
        stale_too["etag"] = json!(crate::revision::etag(testing::cluster(), 1));
        return Some(match route.verb {
            Verb::Put => Row::new(&[&of_trust], ask(live(), "", asked))
                .refuses(400, ask(live(), "", "{"))
                .refuses(400, ask(live(), "", json!({"reference": "0".repeat(32)})))
                .refuses(409, ask(live(), "", stale_too)),
            Verb::Delete => nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route.path.starts_with("/v1/orgs/{org}/users") {
        let row = |ok| Row::new(&[samples::USER_SHOWN], ok);
        let (new, taken) = ("user_id=new", "user_id=marie");
        return Some(match (route.verb, single) {
            (Verb::Get, _) => {
                let mut all = set(samples::USER_SHOWN);
                // Nobody signed in with it.
                all.remove("status.passkeys[].last_use_time");
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            (Verb::Post, false) => {
                let of_user = samples::USER_SHOWN.iter().map(|s| format!("user.{s}"));
                Row {
                    shown: of_user.chain(["code".to_owned()]).collect(),
                    ..row(ask(live(), new, "{}"))
                }
                .refuses(400, ask(live(), new, "{"))
                .refuses(400, ask(live(), new, json!({"code_ttl_seconds": 1})))
                .refuses(409, ask(live(), taken, "{}"))
            }
            (Verb::Post, true) => row(ask(live(), "", "{}")).refuses(400, ask(live(), "", "{")),
            (Verb::Patch, _) => {
                let named = |name: &str| json!({"spec": {"display_name": name}});
                row(ask(live(), "", named("Marie T.")))
                    .refuses(400, ask(live(), "", "{"))
                    .refuses(400, ask(live(), "", named("a\nb")))
            }
            (Verb::Delete, _) => nothing(ask(with(|s| s.user_disabled = true), "", ""))
                .refuses(400, ask(live(), "", ""))
                .refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route.path.starts_with("/v1/orgs/{org}/groups") {
        let row = |ok| Row::new(&[samples::GROUP_SHOWN], ok);
        let named = |name: &str| json!({"spec": {"display_name": name}});
        return Some(match (route.verb, single) {
            (Verb::Get, _) if route.path.ends_with("/members") => {
                Row::new(&[samples::GROUP_MEMBER_SHOWN], ask(live(), "", ""))
            }
            (Verb::Get, _) => row(ask(live(), "", "")),
            (Verb::Post, false) => row(ask(live(), "group_id=new", "{}"))
                .refuses(400, ask(live(), "group_id=new", "{"))
                .refuses(400, ask(live(), "group_id=new", named("a\nb")))
                .refuses(409, ask(live(), "group_id=ops", "{}")),
            (Verb::Post, true) => row(ask(live(), "", json!({"user": "marie"})))
                .refuses(400, ask(live(), "", "{"))
                .refuses(400, ask(live(), "", json!({"user": "nobody"}))),
            (Verb::Patch, _) => row(ask(live(), "", named("Operations")))
                .refuses(400, ask(live(), "", "{"))
                .refuses(400, ask(live(), "", named("a\nb"))),
            (Verb::Delete, _) => nothing(ask(with(|s| s.group_empty = true), "", ""))
                .refuses(400, ask(live(), "", ""))
                .refuses(409, ask(live(), &stale, "")),
            _ => return None,
        });
    }

    if route.path.contains("/serviceAccounts") {
        let row = |ok| Row::new(&[samples::SERVICE_ACCOUNT_SHOWN], ok);
        let key = |name: &str, byte: &str| {
            let fingerprint = format!("torngatk1-sha256:{}", byte.repeat(32));
            json!({"name": name, "fingerprint": fingerprint})
        };
        let disabled = |disabled: bool| json!({"spec": {"disabled": disabled}});
        let mut changed = disabled(false);
        changed["etag"] = json!(crate::revision::etag(testing::cluster(), 1).0);
        return Some(match (route.verb, route.path.contains("/keys")) {
            (Verb::Get, _) => {
                let mut all = set(samples::SERVICE_ACCOUNT_SHOWN);
                all.remove("metadata.owner.project");
                // Of one that cannot be read alone (`an_account_that_cannot_be_read_can_be_deleted`).
                all.remove("status.unreadable");
                Row {
                    all: Some(all),
                    ..row(ask(live(), "", ""))
                }
            }
            (Verb::Post, false) => row(ask(live(), "service_account_id=new", "{}"))
                .refuses(400, ask(live(), "service_account_id=new", "{"))
                .refuses(409, ask(live(), "service_account_id=app", "{}")),
            (Verb::Patch, _) => row(ask(live(), "", disabled(true)))
                .refuses(400, ask(live(), "", disabled(false)))
                .refuses(409, ask(live(), "", changed)),
            (Verb::Post, true) => {
                let of_key = samples::SERVICE_ACCOUNT_SHOWN.iter();
                let of_key = of_key.filter_map(|s| s.strip_prefix("status.keys[]."));
                let of_key: Vec<_> = of_key.collect();
                Row::new(&[&of_key], ask(live(), "", key("next", "01")))
                    .refuses(400, ask(live(), "", "{"))
                    .refuses(409, ask(live(), "", key("ci", "0f")))
                    .refuses(409, ask(live(), "", key("ci", "01")))
            }
            (Verb::Delete, true) => nothing(ask(live(), "", "")),
            (Verb::Delete, false) => {
                nothing(ask(live(), "", "")).refuses(409, ask(live(), &stale, ""))
            }
            _ => return None,
        });
    }

    let new = ("project_id", json!({}));
    let projects = [whole.project];
    let console = |ok| Row {
        ok,
        ..nothing(ask(live(), "", ""))
    };
    let nowhere = || with(|s| s.instances[0].status.node = None);
    let image = [samples::META_SHOWN, samples::IMAGE_SHOWN];
    Some(match (route.verb, route.path) {
        (Verb::Get | Verb::Patch, "/v1/orgs/{org}") => {
            let shown = samples::ORGANIZATION_SHOWN;
            let new = ("organization_id", json!({}));
            alike(route.verb, single, shown, &[whole.organization], new)?
        }
        (Verb::Get | Verb::Post, "/v1/orgs/{org}/folders") | (Verb::Get | Verb::Patch, FOLDER) => {
            let new = ("folder_id", json!({}));
            alike(
                route.verb,
                single,
                samples::FOLDER_SHOWN,
                &[whole.folder],
                new,
            )?
        }
        (Verb::Post, FOLDER | PROJECT) => {
            let shown = match route.path {
                FOLDER => samples::FOLDER_SHOWN,
                _ => samples::PROJECT_SHOWN,
            };
            let to = json!({"parent": null});
            let old = crate::revision::etag(testing::cluster(), 1).0;
            let changed = json!({"parent": null, "etag": old});
            Row::new(&[samples::META_SHOWN, shown], ask(live(), "", to))
                .refuses(400, ask(live(), "", json!({})))
                .refuses(404, ask(live(), "", json!({"parent": "none"})))
                .refuses(409, ask(live(), "", changed))
        }
        (Verb::Delete, FOLDER) => {
            let empty = || with(|s| s.project.spec.parent = None);
            let uid = format!("uid={}", whole.folder.metadata.uid);
            let other = format!("uid={}", Uuid::from_u128(9));
            Row::new(&[&[""], samples::DELETED_SHOWN], ask(empty(), &uid, ""))
                .refuses(400, ask(empty(), "", ""))
                .refuses(400, ask(live(), &uid, ""))
                .refuses(409, ask(empty(), &other, ""))
                .refuses(409, ask(empty(), &format!("{uid}&{stale}"), ""))
        }
        (Verb::Get | Verb::Post, "/v1/orgs/{org}/projects")
        | (Verb::Get | Verb::Patch, PROJECT) => {
            alike(route.verb, single, samples::PROJECT_SHOWN, &projects, new)?
        }
        (Verb::Delete, PROJECT) => {
            let empty = || {
                with(|s| {
                    s.instances.clear();
                    s.volumes.clear();
                    s.images.clear();
                    s.networks.clear();
                })
            };
            let uid = format!("uid={}", projects[0].metadata.uid);
            let other = format!("uid={}", Uuid::from_u128(9));
            // `{}`, or that the clean-up is not finished (`tests/project_guard.rs` has one).
            Row::new(&[&[""], samples::DELETED_SHOWN], ask(empty(), &uid, ""))
                .refuses(400, ask(empty(), "", ""))
                .refuses(400, ask(live(), &uid, ""))
                .refuses(409, ask(empty(), &other, ""))
                .refuses(409, ask(empty(), &format!("{uid}&{stale}"), ""))
        }
        (Verb::Get, "/v1/orgs/{org}/suspensions") => {
            let suspended = with(|s| s.suspension = Some(hold()));
            let mut row = Row::new(&[samples::SUSPENSION_SHOWN], ask(suspended, "", ""));
            // Nothing is left that a suspension does not do: that list is there, and empty.
            let empty = |f: &String| match f.as_str() {
                "not_enforced_yet[]" => "not_enforced_yet".to_owned(),
                f => f.to_owned(),
            };
            row.all = Some(row.shown.iter().map(empty).collect());
            row
        }
        (
            Verb::Get,
            "/v1/orgs/{org}/projects/{project}/operations"
            | "/v1/orgs/{org}/projects/{project}/operations/{operation}",
        ) => {
            let mut row = operation(ask(live(), "", ""));
            row.all = Some(row.shown.clone());
            row
        }
        // Not served without a connection to upgrade: refused as one that is no WebSocket. What a
        // session sends is the guest's, as below.
        (Verb::Get, "/v1/orgs/{org}/projects/{project}/instances/{instance}/console") => {
            console(None).refuses(400, ask(live(), "", ""))
        }
        (Verb::Get, "/v1/orgs/{org}/projects/{project}/instances/{instance}/consoleOutput") => {
            console(Some(ask(live(), "", ""))).refuses(400, ask(nowhere(), "", ""))
        }
        // In the table's order: the part is there for the next two.
        (Verb::Put, "/v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}") => {
            Row::new(
                &[samples::UPLOAD_PART_SHOWN],
                ask(Stored::uploading(), "", PART),
            )
            .refuses(400, ask(live(), "", PART))
        }
        (Verb::Get, "/v1/orgs/{org}/projects/{project}/images/{image}/upload") => {
            let mut row = Row::new(&[samples::UPLOAD_SHOWN], ask(Stored::uploading(), "", ""));
            row.all = Some(row.shown.clone());
            row
        }
        (Verb::Post, "/v1/orgs/{org}/projects/{project}/images/{image}/upload:finish") => {
            Row::new(&image, ask(Stored::uploading(), "", "")).refuses(400, ask(live(), "", ""))
        }
        _ => return None,
    })
}

struct Env {
    st: AppState,
    store: Store,
    _formulas: FormulaProgram,
    _dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        let mut st = testing::state(&store, dir.path());
        st.consoles = Consoles::new(
            |_, _, _| async { Ok(GUEST.to_vec()) },
            |_, _, _| async { Err(crate::ConsoleError::Unreachable) },
        );
        let formulas = FormulaProgram::start(dir.path().join("f"), FormulaProgram::takes_all);
        st.formulas = formulas.formulas();
        let e = Self {
            st,
            store,
            _formulas: formulas,
            _dir: dir,
        };
        let node = &samples::instance().status;
        let platform = |name: &Value, uid: &Value, spec| {
            json!({
                "metadata": {"name": name, "scope": {"kind": "platform"}, "uid": uid},
                "spec": spec, "status": {},
            })
        };
        let (name, uid) = (json!(node.node), json!(node.node_uid));
        let node = platform(&name, &uid, json!({"roles": ["compute"]}));
        e.put("platform", &["nodes", name.as_str().unwrap()], &node)
            .await;
        e
    }

    async fn put(&self, keyspace: &str, segs: &[&str], value: &impl Serialize) {
        let key = Key::new(keyspace, segs.iter().copied()).unwrap();
        let put = self.store.put(key, json_of(value), Precondition::None);
        put.await.unwrap();
    }

    /// Makes `s`, and nothing else of its kinds, what is stored.
    async fn store(&self, s: &Stored) {
        let mut rows = s.rows();
        for keyspace in [
            "compute", "storage", "images", "network", "ops", "tenancy", "iam", "holds",
        ] {
            let all = Prefix::new(keyspace, []).unwrap();
            for (key, v) in self.store.list(&all, None, 1000).await.unwrap() {
                match rows.get(&key) {
                    None => drop(self.store.delete(key, Precondition::None).await.unwrap()),
                    Some(value) if *value == v.value => drop(rows.remove(&key)),
                    Some(_) => {}
                }
            }
        }
        for (key, value) in rows {
            let put = self.store.put(key, value, Precondition::None);
            put.await.unwrap();
        }
    }

    /// The answer to `ask` at `uri` of the administrator's key, or of a user nobody gave a role.
    async fn send(
        &self,
        route: &Route,
        uri: &str,
        ask: &Ask,
        stranger: bool,
    ) -> (u16, HeaderMap, Bytes) {
        self.store(&ask.on).await;
        let app = if stranger {
            crate::router_with(self.st.clone(), Arc::new(As::of(Uuid::nil(), "ann")))
        } else {
            crate::testing::both_sides(self.st.clone())
        };
        let request = Request::builder()
            .method(route.verb.method())
            .uri(format!("{uri}?{}", ask.query))
            .header(header::CONTENT_TYPE, "application/json")
            .extension(testing::admin())
            .extension(Listener::Network)
            .body(Body::from(ask.body.clone()))
            .unwrap();
        let (head, body) = app.oneshot(request).await.unwrap().into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap();
        (head.status.as_u16(), head.headers, body)
    }
}

/// Whether `path` is in the pinned list `shown`, or is an empty object or list that a field of it
/// would be in: [`paths`] gives one only when there is nothing in it.
fn is_shown(path: &str, shown: &BTreeSet<String>) -> bool {
    let within = |s: &String| s.strip_prefix(path)?.chars().next();
    shown.contains(path) || shown.iter().any(|s| matches!(within(s), Some('.' | '[')))
}

/// `path` with `names` in its parameters.
fn uri(path: &str, names: &BTreeMap<&str, &str>) -> String {
    let segs = path.split('/').map(|seg| {
        let (param, method) = seg.split_once(':').unwrap_or((seg, ""));
        let value = names.get(param).copied().unwrap_or(param);
        let colon = if method.is_empty() { "" } else { ":" };
        format!("{value}{colon}{method}")
    });
    segs.collect::<Vec<_>>().join("/")
}

/// The fields of an answer, no marker in it or in its headers.
fn fields(what: &str, headers: &HeaderMap, body: &Bytes) -> (Value, BTreeSet<String>) {
    let text = format!("{headers:?} {}", String::from_utf8_lossy(body));
    for m in MARKERS {
        assert!(!text.contains(m), "{what}: {m} in {text}");
    }
    let v: Value = serde_json::from_slice(body).unwrap_or_else(|_| panic!("{what}: {text}"));
    let found = paths(&v);
    (v, found)
}

/// `answer` is an error of `status`, and says what an error may.
fn is_refused(what: &str, status: u16, (got, headers, body): (u16, HeaderMap, Bytes)) -> Value {
    let what = format!("{what}: refused with {got}");
    let (v, found) = fields(&what, &headers, &body);
    assert_eq!(got, status, "{what}: {v}");
    let shown = set(&ERROR_SHOWN);
    let extra: Vec<_> = found.iter().filter(|p| !is_shown(p, &shown)).collect();
    assert!(extra.is_empty(), "{what}: {extra:?} in {v}");
    v
}

/// What the walk below puts in each parameter of a path is what the published description says may be
/// there, on both sides. Each parameter of a tenant's route is looked at, and each name of [`NAMES`].
#[cfg(feature = "describe")]
#[test]
fn what_is_in_a_path_fits_its_published_schema() {
    use crate::routes::Side;
    let names = BTreeMap::from(NAMES);
    let mut used = BTreeSet::new();
    for side in [Side::Tenant, Side::Platform] {
        let document = crate::describe::document(&table(), side).unwrap();
        for (path, methods) in document["paths"].as_object().unwrap() {
            for (method, call) in methods.as_object().unwrap() {
                let all = call["parameters"].as_array().into_iter().flatten();
                for p in all.filter(|p| p["in"] == "path") {
                    let param = format!("{{{}}}", p["name"].as_str().unwrap());
                    let what = format!("{method} {path} {param}");
                    let Some(name) = names.get(param.as_str()) else {
                        assert!(side == Side::Platform, "{what}: not in `NAMES`");
                        continue;
                    };
                    used.insert(param);
                    let value = match name.parse::<u32>() {
                        Ok(number) => json!(number),
                        Err(_) => json!(name),
                    };
                    let fits = torngat_api::validate::validate(&document, &p["schema"], &value);
                    assert!(fits.is_ok(), "{what}: {fits:?}");
                }
            }
        }
    }
    assert!(names.keys().all(|n| used.contains(*n)), "{used:?}");
}

/// #145: what every tenant's route answers holds no field outside the pinned list of what a tenant
/// reads, and nothing that only the operator may read: when it does what it is asked (every page of
/// a list), and when it refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_tenant_route_shows_an_operator_field() {
    let e = Env::new().await;
    let names = BTreeMap::from(NAMES);
    let table = table();
    // What `a_tenant_route_never_answers_a_stored_object` lets answer anything.
    let platform = |r: &&Route| r.needs_the_platform() || r.path == "/v1/version";
    let mut walked = 0;
    for route in table.routes().iter().filter(|r| !platform(r)) {
        let what = format!("{:?} {}", route.verb, route.path);
        let mut names = names.clone();
        if route.path.contains("{account}") {
            names.insert("{key}", ACCOUNT_KEY);
        }
        if route.path.ends_with("/whoami") {
            // It asks for no permission and reads no object.
            let of_acme = ask(Stored::live(), "", "");
            let at = uri(route.path, &names);
            let (status, headers, body) = e.send(route, &at, &of_acme, false).await;
            let (v, found) = fields(&what, &headers, &body);
            assert_eq!((status, found), (200, set(&["kind", "name"])), "{v}");
            let nowhere = route.path.replace("{org}", "none");
            is_refused(&what, 404, e.send(route, &nowhere, &of_acme, false).await);
            walked += 1;
            continue;
        }
        if route.access == Access::Stranger {
            // What they answer: `the_super_admin_signs_in_with_its_passkey`,
            // `anybody_learns_where_an_organization_signs_in`.
            let at = uri(route.path, &names);
            let ask = ask(Stored::live(), "", "");
            is_refused(&what, 401, e.send(route, &at, &ask, false).await);
            walked += 1;
            continue;
        }
        if matches!(route.access, Access::Exchange | Access::Session) {
            // Its administrator is told to use the key. What a person is told:
            // `a_provider_token_is_exchanged_for_a_session`.
            let at = uri(route.path, &names);
            is_refused(
                &what,
                400,
                e.send(route, &at, &ask(Stored::live(), "", ""), false)
                    .await,
            );
            walked += 1;
            continue;
        }
        let row = row(route).unwrap_or_else(|| panic!("{what}: the walk has no request for it"));
        // Asked with the custom method it is there for.
        let method = match (route.verb, route.path) {
            (Verb::Post, INSTANCE) => ":start",
            (Verb::Post, PROVIDER | USER) => ":disable",
            (Verb::Post, GROUP) => ":removeMember",
            (Verb::Post, ALLOWED_ORGANIZATION) => ":newExternalId",
            (Verb::Post, crate::routes::ACCESS_REQUEST) => ":cancel",
            (Verb::Post, FOLDER | PROJECT) => ":move",
            _ => "",
        };
        let at = uri(route.path, &names) + method;
        for (status, ask) in &row.refused {
            is_refused(&what, *status, e.send(route, &at, ask, false).await);
        }
        let Some(mut ask) = row.ok else {
            // What a person asks for is answered in `only_the_eligible_ask`.
            let asks = route.path == crate::routes::ACCESS_REQUESTS;
            assert!(
                asks || route.path.ends_with("/console"),
                "{what}: never answers"
            );
            continue;
        };

        // The refusals every route has: no permission, a bad parameter, too many at once, and
        // nothing there.
        if matches!(route.access, Access::Needs(_)) {
            let v = is_refused(&what, 403, e.send(route, &at, &ask, true).await);
            let lacks = &v["error"]["details"][0];
            assert!(lacks["permission"].is_string(), "{what}: {v}");
        }
        let held = testing::hold_places(&e.st.places, Listener::Network, testing::admin_key().1);
        let v = is_refused(&what, 429, e.send(route, &at, &ask, false).await);
        let why = &v["error"]["details"][0]["reason"];
        assert_eq!(why, "PRINCIPAL_IN_FLIGHT", "{what}");
        drop(held);
        // `view` is nobody's parameter: nothing more can be asked for with it.
        let whole = format!("view=whole&{}", ask.query);
        let query = std::mem::replace(&mut ask.query, whole);
        let v = is_refused(&what, 400, e.send(route, &at, &ask, false).await);
        let said = v["error"]["message"].as_str().unwrap();
        assert!(
            said.contains("does not take the parameter view"),
            "{what}: {said}"
        );
        ask.query = query;
        // The roles are no stored state: one alone has no other parameter to refuse.
        if route.path != "/v1/roles/{role}" {
            let bad = if route.path == "/v1/roles" {
                "page_size=x"
            } else {
                "min_revision=x"
            };
            let query = std::mem::replace(&mut ask.query, bad.to_owned());
            is_refused(&what, 400, e.send(route, &at, &ask, false).await);
            ask.query = query;
        }
        let mut params = route.path.split(['/', ':']).filter(|s| s.starts_with('{'));
        // An organization can say its half of any other, also of one that is not there: only its own is
        // to be there. Nor is it said whether an account that is to be trusted is.
        let theirs = |p: &str| ["{other}", "{trusted}"].contains(&p);
        let is_any = |p: &str| p == "{part}" || (theirs(p) && route.verb == Verb::Put);
        if let Some(last) = params.rfind(|p| !is_any(p)) {
            let mut elsewhere = names.clone();
            let nil = Uuid::nil().to_string();
            let is_id = last == "{operation}";
            elsewhere.insert(last, if is_id { &nil } else { "none" });
            let nowhere = uri(route.path, &elsewhere) + method;
            is_refused(&what, 404, e.send(route, &nowhere, &ask, false).await);
        } else {
            assert_eq!(route.path, "/v1/roles");
        }

        // What it answers, page by page.
        let first = ask.query.clone();
        let mut seen = BTreeSet::new();
        loop {
            let (status, headers, body) = e.send(route, &at, &ask, false).await;
            if route.answer == Answer::Stream {
                assert_eq!((status, &body[..]), (200, GUEST), "{what}");
                let headers = format!("{headers:?}");
                assert!(!MARKERS.iter().any(|m| headers.contains(m)), "{headers}");
                break;
            }
            let (v, found) = fields(&what, &headers, &body);
            assert_eq!(status, 200, "{what}: {v}");
            let page = v.get("items").is_some();
            for path in found {
                let field = path.strip_prefix("items[].").unwrap_or(&path);
                // `items` itself: the last page, when it is empty.
                let of_page = page && matches!(path.as_str(), "items" | "next_page_token");
                assert!(
                    of_page || is_shown(field, &row.shown),
                    "{what}: {path} in {v}"
                );
                if !of_page {
                    seen.insert(field.to_owned());
                }
            }
            match v["next_page_token"].as_str() {
                Some(t) => ask.query = format!("{first}&page_token={t}"),
                None => break,
            }
        }
        if let Some(all) = row.all {
            assert_eq!(seen, all, "{what}: what is stored and shown");
        }
        walked += 1;
    }
    assert!(walked > 25, "{walked}");
    e.store.shutdown().await.unwrap();
}
