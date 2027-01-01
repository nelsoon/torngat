#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::catalog::{CatalogImage, CatalogNetwork, CatalogVolumeType};
use super::samples::{self, MARKERS, paths};
use super::*;
use crate::access::SupportRequest;
use crate::iam::AccountOwner;

fn to_json(v: &impl Serialize) -> Value {
    serde_json::to_value(v).unwrap()
}

/// `v` without the value at each of `hidden`, nor an object left empty by it.
fn without(mut v: Value, hidden: &[&str]) -> Value {
    for path in hidden {
        remove(&mut v, path);
    }
    v
}

/// Takes the field at `path` out of `v`, and what is empty then. `[]`: of each item of a list.
fn remove(v: &mut Value, path: &str) {
    let (first, rest) = path.split_once('.').unwrap_or((path, ""));
    let (field, items) = match first.strip_suffix("[]") {
        Some(field) => (field, true),
        None => (first, false),
    };
    let Some(at) = v.get_mut(field) else { return };
    let empty = match at {
        _ if rest.is_empty() => true,
        Value::Array(all) if items => {
            all.iter_mut().for_each(|item| remove(item, rest));
            all.retain(|item| *item != serde_json::json!({}));
            all.is_empty()
        }
        Value::Object(_) => {
            let had = *at != serde_json::json!({});
            remove(at, rest);
            had && *at == serde_json::json!({})
        }
        _ => false,
    };
    if empty && let Value::Object(o) = v {
        o.remove(field);
    }
}

/// The view, with the status `V`, of the stored `objects`, which between them have every field
/// and every variant set, against the pinned lists of their kind: it shows what is listed as
/// shown and nothing else, the stored object has the fields of the two lists and no other, and
/// what is shown reads as it is stored.
fn check<V, S, St>(mut objects: Vec<Object<S, St>>, shown: &[&str], hidden: &[&str])
where
    S: Clone + Debug + PartialEq + Serialize + DeserializeOwned,
    St: Clone + Default + Serialize,
    V: From<St> + Debug + PartialEq + Serialize + DeserializeOwned,
    View<S, V>: Shown,
{
    let shown = [samples::META_SHOWN, shown].concat();
    let hidden = [samples::META_HIDDEN, hidden].concat();
    let (mut seen, mut stored) = (BTreeSet::new(), BTreeSet::new());
    // The first one in every scope too.
    for scope in samples::scopes() {
        let mut o = objects[0].clone();
        o.metadata.scope = scope;
        objects.push(o);
    }
    for object in objects {
        let whole = to_json(&object);
        let view = View::<S, V>::from(object.clone());
        let answer = to_json(&view);
        seen.extend(paths(&answer));
        stored.extend(paths(&whole));
        let text = answer.to_string();
        for m in MARKERS {
            assert!(!text.contains(m), "{m} in {text}");
        }
        // The same names, forms and values as stored; and a client reads it back.
        assert_eq!(answer, without(whole, &hidden));
        assert_eq!(serde_json::from_value::<View<S, V>>(answer).unwrap(), view);
        // What the stored object leaves out when it is not set, the view leaves out too.
        let mut bare = object;
        bare.status = St::default();
        let whole = to_json(&bare);
        let answer = to_json(&View::<S, V>::from(bare));
        assert_eq!(answer, without(whole, &hidden));
    }
    assert_eq!(seen, set(&shown), "shown, against the pinned list");
    let both = [shown, hidden].concat();
    assert_eq!(set(&both).len(), both.len(), "a field is pinned twice");
    assert_eq!(stored, set(&both), "stored, against both pinned lists");
}

#[test]
fn instance_view_shown_fields() {
    use samples::{INSTANCE_HIDDEN, INSTANCE_SHOWN};
    check::<InstanceStatusView, _, _>(samples::instances(), INSTANCE_SHOWN, INSTANCE_HIDDEN);
}

#[test]
fn volume_view_shown_fields() {
    use samples::{VOLUME_HIDDEN, VOLUME_SHOWN};
    check::<VolumeStatusView, _, _>(samples::volumes(), VOLUME_SHOWN, VOLUME_HIDDEN);
}

#[test]
fn image_view_shown_fields() {
    use samples::{IMAGE_HIDDEN, IMAGE_SHOWN};
    check::<ImageStatusView, _, _>(samples::images(), IMAGE_SHOWN, IMAGE_HIDDEN);
}

#[test]
fn network_view_shown_fields() {
    use samples::{NETWORK_HIDDEN, NETWORK_SHOWN};
    check::<NetworkStatusView, _, _>(samples::networks(), NETWORK_SHOWN, NETWORK_HIDDEN);
}

#[test]
fn organization_view_shown_fields() {
    use samples::{ORGANIZATION_HIDDEN, ORGANIZATION_SHOWN};
    check::<OrganizationStatusView, _, _>(
        samples::organizations(),
        ORGANIZATION_SHOWN,
        ORGANIZATION_HIDDEN,
    );
}

#[test]
fn folder_view_shown_fields() {
    use samples::{FOLDER_HIDDEN, FOLDER_SHOWN};
    check::<FolderStatusView, _, _>(samples::folders(), FOLDER_SHOWN, FOLDER_HIDDEN);
}

#[test]
fn project_view_shown_fields() {
    use samples::{PROJECT_HIDDEN, PROJECT_SHOWN};
    check::<ProjectStatusView, _, _>(samples::projects(), PROJECT_SHOWN, PROJECT_HIDDEN);
}

#[test]
fn identity_provider_view_shown_fields() {
    use samples::{IDENTITY_PROVIDER_HIDDEN, IDENTITY_PROVIDER_SHOWN};
    check::<IdentityProviderStatusView, _, _>(
        samples::identity_providers(),
        IDENTITY_PROVIDER_SHOWN,
        IDENTITY_PROVIDER_HIDDEN,
    );
    // With what is stored apart.
    let mut view = View::<_, IdentityProviderStatusView>::from(samples::identity_provider());
    let of_the_record = paths(&to_json(&view));
    view.status.web_client_secret = Some(WebClientSecret::Unusable);
    view.status.web_client_secret_set_time = Some(OffsetDateTime::UNIX_EPOCH);
    let answer = to_json(&view);
    let apart: BTreeSet<_> = paths(&answer).difference(&of_the_record).cloned().collect();
    assert_eq!(apart, set(samples::IDENTITY_PROVIDER_APART));
    assert_eq!(answer["status"]["web_client_secret"], "unusable");
    let read: View<_, IdentityProviderStatusView> = serde_json::from_value(answer).unwrap();
    assert_eq!(read, view);
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|p| (*p).to_owned()).collect()
}

/// The catalog's item, by `of`, of each of the stored `objects`, which between them have every field
/// set, against the pinned lists of their kind, as [`check`] does for a view. One being deleted
/// is no item.
fn check_catalog<S, St, V>(
    objects: Vec<Object<S, St>>,
    of: fn(Object<S, St>) -> Option<V>,
    shown: &[&str],
    hidden: &[&str],
) where
    S: Clone + Serialize,
    St: Clone + Serialize,
    V: Debug + PartialEq + DeserializeOwned + Shown,
{
    let shown = [samples::CATALOG_META_SHOWN, shown].concat();
    let hidden = [samples::CATALOG_META_HIDDEN, hidden].concat();
    let (mut seen, mut stored) = (BTreeSet::new(), BTreeSet::new());
    for mut object in objects {
        let whole = to_json(&object);
        stored.extend(paths(&whole));
        assert!(object.metadata.delete_time.is_some());
        assert_eq!(of(object.clone()), None, "being deleted");
        object.metadata.delete_time = None;
        let item = of(object).unwrap();
        let answer = to_json(&item);
        for path in paths(&answer) {
            let at = format!("/{}", path.replace('.', "/"));
            assert_eq!(answer.pointer(&at), whole.pointer(&at), "{path}");
            seen.insert(path);
        }
        let text = answer.to_string();
        assert!(!MARKERS.iter().any(|m| text.contains(m)), "{text}");
        assert_eq!(serde_json::from_value::<V>(answer).unwrap(), item);
    }
    assert_eq!(seen, set(&shown), "shown, against the pinned list");
    let both = [shown, hidden].concat();
    assert_eq!(set(&both).len(), both.len(), "a field is pinned twice");
    assert_eq!(stored, set(&both), "stored, against both pinned lists");
}

#[test]
fn catalog_image_shown_fields() {
    use samples::{CATALOG_IMAGE_HIDDEN, CATALOG_IMAGE_SHOWN};
    let images = vec![samples::platform_image()];
    check_catalog(
        images,
        CatalogImage::of,
        CATALOG_IMAGE_SHOWN,
        CATALOG_IMAGE_HIDDEN,
    );
}

#[test]
fn catalog_volume_type_shown_fields() {
    use samples::{CATALOG_VOLUME_TYPE_HIDDEN, CATALOG_VOLUME_TYPE_SHOWN};
    let types = vec![samples::volume_type()];
    check_catalog(
        types,
        CatalogVolumeType::of,
        CATALOG_VOLUME_TYPE_SHOWN,
        CATALOG_VOLUME_TYPE_HIDDEN,
    );
}

#[test]
fn catalog_network_shown_fields() {
    use samples::{CATALOG_NETWORK_HIDDEN, CATALOG_NETWORK_SHOWN};
    check_catalog(
        samples::provider_networks(),
        CatalogNetwork::of,
        CATALOG_NETWORK_SHOWN,
        CATALOG_NETWORK_HIDDEN,
    );
}

/// The catalog has only what a tenant can use now: an image in the phase `ready` alone, and a
/// provider network that is open to projects.
#[test]
fn what_cannot_be_used_is_no_item() {
    for mut image in samples::images() {
        image.metadata.delete_time = None;
        let ready = image.status.phase == ImagePhase::Ready;
        assert_eq!(CatalogImage::of(image).is_some(), ready);
    }
    let mut network = samples::provider_network();
    network.metadata.delete_time = None;
    assert!(CatalogNetwork::of(network.clone()).is_some());
    network.spec.tenants = false;
    assert_eq!(CatalogNetwork::of(network), None);
}

/// Directly under the organization is said, not left out: absent means not computed.
#[test]
fn no_ancestors_is_an_empty_list() {
    let mut folder = samples::folder();
    folder.status.ancestors = Some(vec![]);
    let mut project = samples::project();
    project.status.ancestors = Some(vec![]);
    for view in [
        to_json(&FolderView::from(folder)),
        to_json(&ProjectView::from(project)),
    ] {
        assert_eq!(view["status"].get("ancestors"), Some(&json!([])));
    }
}

/// A view reads what the stored object reads, with the same values for what is not there.
#[test]
fn a_view_reads_with_the_stored_defaults() {
    fn same<V, S, St>(spec: Value)
    where
        S: Debug + PartialEq + DeserializeOwned,
        St: Default + DeserializeOwned,
        V: From<St> + Debug + PartialEq + DeserializeOwned,
    {
        let least = json!({
            "metadata": {"name": "a", "scope": {"kind": "platform"}},
            "spec": spec,
            "status": {},
        });
        let stored: Object<S, St> = serde_json::from_value(least.clone()).unwrap();
        let view: View<S, V> = serde_json::from_value(least).unwrap();
        assert_eq!(view, stored.into());
    }
    same::<InstanceStatusView, InstanceSpec, InstanceStatus>(to_json(&samples::instance().spec));
    same::<VolumeStatusView, VolumeSpec, VolumeStatus>(to_json(&samples::volume().spec));
    same::<ImageStatusView, ImageSpec, ImageStatus>(to_json(&samples::image().spec));
    same::<NetworkStatusView, NetworkSpec, NetworkStatus>(to_json(&samples::network().spec));
    same::<OrganizationStatusView, OrganizationSpec, OrganizationStatus>(to_json(
        &samples::organization().spec,
    ));
    same::<FolderStatusView, FolderSpec, FolderStatus>(to_json(&samples::folder().spec));
    same::<ProjectStatusView, ProjectSpec, ProjectStatus>(to_json(&samples::project().spec));
    same::<IdentityProviderStatusView, IdentityProviderSpec, IdentityProviderStatus>(to_json(
        &samples::identity_provider().spec,
    ));
}

/// An operation is shown whole: a field added to it is shown once it is in the pinned list.
#[test]
fn operation_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let op = Operation::sample();
    is_shown(&op);
    let seen = paths(&to_json(&op));
    assert!(
        seen.iter().eq(samples::OPERATION_SHOWN),
        "{seen:?}, against the pinned list"
    );
}

/// A role binding is shown whole, as an operation is.
#[test]
fn role_binding_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let binding = samples::role_binding();
    is_shown(&binding);
    let seen = paths(&to_json(&binding));
    assert!(seen.iter().eq(samples::ROLE_BINDING_SHOWN), "{seen:?}");
}

#[test]
fn policy_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let policy = samples::policy();
    is_shown(&policy);
    let seen = paths(&to_json(&policy));
    assert!(seen.iter().eq(samples::POLICY_SHOWN), "{seen:?}");
}

#[test]
fn eligibility_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let one = samples::eligibility();
    is_shown(&one);
    let seen = paths(&to_json(&one));
    assert!(seen.iter().eq(samples::ELIGIBILITY_SHOWN), "{seen:?}");
}

/// The customer reads of an administrator's key that ended a request only that it was the platform.
#[test]
fn access_request_view_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let whole = samples::access_request();
    let view = AccessRequestView::from(whole.clone());
    is_shown(&view);
    let shown = to_json(&view);
    let seen = paths(&shown);
    assert!(seen.iter().eq(samples::ACCESS_REQUEST_SHOWN), "{seen:?}");
    let whole = paths(&to_json(&whole));
    let hidden: Vec<_> = whole.difference(&seen).collect();
    assert!(hidden.into_iter().eq(samples::ACCESS_REQUEST_HIDDEN));
    assert_eq!(shown["ended"]["by"], "platform");
    for marker in MARKERS {
        assert!(!shown.to_string().contains(marker), "{marker}: {shown}");
    }
}

/// A request of the platform's support, approved by somebody of the organization and ended by the operator.
fn support_request() -> AccessRequest {
    let mut one = samples::access_request();
    one.kind = Some(AccessRequestKind::Support);
    one.asker = one.ended.as_ref().and_then(|e| e.who.clone());
    one.eligibility = None;
    if let Some(asked) = &mut one.asked {
        (asked.role_owner, asked.role_uid) = (None, None);
    }
    one
}

/// #552: of a request of the platform's support the customer reads that the platform asked, and the
/// operators which key did, and of the organization's people nothing.
#[test]
fn a_request_of_support_shown_on_each_side() {
    let whole = support_request();
    let seen = paths(&to_json(&SupportRequest::from(whole.clone())));
    assert!(seen.iter().eq(samples::SUPPORT_REQUEST_SHOWN), "{seen:?}");
    let operators = to_json(&SupportRequest::from(whole.clone())).to_string();
    for of_theirs in ["bob", "corp", "marie"] {
        assert!(!operators.contains(of_theirs), "{operators}");
    }
    let customer = to_json(&AccessRequestView::from(whole.clone()));
    assert_eq!(customer["asker"], json!({"kind": "platform"}));
    assert_eq!(customer["approved"]["who"]["id"], "bob");
    for marker in MARKERS {
        assert!(!customer.to_string().contains(marker), "{customer}");
    }
    // Ended by somebody of the organization: the operators read no key, and no name.
    let mut by_them = whole;
    by_them.ended.as_mut().unwrap().who = Some(Actor::SuperAdmin {});
    let ended = to_json(&SupportRequest::from(by_them).ended);
    assert!(ended.get("key").is_none(), "{ended}");
}

/// The super admin is stored in the word it always was, and shown in the new one: a record written
/// before the rename is read.
#[test]
fn a_stored_emergency_account_is_shown_as_the_super_admin() {
    let stored = r#"{"kind":"emergency_account"}"#;
    let who: Actor = serde_json::from_str(stored).unwrap();
    assert_eq!(who, Actor::SuperAdmin {});
    assert_eq!(serde_json::to_string(&who).unwrap(), stored);
    assert_eq!(
        to_json(&ActorView::from(who)),
        json!({"kind": "super_admin"})
    );
    assert!(serde_json::from_str::<Actor>(r#"{"kind":"super_admin"}"#).is_err());
}

/// Whoever approves is told what the role lets support do, while they can still approve less or deny it.
#[test]
fn the_notice_is_of_a_pending_request_of_support() {
    let notice = |state, kind, role: &str| {
        let mut one = support_request();
        (one.state, one.kind) = (state, Some(kind));
        one.asked.as_mut().unwrap().role = RoleName::new(role).unwrap();
        AccessRequestView::from(one).notice
    };
    use AccessRequestKind::{Member, Support};
    use AccessRequestState::{Active, Ended, Pending};
    for (role, told) in [
        ("editor", SUPPORT_EDITOR_NOTICE),
        ("viewer", SUPPORT_VIEWER_NOTICE),
    ] {
        assert!(told.contains("user_data"), "{role}");
        assert_eq!(notice(Pending, Support, role).as_deref(), Some(told));
    }
    for (state, kind, role) in [
        (Pending, Member, "editor"),
        (Active, Support, "viewer"),
        (Active, Support, "editor"),
        (Ended, Support, "editor"),
    ] {
        assert_eq!(notice(state, kind, role), None, "{state:?} {kind:?} {role}");
    }
}

/// Everybody but the operator is shown as they are recorded, whatever they did.
#[test]
fn who_did_something_with_a_request_is_shown() {
    let of = |organization: Option<&str>| Identity {
        organization: organization.map(|o| Name::new(o).unwrap()),
        organization_uid: organization.map(|_| Uuid::from_u128(18)),
        provider: Name::new("corp").unwrap(),
        provider_uid: Some(Uuid::from_u128(9)),
        id: "ann".into(),
    };
    let account = AccountRef {
        owner: AccountOwner::Organization {
            org: Name::new("acme").unwrap(),
        },
        account: Name::new("bot").unwrap(),
        account_uid: Some(Uuid::from_u128(14)),
    };
    let key = Actor::AdminKey {
        label: Name::new("laptop").unwrap(),
        fingerprint: "secret-text".into(),
    };
    let platform = (json!({"kind": "platform"}), "platform");
    for (who, shown) in [
        (Actor::User(of(None)), None),
        (Actor::User(of(Some("partner"))), None),
        (
            Actor::SuperAdmin {},
            Some((json!({"kind": "super_admin"}), "the text")),
        ),
        (Actor::ServiceAccount(account), None),
        (key, Some(platform)),
    ] {
        let (want, by) = shown.unwrap_or_else(|| (to_json(&who), "the text"));
        let ended = EndedAccess {
            cause: EndCause::Cancelled,
            by: Some("the text".into()),
            who: Some(who.clone()),
            time: OffsetDateTime::UNIX_EPOCH,
        };
        let ended = to_json(&EndedAccessView::from(ended));
        assert_eq!((&ended["who"], &ended["by"]), (&want, &json!(by)));
        let mut approved = samples::access_request().approved.unwrap();
        (approved.who, approved.by) = (who, "the text".into());
        let approved = to_json(&ApprovedAccessView::from(approved));
        assert_eq!((&approved["who"], &approved["by"]), (&want, &json!(by)));
    }
}

#[test]
fn deny_rule_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let rule = samples::deny_rule();
    is_shown(&rule);
    let seen = paths(&to_json(&rule));
    assert!(seen.iter().eq(samples::DENY_RULE_SHOWN), "{seen:?}");
}

#[test]
fn constraints_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let limits = samples::constraints();
    is_shown(&limits);
    let seen = paths(&to_json(&limits));
    assert!(seen.iter().eq(samples::CONSTRAINTS_SHOWN), "{seen:?}");
}

#[test]
fn custom_constraint_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let limit = samples::custom_constraint();
    is_shown(&limit);
    let seen = paths(&to_json(&limit));
    assert!(seen.iter().eq(samples::CUSTOM_CONSTRAINT_SHOWN), "{seen:?}");
}

#[test]
fn super_admin_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let account = samples::super_admin();
    is_shown(&account);
    let seen = paths(&to_json(&account));
    assert!(
        seen.iter().eq(samples::SUPER_ADMIN_ACCOUNT_SHOWN),
        "{seen:?}"
    );
}

/// A project's says nothing of what its organization holds.
#[test]
fn quota_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let (organization, project) = (samples::organization_quota(), samples::project_quota());
    is_shown(&organization);
    is_shown(&project);
    let seen = paths(&to_json(&organization));
    assert!(
        seen.iter().eq(samples::ORGANIZATION_QUOTA_SHOWN),
        "{seen:?}"
    );
    let seen = paths(&to_json(&project));
    assert!(seen.iter().eq(samples::PROJECT_QUOTA_SHOWN), "{seen:?}");
}

#[test]
fn role_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let role = samples::role();
    is_shown(&role);
    let seen = paths(&to_json(&role));
    assert!(seen.iter().eq(samples::ROLE_SHOWN), "{seen:?}");
}

#[test]
fn tag_key_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let key = samples::tag_key();
    is_shown(&key);
    let seen = paths(&to_json(&key));
    assert!(seen.iter().eq(samples::TAG_KEY_SHOWN), "{seen:?}");
}

#[test]
fn external_agreement_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let agreement = samples::external_agreement();
    is_shown(&agreement);
    let seen = paths(&to_json(&agreement));
    assert!(
        seen.iter().eq(samples::EXTERNAL_AGREEMENT_SHOWN),
        "{seen:?}"
    );
}

#[test]
fn allowed_outside_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let allowed = samples::allowed_outside();
    is_shown(&allowed);
    let seen = paths(&to_json(&allowed));
    assert!(seen.iter().eq(samples::ALLOWED_EXTERNAL_SHOWN), "{seen:?}");
}

#[test]
fn tag_binding_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let tag = samples::tag_binding();
    is_shown(&tag);
    let seen = paths(&to_json(&tag));
    assert!(seen.iter().eq(samples::TAG_BINDING_SHOWN), "{seen:?}");
}

/// So is a service account: its keys are fingerprints.
#[test]
fn service_account_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let account = samples::service_account();
    is_shown(&account);
    is_shown(&account.status.keys[0]);
    let seen = paths(&to_json(&account));
    assert!(seen.iter().eq(samples::SERVICE_ACCOUNT_SHOWN), "{seen:?}");
}

/// So is a local user: nothing of a passkey but its name and when it was used, and the code once, beside
/// them.
#[test]
fn user_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let user = samples::user();
    is_shown(&user);
    let seen = paths(&to_json(&user));
    assert!(seen.iter().eq(samples::USER_SHOWN), "{seen:?}");
    let code = "CODE".to_owned();
    let made = crate::user::CreateUserResponse { user, code };
    is_shown(&made);
    let mut fields = to_json(&made);
    assert_eq!(fields["code"], "CODE");
    fields.as_object_mut().unwrap().remove("code");
    assert_eq!(fields, json!({"user": made.user}));
    let reset = crate::user::ResetUserPasskeysResponse {
        user: made.user.clone(),
        code: made.code.clone(),
    };
    is_shown(&reset);
    assert_eq!(to_json(&reset), to_json(&made));
}

/// So is a group of local users, and of a member the name and the uid.
#[test]
fn group_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let group = samples::group();
    is_shown(&group);
    let seen = paths(&to_json(&group));
    assert!(seen.iter().eq(samples::GROUP_SHOWN), "{seen:?}");
    let member = crate::group::GroupMember {
        name: Name::new("marie").unwrap(),
        uid: Uuid::from_u128(21),
    };
    is_shown(&member);
    let seen = paths(&to_json(&member));
    assert!(seen.iter().eq(samples::GROUP_MEMBER_SHOWN), "{seen:?}");
}

/// The answers of an upload and of a delete are made for their readers, with no stored object
/// behind them.
#[test]
fn upload_and_deleted_shown_fields() {
    fn seen(v: &impl Shown) -> BTreeSet<String> {
        paths(&to_json(v))
    }
    let upload = samples::upload();
    let part = seen(&upload.parts[0]);
    assert!(part.iter().eq(samples::UPLOAD_PART_SHOWN), "{part:?}");
    let upload = seen(&upload);
    assert!(upload.iter().eq(samples::UPLOAD_SHOWN), "{upload:?}");
    let deleted = seen(&samples::deleted());
    assert!(deleted.iter().eq(samples::DELETED_SHOWN), "{deleted:?}");
}

/// The customer reads that something is suspended and why; who suspended it, the note, how it ended and the
/// nodes are the operator's.
#[test]
fn suspension_view_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let suspension = samples::suspension();
    let view = SuspensionView::from(suspension.clone());
    is_shown(&view);
    let shown = to_json(&view);
    let seen = paths(&shown);
    assert!(seen.iter().eq(samples::SUSPENSION_SHOWN), "{seen:?}");
    let whole = paths(&to_json(&suspension));
    let hidden: Vec<_> = whole.difference(&seen).collect();
    assert!(hidden.into_iter().eq(samples::SUSPENSION_HIDDEN));
    let text = shown.to_string();
    for marker in MARKERS {
        assert!(!text.contains(marker), "{marker}: {text}");
    }
}

/// Each marker is in a stored object: one that is in none would prove nothing of the views.
#[test]
fn every_marker_is_in_a_stored_object() {
    let stored = [
        to_json(&samples::access_request()),
        to_json(&samples::instance()),
        to_json(&samples::volume()),
        to_json(&samples::image()),
        to_json(&samples::network()),
        to_json(&samples::organization()),
        to_json(&samples::folder()),
        to_json(&samples::project()),
    ];
    let stored = json!(stored).to_string();
    for m in MARKERS {
        assert!(stored.contains(m), "{m}");
    }
}

#[test]
fn a_page_and_an_empty_answer_on_the_wire() {
    fn answer(v: &impl Shown) -> Value {
        to_json(v)
    }
    let op = Operation::sample();
    let mut page = List {
        items: vec![op.clone()],
        next_page_token: Some("vm".to_owned()),
    };
    assert_eq!(
        answer(&page),
        json!({"items": [op], "next_page_token": "vm"})
    );
    page.next_page_token = None;
    assert_eq!(answer(&page), json!({"items": [op]}));
    assert_eq!(answer(&Empty {}), json!({}));
    assert_eq!(answer(&Deleted::default()), json!({}));
}

/// What makes a new field a decision is that it must be named where a view is made and where the
/// samples are: no rest pattern or struct update there, and no sample value that the JSON leaves
/// out. A check of the text, for the usual forms: a signal, not a proof. Not seen: another way to
/// write such a value (an empty text, a zero in a call), and a field that is never written
/// (`skip_serializing`, `skip`) or only under a condition of its own; the last two would be in
/// neither pinned list without a failure.
#[test]
fn a_new_field_must_be_named() {
    fn code(text: &str) -> String {
        text.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }
    let view = code(include_str!("../view.rs"));
    assert!(view.contains("let InstanceStatus {"));
    assert!(!view.contains(".."), "a rest pattern in view.rs");
    let catalog = code(include_str!("catalog.rs"));
    assert!(catalog.contains("let ImageStatus {"));
    assert!(!catalog.contains(".."), "a rest pattern in catalog.rs");

    let operation = code(include_str!("../operation.rs"));
    let (_, sample) = operation.split_once("pub fn sample() -> Self {").unwrap();
    let (sample, _) = sample.split_once("\n    }").unwrap();
    assert!(sample.contains("done: true"));
    for text in [&code(include_str!("samples.rs")), sample] {
        for word in [
            "..",
            "None",
            "false",
            "default()",
            "::new()",
            "vec![]",
            ": 0",
        ] {
            assert!(!text.contains(word), "{word} in a sample");
        }
    }
}

/// Where the object is looked up that a field of a stored object names.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Named {
    /// In the project of the object that has the field, and nowhere else.
    InItsProject,
    /// Among what the operator offers to every project.
    OnThePlatform,
    /// In one of the two, as the field `platform` beside it says.
    InItsProjectOrOnThePlatform,
    /// Nowhere: the platform wrote it of what it had found itself, and no request can.
    ByTheServer,
}

/// Every field of the spec and the status of what a project holds that names another object. (Of its
/// metadata, `scope` says where it is itself, and labels are the customer's words.) This is what was
/// decided of each field, for whoever adds one: that the code does so is held by the tests of the
/// lookups (docs/SECURITY-NOTES.md, **compute**). None is ever looked up in another
/// project: that would be a way in for whoever may write the one and not read the other. A project's
/// role reaches the project, and what an instance names goes with it unasked.
fn named(kind: &str) -> Vec<(&'static str, Named)> {
    use Named::*;
    match kind {
        "Instance" => vec![
            ("spec.boot_disk.image.name", InItsProjectOrOnThePlatform),
            ("spec.boot_disk.volume_type", OnThePlatform),
            // Of a kind that is not served yet: nothing looks one up, and no request sets one.
            ("spec.claims[]", InItsProject),
            ("spec.disks[].volume", InItsProject),
            ("spec.interfaces[].network", InItsProject),
            ("status.interfaces[].network", ByTheServer),
            ("status.interfaces[].network_uid", ByTheServer),
            ("status.node", ByTheServer),
            ("status.node_uid", ByTheServer),
            ("status.pending_operation", ByTheServer),
        ],
        "Volume" => vec![
            ("spec.volume_type", OnThePlatform),
            ("status.attached_to", ByTheServer),
            ("status.fill.image", ByTheServer),
            ("status.fill.volume", ByTheServer),
            ("status.grants[].for.instance", ByTheServer),
            ("status.grants[].node_uid", ByTheServer),
            ("status.held[].node_uid", ByTheServer),
            ("status.owner.image", ByTheServer),
            ("status.owner.instance", ByTheServer),
            ("status.pending_operation", ByTheServer),
            ("status.pool.name", ByTheServer),
            ("status.pool.uid", ByTheServer),
        ],
        "Image" => vec![
            ("spec.volume_type", OnThePlatform),
            ("status.node", ByTheServer),
            ("status.node_uid", ByTheServer),
            ("status.pending_operation", ByTheServer),
        ],
        "Network" => vec![
            ("spec.provider.network", OnThePlatform),
            ("status.allocations.*", ByTheServer),
        ],
        _ => unreachable!("{kind}"),
    }
}

/// The fields that name no object.
fn names_nothing(kind: &str) -> &'static [&'static str] {
    match kind {
        "Instance" => &[
            // Which of the two places the image is in.
            "spec.boot_disk.image.platform",
            "spec.boot_disk.keep",
            "spec.boot_disk.size_gib",
            "spec.capabilities[]",
            "spec.memory_mib",
            "spec.power_state",
            "spec.ssh_keys[]",
            // The guest's: nothing here reads it.
            "spec.user_data",
            "spec.vcpus",
            "status.interfaces[].ip",
            "status.interfaces[].mac",
            "status.message",
            "status.observed_generation",
            "status.parked",
            "status.phase",
            "status.runtime",
            "status.start_asked",
        ],
        "Volume" => &[
            "spec.delete_protection",
            "spec.size_gib",
            "status.epoch",
            "status.fill.size_bytes",
            "status.filled",
            "status.format_started",
            "status.formatted",
            "status.granted_bytes",
            "status.grants[].ending",
            "status.grants[].epoch",
            "status.grants[].mode",
            "status.held[].epoch",
            "status.held[].mode",
            "status.message",
            "status.open",
            "status.owner.delete_with_it",
            "status.phase",
            "status.size_bytes",
        ],
        "Image" => &[
            "spec.description",
            "spec.source.checksum.sha256",
            "spec.source.checksum.sha512",
            // An address outside, which may be anyone's: `torngat_fetch` says which are reached.
            "spec.source.url",
            "status.download_bytes",
            "status.format",
            "status.message",
            "status.phase",
            "status.progress_time",
            "status.size_bytes",
            "status.uploaded",
        ],
        "Network" => &["spec.private.cidr", "status.message"],
        _ => unreachable!("{kind}"),
    }
}

/// Every kind of object there is: what a project holds, and the rest. A new one is in no list, so
/// this fails until somebody says which it is.
#[test]
fn every_field_that_names_an_object_says_where_it_is_looked_up() {
    let of_projects = [
        ("Image", stored_paths(&samples::images())),
        ("Instance", stored_paths(&samples::instances())),
        ("Network", stored_paths(&samples::networks())),
        ("Volume", stored_paths(&samples::volumes())),
    ];
    let others = [
        "Folder",
        "HostNetwork",
        "IdentityProvider",
        "Node",
        "Organization",
        "Project",
        "ProviderNetwork",
        "StoragePool",
        "VolumeType",
    ];
    // Neither stored nor served: nothing outside this crate has them.
    let types_alone = ["NetworkInterface", "ResourceClaim"];
    let mut kinds: BTreeSet<String> = (others.iter().chain(&types_alone))
        .map(|k| (*k).to_owned())
        .collect();
    for (kind, stored) in of_projects {
        kinds.insert(kind.to_owned());
        let named = named(kind);
        for (field, at) in &named {
            let is_written_by_the_server = field.starts_with("status.");
            assert_eq!(
                *at == Named::ByTheServer,
                is_written_by_the_server,
                "{kind} {field}"
            );
        }
        let nothing = names_nothing(kind).iter().copied();
        let said: Vec<_> = named.into_iter().map(|n| n.0).chain(nothing).collect();
        let once: BTreeSet<String> = said.iter().map(|f| (*f).to_owned()).collect();
        assert_eq!(once.len(), said.len(), "{kind}: a field is there twice");
        assert_eq!(stored, once, "{kind}: stored, against what is said here");
    }

    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = BTreeSet::new();
    for (path, text) in sources(&here.join("src")) {
        // This file writes the pattern that is looked for.
        if !path.ends_with("view/tests.rs") {
            let named = kinds_in(&text).map_err(|e| format!("{}: {e}", path.display()));
            found.extend(named.unwrap());
        }
    }
    assert_eq!(found, kinds);

    let elsewhere = sources(&here.join("../crates"));
    assert!(elsewhere.len() > 100, "the other crates are read");
    for (path, text) in elsewhere {
        for kind in types_alone {
            assert!(
                !text.contains(kind),
                "{} uses {kind}: say of its fields what they name",
                path.display()
            );
        }
    }
}

/// The names of the kinds that `text`, of Rust, defines: `type X = Object<..>;`. An error for an
/// object with a spec of its own that has no such name.
fn kinds_in(text: &str) -> Result<Vec<String>, String> {
    let code = text.lines().map(|l| l.split("//").next().unwrap_or(l));
    let words: Vec<&str> = code.flat_map(str::split_whitespace).collect();
    let code = words.join(" ").replace("Object <", "Object<");
    let mut out = Vec::new();
    for (at, _) in code.match_indices("Object<") {
        let (before, args) = (&code[..at], &code[at + "Object<".len()..]);
        // The type itself, and what is written for all of them: `Object<S, St>`.
        if args.trim_start().starts_with("S,") {
            continue;
        }
        // Without the path the type is written with.
        let before = before.trim_end_matches(|c: char| c.is_alphanumeric() || "_:".contains(c));
        let name = (before.trim_end().strip_suffix('=')).and_then(|b| b.rsplit_once("type "));
        match name {
            Some((_, name)) if name.trim().chars().all(char::is_alphanumeric) => {
                out.push(name.trim().to_owned());
            }
            _ => return Err(format!("an object without a name: Object<{args:.60}")),
        }
    }
    Ok(out)
}

#[test]
fn a_kind_is_found_however_it_is_written() {
    for text in [
        "pub type Disk = Object<DiskSpec, DiskStatus>;",
        "pub(crate) type Disk =\n    Object<\n        DiskSpec,\n    >;",
        "pub type Disk = crate::Object<DiskSpec>;",
    ] {
        assert_eq!(kinds_in(text), Ok(vec!["Disk".to_owned()]), "{text}");
    }
    for text in [
        "impl<S, St> From<Object<S, St>> for V {}",
        "// an Object<DiskSpec>",
    ] {
        assert_eq!(kinds_in(text), Ok(vec![]), "{text}");
    }
    assert!(kinds_in("pub struct Made { disk: Object<DiskSpec> }").is_err());
}

/// Every Rust file under `dir`, with its text.
fn sources(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(sources(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            out.push((path, text));
        }
    }
    out
}
/// The [`paths`] of the spec and the status of these.
fn stored_paths(objects: &[impl Serialize]) -> BTreeSet<String> {
    let all = objects.iter().flat_map(|o| paths(&to_json(o)));
    all.filter(|p| !p.starts_with("metadata.")).collect()
}
