//! The super admin of an organization (#557): what the gate reads for it, and what cannot keep
//! it out.

use time::OffsetDateTime;
use torngat_accounts::testing::{Device, opened, site};
use torngat_accounts::{Account, CodeRecord, EnrolmentCode, Found};

use super::custom::give_own;
use super::grants::{ACME, WEB};
use super::rules::rule_key;
use super::*;

const ACCOUNT_KEY: &str = "iam/orgs/acme/local/emergency/account";
const CODE_KEY: &str = "iam/emergency/orgs/acme";

impl Env {
    /// `acme`'s super admin, open, and its code.
    pub(super) async fn super_admin(&self) -> (CodeRecord, Account) {
        let now = OffsetDateTime::now_utc();
        let (code, account) = opened(&site(), &mut Device::es256(), self.acme, now);
        self.put_raw(CODE_KEY, code.encode().unwrap()).await;
        self.put_raw(ACCOUNT_KEY, account.encode().unwrap()).await;
        (code, account)
    }

    /// The code that the super admin is found to have answered, for a request about `on`.
    async fn opened_by(&self, who: &As, on: &Scope) -> Option<String> {
        let who = Who::User(who.0.clone());
        let read = (self.st.loads).read(&self.st.seam, &who, on, None, false, None);
        read.await.unwrap().opened_by
    }
}

/// Every decision about the super admin reads whether it is open: both records, as they are then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whether_the_super_admin_is_open_is_read_with_each_decision() {
    let e = Env::new().await;
    let (code, account) = e.super_admin().await;
    let who = As::super_admin(e.acme, account.uid());
    let first = e.opened_by(&who, &org()).await.unwrap();
    assert_eq!(e.opened_by(&who, &web()).await.as_ref(), Some(&first));
    // One of an earlier organization of the name, and one who is not the super admin.
    let earlier = As::super_admin(Uuid::from_u128(99), account.uid());
    for other in [earlier, e.user("ada")] {
        assert_eq!(e.opened_by(&other, &org()).await, None);
    }

    let now = OffsetDateTime::now_utc();
    let lasts = EnrolmentCode::DEFAULT_TTL;
    let there = Found::Account(account.clone());
    let recovery = CodeRecord::recovery(e.acme, Some(&code), &there, lasts, now);
    let recovery = recovery.unwrap().1.encode().unwrap();
    for (key, value) in [
        (CODE_KEY, Some(recovery)),
        (CODE_KEY, Some(b"{}".to_vec())),
        (CODE_KEY, None),
        (ACCOUNT_KEY, Some(b"{}".to_vec())),
        (ACCOUNT_KEY, None),
    ] {
        e.put_raw(CODE_KEY, code.encode().unwrap()).await;
        e.put_raw(ACCOUNT_KEY, account.encode().unwrap()).await;
        assert_eq!(e.opened_by(&who, &org()).await.as_ref(), Some(&first));
        match value {
            Some(value) => e.put_raw(key, value).await,
            None => e.delete(key).await,
        }
        for on in [org(), web()] {
            assert_eq!(e.opened_by(&who, &on).await, None, "{key}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// It is there for when the rest is wrong: what others of the organization write, more of it than a read
/// may have or damaged, keeps everybody out but it, and it can put things right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_of_the_organization_keeps_its_super_admin_out() {
    let e = Env::new().await;
    let (_, account) = e.super_admin().await;
    let who = || As::super_admin(e.acme, account.uid());
    e.grant(&org(), "admin", "ada").await;
    e.role("readers", 1, &["network.networks.list"]).await;
    let get = async |who| e.status(who, "GET", NETWORKS).await;
    assert_eq!(get(e.user("ada")).await, StatusCode::OK);

    let stops = async |key: &str| {
        let (ada, account) = (get(e.user("ada")).await, get(who()).await);
        assert_eq!((ada.as_u16(), account.as_u16()), (503, 200), "{key}");
    };
    for key in [
        IDP_KEY,
        "iam/orgs/acme/tags",
        "iam/orgs/acme/projects/web/tags",
        "tenancy/orgs/acme/projects/web",
    ] {
        let before = e.store.get(&at(key)).await.unwrap();
        e.put_raw(key, b"[]".to_vec()).await;
        stops(key).await;
        match before {
            Some(v) => e.put_raw(key, v.value).await,
            None => e.delete(key).await,
        }
    }
    for i in 0..=MAX_SET_ROWS {
        e.put(&rule_key(&format!("r{i}")), json!({})).await;
    }
    stops("deny rules").await;
    let uri = "/v1/orgs/acme/denyRules/r0";
    assert_eq!(e.status(who(), "DELETE", uri).await, StatusCode::OK);

    // It gives a role of the organization's own too, which is then read.
    for on in [ACME, WEB] {
        let (status, _, v) = e.call(who(), "POST", on, give_own("readers", "eve")).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// Another organization's is nobody there, and none is anybody on the platform.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_super_admin_is_nobody_elsewhere() {
    let e = Env::new().await;
    let (_, account) = e.super_admin().await;
    let other = || As::super_admin(Uuid::from_u128(99), account.uid());
    let status = e.status(other(), "GET", NETWORKS).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for who in [other(), As::super_admin(e.acme, account.uid())] {
        let status = e.status(who, "GET", "/v1/platform/nodes").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    e.store.shutdown().await.unwrap();
}

/// Creates the identity provider `name` of `acme`.
async fn new_provider(e: &Env, name: &str) -> (StatusCode, String) {
    let uri = format!("/v1/orgs/acme/identityProviders?identity_provider_id={name}");
    let new = json!({"spec": {"issuer": "https://new.example", "audiences": ["torngat"]}});
    let (status, _, v) = e.call(Roles::default(), "POST", &uri, new).await;
    (status, v)
}

/// Whoever a provider vouches for is never shown as a local user, of whom `local` stands in the provider's
/// place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_provider_is_named_local() {
    let e = Env::new().await;
    e.super_admin().await;
    let (status, v) = new_provider(&e, "local").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let why = "no identity provider is named local: it stands for the organization's local users";
    assert!(v.contains(why), "{v}");
    let (status, v) = new_provider(&e, "locals").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// Whoever a provider vouches for is never shown as the super admin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_identity_provider_has_the_super_admin_s_name() {
    let e = Env::new().await;
    e.super_admin().await;
    let make = async |name: &str| new_provider(&e, name).await;
    let (status, v) = make("emergency").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.contains("no identity provider is named emergency"), "{v}");
    let (status, v) = make("super-admin").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v.contains("no identity provider is named super-admin"),
        "{v}"
    );
    let (status, v) = make("emergencies").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}
