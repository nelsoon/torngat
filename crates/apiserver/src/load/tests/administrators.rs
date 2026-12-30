//! How an organization comes to its first administrator: the first code of its emergency account, and that
//! no identity provider is recorded before that account opens, through the gate and decided by the roles in
//! the store. How it comes to another one is in `tokens/emergency/way_in.rs`.

use super::freeze::LEVELS;
use super::grants::parsed;
use super::*;

const FIRST_CODE: &str = "/v1/platform/organizations/fresh:newSetupCode";
const ANOTHER_CODE: &str = "/v1/platform/organizations/fresh:recoverEmergencyAccount";
const CODE_KEY: &str = "iam/emergency/orgs/fresh";
const ACCOUNT_KEY: &str = "iam/orgs/fresh/local/emergency/account";
const PROVIDERS: &str = "/v1/orgs/fresh/identityProviders";
const LAST: &str = "iam/orgs/fresh/providerchange";
const CORP_KEY: &str = "iam/orgs/fresh/providers/corp";

fn fresh() -> Scope {
    Scope::Organization {
        org: Name::new("fresh").unwrap(),
    }
}

/// The request that records the identity provider `name`.
fn new_provider(name: &str) -> (String, Value) {
    let spec = json!({"issuer": format!("https://{name}.example"), "audiences": ["torngat"]});
    let uri = format!("{PROVIDERS}?identity_provider_id={name}");
    (uri, json!({"spec": spec}))
}

fn why(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

type Stored = Vec<(Key, Versioned)>;

/// The organization `fresh`.
struct Fresh {
    e: Env,
}

impl Fresh {
    /// With an emergency account that opens, and nothing else.
    async fn new() -> Self {
        let f = Self::empty().await;
        f.open_account().await;
        f
    }

    async fn open_account(&self) {
        testing::open_emergency_account(&self.e.store, "fresh").await;
    }

    async fn no_account(&self) {
        self.e.delete(CODE_KEY).await;
        self.e.delete(ACCOUNT_KEY).await;
    }

    /// With nothing in it.
    async fn empty() -> Self {
        let e = Env::new().await;
        let made = "/v1/platform/organizations?organization_id=fresh";
        let (status, _, v) = e
            .call(Roles::default(), "POST", made, json!({"spec": {}}))
            .await;
        assert_eq!(status, 200, "{v}");
        Self { e }
    }

    /// The answer to a request of the administrator's key.
    async fn by_key(&self, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, _, v) = self.e.call(Roles::default(), method, uri, body).await;
        (status.as_u16(), parsed(&v))
    }

    async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (status, v) = self.by_key(method, uri, body).await;
        assert_eq!(status, 200, "{method} {uri}: {v}");
        v
    }

    /// The refusal of a request of the administrator's key, which writes nothing.
    async fn refused(&self, uri: &str, body: Value) -> (u16, Value) {
        let before = self.stored().await;
        let (status, v) = self.by_key("POST", uri, body).await;
        assert_ne!(status, 200, "{uri}: {v}");
        assert_eq!(self.stored().await, before, "{uri}: {v}");
        (status, v)
    }

    async fn stored(&self) -> Stored {
        self.e.store.export().await.unwrap()
    }

    async fn end(self) {
        self.e.store.shutdown().await.unwrap();
    }
}

/// Whatever could let somebody in makes an organization not empty, by its key: also a record that
/// cannot be read. What lets nobody in does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_code_asks_for_an_empty_organization() {
    let f = Fresh::empty().await;
    for (key, what) in [
        ("iam/orgs/fresh/providers/old", "an identity provider"),
        ("iam/orgs/fresh/bindings/b1", "a role binding"),
        ("tenancy/orgs/fresh/projects/web", "a project"),
        ("tenancy/orgs/fresh/folders/dev", "a folder"),
        (ACCOUNT_KEY, "an emergency account"),
        ("iam/orgs/fresh/local/users/u1", "a local user"),
        ("iam/orgs/fresh/local/groups/g1", "a group of local users"),
        ("iam/orgs/fresh/serviceaccounts/app", "a service account"),
        (
            "iam/orgs/fresh/outside/partner",
            "an agreement with another organization",
        ),
    ] {
        f.e.put_raw(key, b"{".to_vec()).await;
        let (status, v) = f.refused(FIRST_CODE, json!({})).await;
        assert_eq!(status, 409, "{key}: {v}");
        assert!(why(&v).contains(&format!("it has {what}:")), "{key}: {v}");
        let how = "`torngat org emergency-code fresh --recover --out FILE`";
        assert!(why(&v).contains(how), "{key}: {v}");
        f.e.delete(key).await;
    }
    // Those of another organization, whose name begins the same, are not its own.
    f.e.put_raw("iam/orgs/fresh2/bindings/b1", b"{".to_vec())
        .await;
    f.e.put_raw("iam/orgs/fresh/roles/ops", b"{".to_vec()).await;
    // What a folder's list has of a project that is not there is nothing in it.
    f.e.put_raw("tenancy/orgs/fresh/infolder/dev/web", b"{".to_vec())
        .await;
    // A code that waits: its use asks for an empty organization again
    // (`empty_is_asked_again_when_a_first_code_is_used`).
    f.e.put_raw(CODE_KEY, b"{".to_vec()).await;
    f.ok("POST", FIRST_CODE, json!({})).await;
    f.end().await;
}

/// What comes between the reads of a request for a first code and its write is not overwritten: the
/// organization is not empty any more, or it is frozen. A write that leaves it empty does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_code_is_written_on_what_it_read() {
    let freeze = json!({"organization": "fresh", "level": "changes", "reason": "unpaid"});
    let role = json!({"permissions": ["network.networks.list"]});
    let account = "/v1/orgs/fresh/serviceAccounts?service_account_id=app";
    let partner = "/v1/orgs/fresh/outsideOrganizations/partner";
    let agreement = json!({"lets_in": false, "lets_out": true});
    for (method, uri, body, want) in [
        ("POST", account, json!({}), 409),
        ("PUT", partner, agreement, 409),
        ("POST", "/v1/platform/freezes", freeze, 403),
        ("POST", "/v1/orgs/fresh/roles?role_id=ops", role, 200),
    ] {
        let f = Fresh::empty().await;
        let state = state_key(&fresh()).unwrap();
        let (read, go) = f.e.store.pause_after_next_get(state);
        let meanwhile = async {
            read.await.unwrap();
            f.ok(method, uri, body).await;
            drop(go);
        };
        let key = Roles::default();
        let asked = ("POST", FIRST_CODE, json!({}));
        let (status, v) = f.e.call_beside(key, asked, meanwhile).await;
        assert_eq!(status, want, "{uri}: {v}");
        let code = f.e.value(CODE_KEY).await;
        assert_eq!(code.is_some(), want == 200, "{uri}");
        f.end().await;
    }
}

/// A freeze holds a first code back, whatever its level, and not a recovery
/// (`every_state_of_an_organization_has_a_way_in`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_organization_gets_no_first_code() {
    for level in LEVELS {
        let f = Fresh::empty().await;
        f.e.freeze_to(&fresh(), level).await;
        let (status, v) = f.refused(FIRST_CODE, json!({})).await;
        assert_eq!(status, 403, "{v}");
        assert_eq!(v["error"]["details"][0]["reason"], "FROZEN", "{v}");
        f.end().await;
    }
}

/// The rule of #557: an organization records an identity provider, the first and each later one, only while
/// its emergency account opens. What is refused writes nothing and says what to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_waits_for_the_emergency_account() {
    #[derive(Debug, Clone, Copy)]
    enum Its {
        Nothing,
        FirstCodeWaits,
        RecoveryWaits,
        AccountDamaged,
        CodeDamaged,
        CodeLost,
    }
    const NONE: &str = "no emergency account yet";
    const SHUT: &str = "an emergency account that does not open";
    for (its, says) in [
        (Its::Nothing, NONE),
        (Its::FirstCodeWaits, NONE),
        (Its::RecoveryWaits, SHUT),
        (Its::AccountDamaged, SHUT),
        (Its::CodeDamaged, SHUT),
        (Its::CodeLost, SHUT),
    ] {
        let f = Fresh::empty().await;
        match its {
            Its::Nothing => {}
            Its::FirstCodeWaits => drop(f.ok("POST", FIRST_CODE, json!({})).await),
            _ => f.open_account().await,
        }
        match its {
            Its::RecoveryWaits => drop(f.ok("POST", ANOTHER_CODE, json!({})).await),
            Its::AccountDamaged => f.e.put_raw(ACCOUNT_KEY, b"{}".to_vec()).await,
            Its::CodeDamaged => f.e.put_raw(CODE_KEY, b"{}".to_vec()).await,
            Its::CodeLost => f.e.delete(CODE_KEY).await,
            _ => {}
        }
        let (uri, body) = new_provider("corp");
        let (status, v) = f.refused(&uri, body).await;
        assert_eq!(status, 400, "{its:?}: {v}");
        let how = "the platform's operator makes a code for a passkey, `torngat org emergency-code \
                   fresh --out FILE`, with --recover";
        for said in [says, how] {
            assert!(why(&v).contains(said), "{its:?}: {v}");
        }
        let waits = matches!(its, Its::FirstCodeWaits | Its::RecoveryWaits);
        let said = why(&v).contains("have the waiting code used, or ");
        assert_eq!(said, waits, "{its:?}: {v}");
        f.end().await;
    }
    let f = Fresh::new().await;
    let (uri, body) = new_provider("corp");
    f.ok("POST", &uri, body).await;
    // A second one, once the account is lost.
    f.e.delete(LAST).await;
    f.no_account().await;
    let (second, body) = new_provider("second");
    let (status, v) = f.refused(&second, body).await;
    assert!(status == 400 && why(&v).contains(NONE), "{v}");
    f.end().await;
}

/// The account that a request for a provider found open is recovered before the provider is written: it is
/// not written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_between_refuses_a_provider() {
    let f = Fresh::new().await;
    let (uri, body) = new_provider("corp");
    // Read after the account was seen to open.
    let (read, go) = f.e.store.pause_after_next_get(at(LAST));
    let meanwhile = async {
        read.await.unwrap();
        f.ok("POST", ANOTHER_CODE, json!({})).await;
        drop(go);
    };
    let asked = ("POST", uri.as_str(), body);
    let (status, v) = f.e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert!(v.contains("does not open"), "{v}");
    assert!(f.e.value(CORP_KEY).await.is_none());
    f.end().await;
}

/// A sign-in with the emergency account, which writes its record, keeps no provider from being recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_between_does_not() {
    let f = Fresh::new().await;
    let (uri, body) = new_provider("corp");
    let (read, go) = f.e.store.pause_after_next_get(at(LAST));
    let meanwhile = async {
        read.await.unwrap();
        let account = f.e.value(ACCOUNT_KEY).await.unwrap();
        f.e.put_raw(ACCOUNT_KEY, account).await;
        drop(go);
    };
    let asked = ("POST", uri.as_str(), body);
    let (status, v) = f.e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    f.end().await;
}
