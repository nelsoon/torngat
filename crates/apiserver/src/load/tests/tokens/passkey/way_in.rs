//! The recovery of the super admin is how the operator lets somebody into an organization
//! (#556, owner's decision Q863 a): what an organization can be like, and that it is one for each.

use torngat_api::identity::MAX_PROVIDERS_PER_ORGANIZATION;

use super::super::super::suspension::LEVELS;
use super::enrolment::{FRESH_ACCOUNT, FRESH_CODE, RECOVERY, fresh, why};
use super::*;

const PROVIDERS: &str = "/v1/orgs/fresh/identityProviders";
const CORP: &str = "/v1/orgs/fresh/identityProviders/corp";
const CORP_KEY: &str = "iam/orgs/fresh/providers/corp";
const BINDINGS: &str = "/v1/orgs/fresh/roleBindings";
const RULES: &str = "/v1/orgs/fresh/denyRules";
/// One more than an organization can have, of deny rules and of roles of its own.
const TOO_MANY_RULES: usize = 33;
const TOO_MANY_ROLES: usize = 65;

/// What an organization can be like when nobody administers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Was {
    /// But for its super admin, whose passkeys are lost, as they are in each that has one.
    Empty,
    NoAccount,
    CodeWaits,
    UnreadableAccount,
    UnreadableCode,
    NoRole,
    Stopped,
    OtherProviders,
    NoRoomForAProvider,
    UnreadableProvider,
    OtherUnreadableProvider,
    UnreadableBinding,
    NoRoomForABinding,
    Denied,
    UnreadableRule,
    TooManyRules,
    TooManyRoles,
    Suspended(&'static str),
}

const EVERY: [Was; 19] = [
    Was::Empty,
    Was::NoAccount,
    Was::CodeWaits,
    Was::UnreadableAccount,
    Was::UnreadableCode,
    Was::NoRole,
    Was::Stopped,
    Was::OtherProviders,
    Was::NoRoomForAProvider,
    Was::UnreadableProvider,
    Was::OtherUnreadableProvider,
    Was::UnreadableBinding,
    Was::NoRoomForABinding,
    Was::Denied,
    Was::UnreadableRule,
    Was::TooManyRules,
    Was::TooManyRoles,
    Was::Suspended(LEVELS[0]),
    Was::Suspended(LEVELS[1]),
];

fn new_provider(name: &str) -> (String, Value) {
    let spec = json!({"issuer": format!("https://{name}.example"), "audiences": ["torngat"]});
    let uri = format!("{PROVIDERS}?identity_provider_id={name}");
    (uri, json!({"spec": spec}))
}

/// `role` for the user `id` of `provider`.
fn gives(role: &str, provider: &str, id: &str) -> Value {
    let who = json!({"kind": "user", "provider": provider, "id": id});
    json!({"spec": {"role": role, "principal": who}})
}

impl SuperAdmin {
    async fn damage(&self, key: &str) {
        self.s.e.put_raw(key, b"{".to_vec()).await;
    }

    /// The last create or delete of a provider, and the last stop of `corp`, were longer ago.
    async fn a_minute_later(&self) {
        self.s.e.delete("iam/orgs/fresh/providerchange").await;
        let Some(record) = self.s.e.value(CORP_KEY).await else {
            return;
        };
        if let Ok(mut record) = serde_json::from_slice::<Value>(&record) {
            record["status"]["keys_time"] = json!("2026-12-01T00:00:00Z");
            self.s.e.put(CORP_KEY, record).await;
        }
    }

    async fn make(&self, was: Was) {
        let ok = async |uri: &str, body: Value| {
            let (status, v) = self.operator("POST", uri, body).await;
            assert_eq!(status, 200, "{was:?} {uri}: {v}");
        };
        let provider = async |name: &str| {
            let (uri, body) = new_provider(name);
            ok(&uri, body).await;
            self.a_minute_later().await;
        };
        match was {
            Was::Empty => {}
            Was::NoAccount => {
                self.s.e.delete(FRESH_CODE).await;
                self.s.e.delete(FRESH_ACCOUNT).await;
            }
            Was::CodeWaits => drop(self.code("fresh", RECOVERY).await),
            Was::UnreadableAccount => self.damage(FRESH_ACCOUNT).await,
            Was::UnreadableCode => self.damage(FRESH_CODE).await,
            Was::NoRole => provider("corp").await,
            Was::Stopped => {
                provider("corp").await;
                ok(&format!("{CORP}:disable"), json!({})).await;
                self.a_minute_later().await;
            }
            Was::OtherProviders => provider("p0").await,
            Was::NoRoomForAProvider => {
                for i in 0..MAX_PROVIDERS_PER_ORGANIZATION {
                    provider(&format!("p{i}")).await;
                }
            }
            Was::UnreadableProvider => self.damage(CORP_KEY).await,
            Was::OtherUnreadableProvider => {
                provider("corp").await;
                self.damage("iam/orgs/fresh/providers/old").await;
            }
            Was::UnreadableBinding => self.damage("iam/orgs/fresh/bindings/b1").await,
            Was::NoRoomForABinding => {
                provider("corp").await;
                for _ in 0..MAX_ROLE_BINDINGS_PER_NODE {
                    self.s.e.grant(&fresh(), "admin", "gone").await;
                }
            }
            Was::Denied => {
                let spec = json!({"principals": [{"kind": "users"}], "sets": ["changes"]});
                let rule = json!({"node": node(&fresh()), "spec": spec});
                ok(&format!("{RULES}?deny_rule_id=all"), rule).await;
            }
            Was::UnreadableRule => self.damage("iam/orgs/fresh/denyrules/all").await,
            Was::TooManyRules => {
                for i in 0..TOO_MANY_RULES {
                    self.damage(&format!("iam/orgs/fresh/denyrules/r{i}")).await;
                }
            }
            Was::TooManyRoles => {
                for i in 0..TOO_MANY_ROLES {
                    self.damage(&format!("iam/orgs/fresh/roles/r{i}")).await;
                }
            }
            Was::Suspended(level) => drop(self.s.e.suspension_to(&fresh(), level).await),
        }
    }

    /// `uri` with the etag of the record at `key`, which cannot be read.
    async fn at_its_etag(&self, uri: &str, key: &str) -> String {
        let v = self.s.e.store.get(&at(key)).await.unwrap().unwrap();
        let etag = crate::revision::etag(testing::cluster(), v.revision).0;
        format!("{uri}?etag={}", etag.replace('"', "%22"))
    }
}

/// Whatever an organization is like, the operator recovers its super admin, somebody of the customer
/// uses the code, and with that account names a person who administers the organization then: if with a
/// repair before that, by the account itself, but for the resume of a suspension. This is
/// the last way in: a state added to an organization that can keep everybody out gets a line here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_state_of_an_organization_has_a_way_in() {
    for was in EVERY {
        let m = SuperAdmin::new().await;
        m.make_fresh().await;
        testing::open_super_admin(&m.s.e.store, "fresh").await;
        m.make(was).await;

        let code = m.code("fresh", RECOVERY).await;
        let mut device = Device::es256();
        let (status, v) = m.enrol("fresh", &code, &mut device).await;
        assert_eq!(status, 200, "{was:?}: {v}");
        let told = m.signs_in("fresh", &device).await;
        assert_eq!(told.0, 201, "{was:?}: {}", told.2);
        let cookie = cookie_of(&told);
        let asks = async |method: &str, uri: &str, body: Value| {
            let (status, _, v) = m.s.send(cooked(method, uri, &cookie, body)).await;
            (status.as_u16(), v)
        };
        let ok = async |method: &str, uri: &str, body: Value| {
            let (status, v) = asks(method, uri, body).await;
            assert_eq!(status, 200, "{was:?} {method} {uri}: {v}");
            v
        };
        let refused = async |(uri, body): (String, Value), code: u16, says: &str| {
            let (status, v) = asks("POST", &uri, body).await;
            assert_eq!(status, code, "{was:?} {uri}: {v}");
            assert!(why(&v).contains(says), "{was:?} {uri}: {v}");
        };
        let ann_is_admin = |of: &str| (BINDINGS.to_owned(), gives("admin", of, "ann"));
        let delete_damaged = async |uri: &str, key: &str| {
            let uri = m.at_its_etag(uri, key).await;
            ok("DELETE", &uri, json!({})).await;
        };

        let mut of = "corp";
        match was {
            Was::Stopped => {
                let etag = ok("GET", CORP, json!({})).await["metadata"]["etag"].clone();
                ok("POST", &format!("{CORP}:enable"), json!({"etag": etag})).await;
            }
            Was::NoRoomForAProvider => {
                refused(new_provider("corp"), 400, "4 identity providers").await;
                of = "p2";
            }
            Was::UnreadableProvider => {
                let says = "corp cannot be read: delete it first";
                refused(new_provider("next"), 400, says).await;
                delete_damaged(CORP, CORP_KEY).await;
                m.a_minute_later().await;
                // Its name is never another provider's.
                refused(new_provider("corp"), 409, "corp").await;
                of = "next";
            }
            Was::OtherUnreadableProvider => {
                let (one, key) = (format!("{PROVIDERS}/old"), "iam/orgs/fresh/providers/old");
                delete_damaged(&one, key).await;
            }
            Was::NoRoomForABinding => {
                refused(ann_is_admin("corp"), 400, "256 role bindings").await;
                // One for ann, and one for whom ann names.
                for one in &m.s.e.ids(&fresh()).await[..2] {
                    ok("DELETE", &format!("{BINDINGS}/{one}"), json!({})).await;
                }
            }
            // No role is given while there are too many: the account deletes one first.
            Was::TooManyRoles => {
                refused(ann_is_admin("corp"), 503, "cannot be checked now").await;
                delete_damaged("/v1/orgs/fresh/roles/r0", "iam/orgs/fresh/roles/r0").await;
            }
            Was::Suspended(_) => {
                refused(new_provider("corp"), 403, "suspended").await;
                let (_, v) = m
                    .operator("GET", "/v1/platform/suspensions", json!({}))
                    .await;
                m.s.e.resume(v["items"][0]["uid"].as_str().unwrap()).await;
            }
            _ => {}
        }
        let its_key = format!("iam/orgs/fresh/providers/{of}");
        if m.s.e.value(&its_key).await.is_none() {
            let (uri, body) = new_provider(of);
            ok("POST", &uri, body).await;
        }
        let (uri, body) = ann_is_admin(of);
        let made = ok("POST", &uri, body).await;
        let mut ann = As::of(uid(&m.s.e.store, &fresh()).await, "ann");
        let provider = made["spec"]["principal"]["provider_uid"].clone();
        ann.0.provider_uid = serde_json::from_value(provider).unwrap();
        // Which only an administrator can.
        let administers = async || {
            let viewer = gives("viewer", of, &format!("v{}", Uuid::now_v7()));
            let told = m.s.e.call(ann.clone(), "POST", BINDINGS, viewer).await;
            told.0 == 200
        };
        // What holds everybody but the account.
        let holds: Vec<_> = match was {
            Was::Denied | Was::UnreadableRule => vec!["denyrules/all".to_owned()],
            Was::TooManyRules => (0..TOO_MANY_RULES)
                .map(|i| format!("denyrules/r{i}"))
                .collect(),
            _ => Vec::new(),
        };
        if !holds.is_empty() {
            assert!(!administers().await, "{was:?}");
        }
        for one in holds {
            let uri = format!("/v1/orgs/fresh/{}", one.replace("denyrules", "denyRules"));
            delete_damaged(&uri, &format!("iam/orgs/fresh/{one}")).await;
        }
        assert!(administers().await, "{was:?}");
        m.s.end().await;
    }
}
