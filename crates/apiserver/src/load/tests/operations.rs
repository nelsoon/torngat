//! Who reads the operations of a project (#555), and what they are told of any other.

use torngat_api::tenancy::State as Life;

use super::conditions::cond;
use super::custom::READS;
use super::grants::{WEB, parsed};
use super::rules::denied_by;
use super::*;

pub(super) const OPERATIONS: &str = "/v1/orgs/acme/projects/web/operations";
const OF_THE_PLATFORM: &str = "/v1/platform/operations";

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// What answers every id that is no operation of the project, but for the id.
fn missing(id: Uuid) -> Value {
    json!({"error": {
        "code": 404, "status": "NOT_FOUND", "message": format!("operations/{id} not found"),
    }})
}

impl Env {
    /// Records an operation with the id `n` under `on`, that says it is of the project `of`.
    pub(super) async fn operation(&self, on: &Scope, n: u128, of: Option<Uuid>) {
        let mut op = json!({"id": id(n), "target": "t", "done": true});
        if let Some(of) = of {
            op["project_uid"] = json!(of);
        }
        let key = torngat_seam::operation_key(on, id(n)).unwrap();
        self.put(key.as_str(), op).await;
    }

    /// The same of the project `web`, as it is now.
    pub(super) async fn operation_of_web(&self, n: u128) {
        let of = uid(&self.store, &web()).await;
        self.operation(&web(), n, Some(of)).await;
    }

    async fn read_at(&self, who: impl Evaluator + 'static, uri: &str) -> (u16, Value) {
        let (status, _, body) = self.call(who, "GET", uri, json!(null)).await;
        (status.as_u16(), parsed(&body))
    }

    /// The ids of the page at `uri`, and the token of the next.
    async fn page(&self, uri: &str) -> (Vec<Uuid>, Option<String>) {
        let (status, v) = self.read_at(self.user("vera"), uri).await;
        assert_eq!(status, 200, "{uri}: {v}");
        let items = v["items"].as_array().unwrap().iter();
        let ids = items.map(|op| op["id"].as_str().unwrap().parse().unwrap());
        let next = v["next_page_token"].as_str().map(str::to_owned);
        (ids.collect(), next)
    }

    /// Makes `web` the project of `uid`, in this state.
    async fn web_is(&self, uid: Uuid, state: Life, mut record: Value) {
        let state = StateKey { uid, state }.encode().unwrap();
        let key = state_key(&web()).unwrap();
        self.put_raw(key.as_str(), state).await;
        record["metadata"]["uid"] = json!(uid);
        self.put(record_key(&web()).unwrap().as_str(), record).await;
    }
}

/// Whoever reads the project reads its operations: with a role on it or on its organization, one of the
/// organization's own that holds the permission, or one whose condition is true. Nobody else does, and
/// the refusal is the same for an operation that is there and one that is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operations_of_a_project_are_read_with_a_role_on_it() {
    let mut e = Env::new().await;
    let _program = e.judged_by(|asked| {
        let all = asked["formulas"].as_array().unwrap().iter();
        Some(all.map(|f| json!({"value": f == "yes"})).collect())
    });
    e.operation_of_web(1).await;
    for role in ["viewer", "editor", "admin"] {
        e.grant(&web(), role, &format!("{role}-here")).await;
        e.grant(&org(), role, &format!("{role}-above")).await;
    }
    e.grant(&org(), "auditor", "audrey").await;
    e.role("follows", 1, &["ops.operations.get"]).await;
    e.role("networks", 2, READS).await;
    e.give_own(WEB, "follows", "fay").await;
    e.give_own(WEB, "networks", "ned").await;
    e.grant_under(&web(), "viewer", "yes", cond("yes")).await;
    e.grant_under(&web(), "viewer", "no", cond("no")).await;
    let there = format!("{OPERATIONS}/{}", id(1));
    let not_there = format!("{OPERATIONS}/{}", id(2));
    for (who, get, list) in [
        ("viewer-here", 200, 200),
        ("editor-here", 200, 200),
        ("admin-here", 200, 200),
        ("viewer-above", 200, 200),
        ("editor-above", 200, 200),
        ("admin-above", 200, 200),
        ("yes", 200, 200),
        ("fay", 200, 403),
        ("no", 403, 403),
        ("ned", 403, 403),
        ("audrey", 403, 403),
        ("nobody", 403, 403),
    ] {
        let one = e.read_at(e.user(who), &there).await;
        assert_eq!(one.0, get, "{who}: {}", one.1);
        let none = e.read_at(e.user(who), &not_there).await;
        if get == 200 {
            assert_eq!(one.1["id"], json!(id(1)), "{who}");
            assert_eq!(none, (404, missing(id(2))), "{who}");
        } else {
            assert_eq!(one, none, "{who}");
        }
        let (status, v) = e.read_at(e.user(who), OPERATIONS).await;
        assert_eq!(status, list, "{who}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// A deny rule takes reading them away, from the administrator too. A suspension does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_refuses_the_operations_and_a_suspension_does_not() {
    let e = Env::new().await;
    e.operation_of_web(1).await;
    e.grant(&org(), "admin", "ada").await;
    let one = format!("{OPERATIONS}/{}", id(1));
    let read = async |uri| e.read_at(e.user("ada"), uri).await;
    for on in [web(), org()] {
        e.suspension_to(&on, "stopped").await;
        for uri in [&one, OPERATIONS] {
            let (status, v) = read(uri).await;
            assert_eq!(status, 200, "{uri} with {on:?} suspended: {v}");
        }
    }
    for permission in ["ops.operations.get", "ops.operations.list"] {
        let mut rule = e.rule_on(&web(), "quiet").await;
        rule["spec"]["permissions"] = json!([permission]);
        rule["spec"]["sets"] = json!([]);
        e.put_rule("quiet", rule.to_string().into_bytes()).await;
        let uri = if permission.ends_with("get") {
            &one
        } else {
            OPERATIONS
        };
        let (status, v) = read(uri).await;
        assert_eq!(status, 403, "{v}");
        let details = denied_by(permission, "orgs/acme/projects/web", &["quiet"]);
        assert_eq!(v["error"]["details"], details);
    }
    e.no_rule("quiet").await;
    assert_eq!(read(&one).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// Q505 b: an id that is no operation of the project in the path is answered as one nobody made, byte
/// for byte, whatever it is, and no list has it: an operation of another project, of the platform, of
/// an earlier project of the name, or recorded without its project. So is any id under a project
/// that is not there. The administrator's key is told no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_id_of_anything_else_is_answered_as_one_nobody_made() {
    let e = Env::new().await;
    testing::write_project(&e.store, "acme", "dev").await;
    let dev = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("dev").unwrap(),
    };
    let of_dev = uid(&e.store, &dev).await;
    e.operation_of_web(1).await;
    e.operation(&dev, 2, Some(of_dev)).await;
    e.operation(&Scope::Platform, 3, None).await;
    e.operation(&web(), 4, Some(Uuid::now_v7())).await;
    e.operation(&web(), 5, None).await;
    e.grant(&org(), "viewer", "vera").await;
    let mut asked = vec![(OPERATIONS.to_owned(), vec![2, 3, 4, 5, 6])];
    asked.push((OPERATIONS.replace("web", "dev"), vec![1, 3, 4, 5, 6]));
    asked.push((OPERATIONS.replace("web", "none"), vec![1, 2, 3, 4, 5, 6]));
    for (under, ids) in asked {
        for n in ids {
            let uri = format!("{under}/{}", id(n));
            let want = (404, missing(id(n)));
            assert_eq!(e.read_at(e.user("vera"), &uri).await, want, "{uri}");
            assert_eq!(e.read_at(Roles::default(), &uri).await, want, "{uri}");
        }
    }
    assert_eq!(e.page(OPERATIONS).await, (vec![id(1)], None));
    // The address that every id had is a path that is not there.
    let gone = format!("/v1/operations/{}", id(1));
    let unknown = e.read_at(Roles::default(), "/v1/nothing").await;
    assert_eq!(e.read_at(Roles::default(), &gone).await, unknown);
    e.store.shutdown().await.unwrap();
}

/// A list has every operation once, in the order of the ids, page by page, also when some are recorded
/// between two pages: those come at the end. What is not the project's is left out, and makes a
/// page shorter, not the list. A token is an id, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operations_are_listed_page_by_page() {
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    for n in 1..=5 {
        e.operation_of_web(n).await;
    }
    let after = |n| format!("{OPERATIONS}?page_size=2&page_token={}", id(n));
    let first = format!("{OPERATIONS}?page_size=2");
    let next = |n| Some(id(n).to_string());
    assert_eq!(e.page(&first).await, (vec![id(1), id(2)], next(2)));
    // A page that ends where the list did goes on with what is recorded after it was read.
    assert_eq!(e.page(&after(2)).await, (vec![id(3), id(4)], next(4)));
    for n in 6..=8 {
        e.operation_of_web(n).await;
    }
    assert_eq!(e.page(&after(4)).await, (vec![id(5), id(6)], next(6)));
    e.operation(&web(), 9, Some(Uuid::now_v7())).await;
    e.operation(&web(), 10, None).await;
    e.operation_of_web(11).await;
    assert_eq!(e.page(&after(6)).await, (vec![id(7), id(8)], next(8)));
    assert_eq!(e.page(&after(8)).await, (vec![], next(10)));
    assert_eq!(e.page(&after(10)).await, (vec![id(11)], None));
    // The one a token names need not be there any more, as in every list.
    assert_eq!(e.page(&after(12)).await, (vec![], None));
    for token in ["web", "..%2Fdev", "", "1"] {
        let uri = format!("{OPERATIONS}?page_token={token}");
        let (status, v) = e.read_at(e.user("vera"), &uri).await;
        assert_eq!(status, 400, "{token}: {v}");
    }
    let (status, v) = e
        .read_at(e.user("vera"), &format!("{OPERATIONS}/web"))
        .await;
    assert_eq!(status, 400, "{v}");
    e.store.shutdown().await.unwrap();
}

/// While the project is being deleted its operations are read as before: its deletes are followed so.
/// Once it is gone nothing is, whatever is left, and one made under its name has none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operations_go_with_their_project() {
    let e = Env::new().await;
    e.operation_of_web(1).await;
    e.grant(&org(), "viewer", "vera").await;
    let one = format!("{OPERATIONS}/{}", id(1));
    let was = uid(&e.store, &web()).await;
    let at = record_key(&web()).unwrap();
    let record = e.store.get(&at).await.unwrap().unwrap().value;
    let record: Value = serde_json::from_slice(&record).unwrap();
    let deleting = Life::Deleting(time::OffsetDateTime::UNIX_EPOCH);
    e.web_is(was, deleting, record.clone()).await;
    assert_eq!(e.read_at(e.user("vera"), &one).await.0, 200);
    assert_eq!(e.page(OPERATIONS).await, (vec![id(1)], None));

    e.delete(state_key(&web()).unwrap().as_str()).await;
    e.delete(at.as_str()).await;
    assert_eq!(e.read_at(e.user("vera"), &one).await, (404, missing(id(1))));
    let (status, v) = e.read_at(e.user("vera"), OPERATIONS).await;
    assert_eq!(status, 404, "{v}");

    e.web_is(Uuid::now_v7(), Life::Active, record).await;
    assert_eq!(e.read_at(e.user("vera"), &one).await, (404, missing(id(1))));
    assert_eq!(e.page(OPERATIONS).await, (vec![], None));
    e.store.shutdown().await.unwrap();
}

/// An operation of the platform is read with a role on the platform, and a project's is not found there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_s_operations_are_the_operator_s() {
    let e = Env::new().await;
    e.operation(&Scope::Platform, 1, None).await;
    e.operation_of_web(2).await;
    e.grant(&Scope::Platform, "platform.viewer", "olga").await;
    e.grant(&org(), "admin", "ada").await;
    let one = format!("{OF_THE_PLATFORM}/{}", id(1));
    let of_web = format!("{OF_THE_PLATFORM}/{}", id(2));
    let (status, v) = e.read_at(As::operator("olga"), &one).await;
    assert_eq!((status, &v["id"]), (200, &json!(id(1))), "{v}");
    let want = (404, missing(id(2)));
    assert_eq!(e.read_at(As::operator("olga"), &of_web).await, want);
    for uri in [&one, &of_web] {
        assert_eq!(e.read_at(e.user("ada"), uri).await.0, 403);
    }
    let mine = format!("{OPERATIONS}/{}", id(2));
    assert_eq!(e.read_at(As::operator("olga"), &mine).await.0, 403);
    e.store.shutdown().await.unwrap();
}
