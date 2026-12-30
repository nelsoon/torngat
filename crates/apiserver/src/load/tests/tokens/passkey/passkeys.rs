//! The passkeys that the super admin enrols by itself, and the one that an administrator removes
//! (`crate::auth::passkey::enrolment`, `crate::super_admin`).

use super::enrolment::{made, new_answer, why};
use super::*;

const REMOVE: &str = "/v1/orgs/acme/superAdmin:removePasskey";
/// What the account's first passkey is called.
const FIRST: &str = "blue key";

pub(super) fn device(id: u8) -> Device {
    let mut device = Device::es256();
    device.id = vec![id; 32];
    device
}

fn without_a_code(mut body: Value) -> Value {
    body.as_object_mut().unwrap().remove("code");
    body
}

impl SuperAdmin {
    /// What `device` answers to a new challenge for an enrolment at `org`.
    async fn proof(&self, org: &str, device: &Device) -> Value {
        let uri = format!("/v1/orgs/{org}/passkeys:challenge?purpose=enrolment");
        let (status, _, v) = self.s.send(page(&uri, json!(null))).await;
        assert_eq!(status, 200, "{v}");
        new_answer(device, &v)
    }

    async fn begins(&self, by: &Device) -> (u16, Value) {
        let answer = self.proof("acme", by).await;
        self.step("acme", "beginEnrolment", json!({"answer": answer}))
            .await
    }

    /// The request that confirms `new`, as `name`, after the account's `by` was shown.
    async fn until_added(&self, by: &Device, new: &mut Device, name: &str) -> Value {
        let (status, v) = self.begins(by).await;
        assert_eq!(status, 200, "{v}");
        let body = without_a_code(made(new, "", &v));
        let (status, v) = self.step("acme", "enrol", body).await;
        assert_eq!(status, 200, "{v}");
        json!({"name": name, "answer": new_answer(new, &v)})
    }

    async fn adds(&self, by: &Device, new: &mut Device, name: &str) -> (u16, Value) {
        let body = self.until_added(by, new, name).await;
        self.step("acme", "confirmEnrolment", body).await
    }

    async fn signs(&self, device: &Device) -> u16 {
        let answer = self.answered_at("acme", device).await;
        self.s.send(page(SIGN_IN, answer)).await.0.as_u16()
    }

    /// By the operator's administrator key.
    async fn removes(&self, name: &str) -> (u16, Value) {
        let body = json!({"name": name});
        let told = self.s.e.call(Roles::default(), "POST", REMOVE, body).await;
        (told.0.as_u16(), parsed(&told.2))
    }

    async fn names(&self) -> Vec<String> {
        let account = self.stored().await;
        account.labels().map(|(l, ..)| l.to_owned()).collect()
    }
}

/// The account enrols up to four passkeys, each of which signs it in; one of them is removed by its name,
/// which ends the account's session, whoever asked; the last never is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_account_adds_passkeys_and_an_administrator_removes_one() {
    let m = SuperAdmin::new().await;
    assert_eq!(m.names().await, [FIRST]);
    let (status, v) = m.removes(FIRST).await;
    assert!(status == 409 && why(&v).contains("the last passkey"), "{v}");
    let mut others = [device(2), device(3), device(4)];
    for (new, name) in others.iter_mut().zip(["safe", "office", "vault"]) {
        let (status, v) = m.adds(&m.device, new, name).await;
        assert_eq!((status, v), (200, json!({})), "{name}");
    }
    let four = [FIRST, "safe", "office", "vault"];
    assert_eq!(m.names().await, four);
    for device in others.iter().chain([&m.device]) {
        assert_eq!(m.signs(device).await, 201);
    }
    let (status, v) = m.begins(&m.device).await;
    assert!(
        status == 400 && why(&v).contains("as many passkeys as it can"),
        "{v}"
    );

    // By the account itself, with its own session: it is over too.
    let cookie = m.cookie().await;
    let remove = |name: &str| cooked("POST", REMOVE, &cookie, json!({"name": name}));
    assert_eq!(m.s.send(remove("cellar")).await.0, 404);
    let (status, _, v) = m.s.send(remove(FIRST)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.get(WHOAMI, &cookie).await.0, 401);
    assert_eq!(m.signs(&m.device).await, 401);
    assert_eq!(m.signs(&others[0]).await, 201);
    assert_eq!(m.names().await, four[1..]);

    let (status, v) = m.begins(&others[0]).await;
    assert_eq!(status, 200, "{v}");
    let has: Vec<_> = others.iter().map(|d| json!(text(&d.id))).collect();
    assert_eq!(v["exclude_credentials"], json!(has));
    for name in ["safe", "office"] {
        assert_eq!(m.removes(name).await.0, 200);
    }
    assert_eq!(m.removes("vault").await.0, 409);
    assert_eq!(m.names().await, ["vault"]);
    m.s.end().await;
}

/// What a passkey answered for one purpose does for no other, and only its answer begins an enrolment: a
/// session does not. A stranger is told the same whatever is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_begins_no_enrolment_and_a_proof_no_session() {
    let m = SuperAdmin::new().await;
    let before = m.s.e.store.export().await.unwrap();
    let begin = async |org: &str, answer: Value| {
        let uri = format!("/v1/orgs/{org}/passkeys:beginEnrolment");
        let (status, head, v) = m.s.send(page(&uri, json!({"answer": answer}))).await;
        assert_eq!(status, 401, "{org}: {v}");
        (head, v)
    };
    let refused = begin("acme", m.answered_at("acme", &m.device).await).await;
    let proof = m.proof("acme", &m.device).await;
    let (status, head, v) = m.s.send(page(SIGN_IN, proof)).await;
    assert_eq!((status.as_u16(), (head, v)), (401, refused.clone()));
    for (org, device) in [("acme", &device(9)), ("nobody", &m.device)] {
        assert_eq!(begin(org, m.proof(org, device).await).await, refused);
    }
    // A challenge that anybody gets goes on with no enrolment.
    let uri = format!("{CHALLENGE}?purpose=enrolment");
    for uri in [CHALLENGE, &uri] {
        let (_, _, v) = m.s.send(page(uri, json!(null))).await;
        let answer = new_answer(&m.device, &v);
        let enrol =
            json!({"sealed": v["sealed"], "client_data_json": "e30", "attestation_object": "e30"});
        let confirm = json!({"name": "safe", "answer": answer});
        for (step, body) in [("enrol", enrol), ("confirmEnrolment", confirm)] {
            assert_eq!(m.step("acme", step, body).await.0, 401, "{step}");
        }
    }
    assert_eq!(m.s.e.store.export().await.unwrap(), before);

    let cookie = m.cookie().await;
    for body in [
        json!({}),
        json!({"code": "x", "answer": m.proof("acme", &m.device).await}),
    ] {
        let mut req = page("/v1/orgs/acme/passkeys:beginEnrolment", body);
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        let (status, _, v) = m.s.send(req).await;
        assert!(
            status == 400 && why(&v).contains("either code or answer"),
            "{v}"
        );
    }
    m.s.end().await;
}

/// An enrolment without a code is of the account as it was: another passkey, one removed, and a recovery
/// end it, and it goes on at no other organization. A name that is taken is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn any_change_of_the_passkeys_ends_an_enrolment_without_a_code() {
    let m = SuperAdmin::new().await;
    let confirm = async |org: &str, body: &Value| {
        let (status, v) = m.step(org, "confirmEnrolment", body.clone()).await;
        (
            status,
            v["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };
    let over = |told: (u16, String)| {
        assert!(
            told.0 == 400 && told.1.contains("ask for another"),
            "{told:?}"
        )
    };
    let one = m.until_added(&m.device, &mut device(2), "safe").await;
    let two = m.until_added(&m.device, &mut device(3), "office").await;
    over(confirm("other", &one).await);
    assert_eq!(confirm("acme", &one).await.0, 200);
    over(confirm("acme", &two).await);

    let taken = m.adds(&m.device, &mut device(3), "safe").await;
    assert!(
        taken.0 == 400 && why(&taken.1).contains("has that name"),
        "{taken:?}"
    );

    let three = m.until_added(&m.device, &mut device(3), "office").await;
    assert_eq!(m.removes("safe").await.0, 200);
    over(confirm("acme", &three).await);

    let four = m.until_added(&m.device, &mut device(3), "office").await;
    m.recover(Vec::new()).await;
    over(confirm("acme", &four).await);
    assert_eq!(m.names().await, [FIRST]);
    m.s.end().await;
}

/// While the operator suspended the organization its account gets no passkey, up to the last step, and one can
/// be taken away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_organization_s_account_gets_no_passkey() {
    let m = SuperAdmin::new().await;
    let mut second = device(2);
    assert_eq!(m.adds(&m.device, &mut second, "safe").await.0, 200);
    let last = m.until_added(&m.device, &mut device(3), "office").await;
    let (status, begun) = m.begins(&m.device).await;
    assert_eq!(status, 200, "{begun}");
    let enrol = without_a_code(made(&mut device(4), "", &begun));
    m.s.e.suspension_to(&org(), "changes").await;
    let (status, v) = m.step("acme", "enrol", enrol).await;
    assert_eq!(status, 403, "{v}");
    let (status, v) = m.step("acme", "confirmEnrolment", last).await;
    assert_eq!(status, 403, "{v}");
    let (status, v) = m.begins(&m.device).await;
    assert_eq!(status, 403, "{v}");
    let (status, v) = m.removes("safe").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.names().await, [FIRST]);
    m.s.end().await;
}

/// Whoever has another organization's super admin is not told here that this one is suspended, or why:
/// what they enrol there is answered the same as when it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_is_not_told_to_another_organization_s_account() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let code = m.code("fresh", "newSetupCode").await;
    let (status, v) = m.enrol("fresh", &code, &mut device(5)).await;
    assert_eq!(status, 200, "{v}");
    let (status, begun) = m.begins(&m.device).await;
    assert_eq!(status, 200, "{begun}");
    let enrol = without_a_code(made(&mut device(2), "", &begun));
    let confirm = m.until_added(&m.device, &mut device(3), "safe").await;
    let told = async || {
        [
            m.step("fresh", "enrol", enrol.clone()).await,
            m.step("fresh", "confirmEnrolment", confirm.clone()).await,
        ]
    };
    let before = told().await;
    for (status, v) in &before {
        assert!(*status == 400 && why(v).contains("ask for another"), "{v}");
    }
    let fresh = Scope::Organization {
        org: Name::new("fresh").unwrap(),
    };
    m.s.e.suspension_to(&fresh, "changes").await;
    assert_eq!(told().await, before);
    m.s.end().await;
}

/// Of two removals at once that would leave none, one passkey stays. A sign-in that comes between what a
/// removal reads and its write, with the passkey that goes or with another, leaves no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_holds_against_what_comes_between() {
    let mut m = SuperAdmin::new().await;
    let mut second = device(2);
    assert_eq!(m.adds(&m.device, &mut second, "safe").await.0, 200);
    // The operator's requests wait after this read; those of the pages do not.
    let held = m.s.held_after_reading_of(CODE_KEY);
    let both = async {
        held.until_entered(2).await;
        // And one more for the read of whichever comes second.
        held.go.add_permits(3);
    };
    let (one, other, ()) = tokio::join!(m.removes(FIRST), m.removes("safe"), both);
    let mut told = [one.0, other.0];
    told.sort_unstable();
    assert_eq!(told, [200, 409], "{one:?} {other:?}");
    let left = m.names().await;
    let left = if left == [FIRST] { &m.device } else { &second };
    assert_eq!(m.names().await.len(), 1);

    for with_the_one_that_goes in [true, false] {
        let mut goes = device(3);
        assert_eq!(m.adds(left, &mut goes, "office").await.0, 200);
        let signs = if with_the_one_that_goes { &goes } else { left };
        let before = held.entered.load(Ordering::SeqCst);
        let meanwhile = async {
            held.until_entered(before + 1).await;
            let told = m.s.send(page(SIGN_IN, m.answered_at("acme", signs).await));
            let told = told.await;
            assert_eq!(told.0, 201, "{}", told.2);
            held.go.add_permits(2);
            cookie_of(&told)
        };
        let ((status, v), cookie) = tokio::join!(m.removes("office"), meanwhile);
        assert_eq!(status, 200, "{v}");
        assert_eq!(held.entered.load(Ordering::SeqCst), before + 2);
        assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());
        assert_eq!(m.get(WHOAMI, &cookie).await.0, 401);
        assert_eq!(m.names().await.len(), 1);
    }
    m.s.end().await;
}

/// That a passkey was shown for another to be added is in the log and among the uses, apart from the
/// sign-ins, also when no passkey comes of it.
#[tokio::test]
async fn an_adding_that_was_begun_is_recorded() {
    let m = SuperAdmin::new().await;
    let (_set, lines) = crate::places::tests::logged("");
    assert_eq!(m.begins(&m.device).await.0, 200);
    let said = "a passkey of the super admin of an organization was used to add another";
    let lines = lines();
    let line = lines.iter().find(|l| l.contains(said)).unwrap();
    assert!(line.contains("acme"), "{line}");
    let first = m.s.e.store.get(&at(&format!("{USES}/000"))).await;
    let first = torngat_accounts::Use::decode(&first.unwrap().unwrap().value).unwrap();
    assert_eq!(first.what(), torngat_accounts::What::Proved);
    m.s.end().await;
}
