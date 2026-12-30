//! The last `admin` of an organization is taken away only while its emergency account opens.

use super::super::local::local;
use super::*;

const ON_ORG: &str = "/v1/orgs/acme/roleBindings";

impl SignedIn {
    /// Gives `who` the role `admin` on `acme`: the path of its role binding.
    async fn an_admin(&self, who: &str) -> String {
        let key = self.e.grant(&org(), "admin", who).await;
        format!("{ON_ORG}/{}", key.rsplit('/').next().unwrap())
    }

    /// The session of somebody who may take roles away and does nothing else.
    async fn remover(&self) -> String {
        let may = ["iam.roleBindings.delete"];
        self.e.role("removes", 43, &may).await;
        self.e.give_own(ON_ORG, "removes", "cid").await;
        self.signed("cid").await
    }

    async fn removes(&self, by: &str, binding: &str) -> (u16, Value) {
        let asked = request("DELETE", binding, by, json!(null));
        let (status, _, v) = self.send(asked).await;
        (status.as_u16(), v)
    }
}

fn refused((status, v): (u16, Value)) {
    assert_eq!(
        (status, &v["error"]["status"]),
        (409, &json!("WOULD_LOCK_OUT"))
    );
    let said = v["error"]["message"].as_str().unwrap();
    assert!(said.contains("emergency account does not open"), "{said}");
}

/// Q837, Q851: the last `admin` takes their own role away, and the emergency account gives `admin` again. It
/// takes the last one away too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_admin_goes_while_the_emergency_account_opens() {
    let m = Emergency::new().await;
    let binding = m.s.an_admin("ann").await;
    let ann = m.s.signed("ann").await;
    let (status, v) = m.s.removes(&ann, &binding).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.s.get(ON_ORG, &ann).await.0, 403);

    let cookie = m.cookie().await;
    let who = json!({"kind": "user", "provider": "idp", "id": "ann"});
    let give = json!({"spec": {"role": "admin", "principal": who}});
    let (status, _, made) = m.s.send(cooked("POST", ON_ORG, &cookie, give)).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(m.s.get(ON_ORG, &ann).await.0, 200);
    let binding = format!("{ON_ORG}/{}", made["metadata"]["uid"].as_str().unwrap());
    let take = cooked("DELETE", &binding, &cookie, json!(null));
    let (status, _, v) = m.s.send(take).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.s.get(ON_ORG, &ann).await.0, 403);

    // A local user who is the last one goes as well, and so does one beside whom a local user is disabled.
    // That one counts for nobody: while the account does not open, the other's role stays.
    let lea = m.s.local_user("lea").await;
    let hers = m.s.session_of(&lea).await;
    let gives_lea = async || {
        let made = m.s.gives(ON_ORG, "admin", local(None, lea.uid())).await;
        format!("{ON_ORG}/{}", made["metadata"]["uid"].as_str().unwrap())
    };
    let of_lea = gives_lea().await;
    assert_eq!(m.s.removes(&hers, &of_lea).await.0, 200);
    assert_eq!(m.s.get(ON_ORG, &hers).await.0, 403);
    let of_lea = gives_lea().await;
    let binding = m.s.an_admin("ann").await;
    m.s.stores(&lea.disabled().unwrap()).await;
    m.recover(Vec::new()).await;
    refused(m.s.removes(&ann, &binding).await);
    m.put_back().await;
    assert_eq!(m.s.removes(&ann, &binding).await.0, 200);
    let (status, v) = m.s.e.by_key("DELETE", &of_lea, json!(null)).await;
    assert_eq!(status, 200, "{v}");
    // Active, she is who is left: no account is asked for.
    m.s.stores(&lea).await;
    gives_lea().await;
    let binding = m.s.an_admin("ann").await;
    m.recover(Vec::new()).await;
    assert_eq!(m.s.removes(&ann, &binding).await.0, 200);
    m.s.end().await;
}

/// It stays while the account does not open: there is none, a recovery waits for its code to be used, one
/// of its records is gone or cannot be read, or it is another organization's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_admin_stays_while_the_account_does_not_open() {
    let m = Emergency::new().await;
    let s = &m.s;
    let binding = s.an_admin("ann").await;
    let ann = s.signed("ann").await;
    let stays = async |why: &str| {
        println!("{why}");
        refused(s.removes(&ann, &binding).await);
        m.put_back().await;
    };
    m.recover(Vec::new()).await;
    stays("a recovery waits").await;
    for key in [ACCOUNT_KEY, CODE_KEY] {
        s.e.delete(key).await;
        stays("one record is gone").await;
        s.e.put_raw(key, b"{".to_vec()).await;
        stays("one cannot be read").await;
    }
    let other = opened(&site(), &mut Device::es256(), Uuid::from_u128(5), now());
    s.e.put_raw(CODE_KEY, other.0.encode().unwrap()).await;
    s.e.put_raw(ACCOUNT_KEY, other.1.encode().unwrap()).await;
    stays("another organization's").await;
    s.e.delete(ACCOUNT_KEY).await;
    s.e.delete(CODE_KEY).await;
    refused(s.removes(&ann, &binding).await);
    s.an_emergency_account("acme").await;
    assert_eq!(s.removes(&ann, &binding).await.0, 200);
    m.s.end().await;
}

/// A recovery between the read of the account and the removal wins: the role stays. The removal rests on
/// the account's record as on its code's: a change of either has it read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_during_the_removal_of_the_last_admin_wins() {
    let mut m = Emergency::new().await;
    let binding = m.s.an_admin("ann").await;
    let ann = m.s.signed("ann").await;
    let held = m.s.held_after_reading_of(CODE_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let during = async |recovers: bool| {
        let before = held.entered.load(Ordering::SeqCst);
        let meanwhile = async {
            held.until_entered(before + 1).await;
            match recovers {
                true => m.recover(Vec::new()).await,
                false => {
                    m.s.e
                        .put_raw(ACCOUNT_KEY, m.account.encode().unwrap())
                        .await
                }
            }
            held.go.add_permits(2);
        };
        let (told, ()) = tokio::join!(m.s.removes(&ann, &binding), meanwhile);
        assert_eq!(held.entered.load(Ordering::SeqCst), before + 2);
        told
    };
    refused(during(true).await);
    m.put_back().await;
    assert_eq!(during(false).await.0, 200);
    m.s.end().await;
}

/// Two last ones taken away at once, by somebody who may: both go while the account opens, and one of them
/// stays while there is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_admins_removed_at_once_leave_the_account_or_one() {
    let s = SignedIn::new().await;
    let cid = s.remover().await;
    for has_account in [false, true] {
        for _ in 0..4 {
            let (ann, bea) = (s.an_admin("ann").await, s.an_admin("bea").await);
            if has_account {
                s.an_emergency_account("acme").await;
            }
            let (one, other) = tokio::join!(s.removes(&cid, &ann), s.removes(&cid, &bea));
            let mut told = [one.0, other.0];
            told.sort_unstable();
            if has_account {
                assert_eq!(told, [200, 200], "{one:?} {other:?}");
                continue;
            }
            assert_eq!(told, [200, 409], "{one:?} {other:?}");
            let left = if one.0 == 200 { bea } else { ann };
            let key = left.replace(ON_ORG, "iam/orgs/acme/bindings");
            s.e.delete(&key).await;
        }
    }
    s.end().await;
}
