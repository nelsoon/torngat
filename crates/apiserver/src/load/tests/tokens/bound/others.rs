//! The binding of the sessions that are not of a person at home: a guest's, a switch, and the super
//! admin's.

use super::super::passkey::{SESSION_KEY, SuperAdmin};
use super::super::switch::{HERE, LETS_IN_KEY, LETS_OUT_KEY, SWITCHES, WHO};
use super::*;

const REFRESH_THERE: &str = "/v1/orgs/partner/sessions/current:refresh";

fn both(made: &Made, pass: &str) -> String {
    format!("{}; {pass}", made.cookie)
}

/// Asserts that a request is told that its session ended.
fn ended(told: &Answered) {
    let said = (told.0.as_u16(), reason(&told.2));
    assert_eq!(said, (401, &json!(SESSION_ENDED)));
}

/// The session `record`, bound long enough ago that its cookie alone is told that it ended.
fn bound_before(record: &[u8]) -> Value {
    let mut record: Value = serde_json::from_slice(record).unwrap();
    assert!(record["bound_key"]["bound_time"].is_string());
    record["bound_key"]["bound_time"] = json!(time_of(now().unix_timestamp() - 2 * MINUTE));
    record
}

impl SignedIn {
    /// `acme` and `partner`, which agreed, with a web interface.
    async fn agreed_with_web() -> Self {
        let mut s = Self::agreed().await;
        s.opens_to_browsers().await;
        s
    }

    /// The answer to somebody with the cookies `home` who asks for a switch.
    async fn goes_with(&self, home: &str) -> Answered {
        let to = json!({"organization": "partner"});
        self.send(from(Some(APP), cooked("POST", SWITCHES, home, to)))
            .await
    }

    /// A switch that its browser may bind.
    async fn switch_offered(&self, home: &str) -> Made {
        let told = self.goes_with(home).await;
        assert_eq!(told.0, 201, "{}", told.2);
        assert_eq!(told.2["session"]["browser_bound"], false);
        made_at("partner", &told)
    }

    async fn there(&self, cookie: &str) -> Answered {
        self.send(get(WHO, cookie)).await
    }

    /// The key of the switch in `made`, and its record.
    async fn switch_record(&self, made: &Made) -> (String, torngat_store::Versioned) {
        let switch = torngat_pki::SwitchToken::parse(text_of(&made.cookie)).unwrap();
        let partner = Name::new("partner").unwrap();
        let (keyspace, path) =
            torngat_iam::switch_path(&partner, &switch.home, switch.session.id());
        let key = format!("{keyspace}/{}", path.join("/"));
        let record = self.e.raw(&key).await;
        (key, record)
    }

    /// Ends the agreement in the half at `key` and has it there again: by hand, so that nothing removes the
    /// switches from before.
    async fn agrees_anew(&self, key: &str) {
        let was = self.e.raw(key).await.value;
        self.e.delete(key).await;
        self.e.put_raw(key, was).await;
    }
}

/// A switch is a session of its own: another cookie, another key and another pass than those of the session
/// at home, and neither opens the other. A copy of the cookie of one that is bound at home makes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_is_bound_to_a_key_of_its_own() {
    let s = SignedIn::agreed_with_web().await;
    let (home, home_both) = s.bound(&Browser::new()).await;
    assert_eq!(s.goes_with(&home).await.0, 503, "without a pass");
    let made = s.switch_offered(&home_both).await;
    assert_eq!(s.there(&made.cookie).await.0, 200, "it has no pass yet");

    let browser = Browser::new();
    let pass = pass_at("partner", &s.registers(&made, &browser).await);
    assert_eq!(s.there(&both(&made, &pass)).await.0, 200);
    assert_eq!(s.there(&made.cookie).await.0, 503);
    let of_home = home_both.split_once("; ").unwrap().1;
    let borrowed = of_home.replace("pass-acme", "pass-partner");
    assert_ne!(of_home, borrowed);
    assert_eq!(s.there(&both(&made, &borrowed)).await.0, 503);
    let (key, record) = s.switch_record(&made).await;
    let record = bound_before(&record.value);
    let its = record["bound_key"]["key"].clone();
    assert_eq!(its, torngat_pki::hex(&browser.key()));
    assert_ne!(its, s.binding(&home).await["key"]);
    s.e.put(&key, record).await;
    ended(&s.there(&made.cookie).await);

    let asked = s.send(asks(REFRESH_THERE, &made.cookie, None)).await;
    assert_eq!(asked.0, 403);
    let shown = browser.answers(&challenge_at("partner", &asked));
    let told = s
        .send(asks(REFRESH_THERE, &made.cookie, Some(&shown)))
        .await;
    let next = both(&made, &pass_at("partner", &told));
    assert_eq!(s.there(&next).await.0, 200);
    // It ends with the session at home, for its browser too.
    let out = cooked("DELETE", CURRENT, &home, json!({}));
    assert_eq!(s.send(out).await.0, 200);
    ended(&s.there(&next).await);
    let told = s.send(asks(REFRESH_THERE, &made.cookie, None)).await;
    over_at("partner", &told);
    s.end().await;
}

/// The revision of its record says that a switch was made after the two agreed, and each of the two writes of
/// a binding gives it a newer one: neither brings back a switch from before they agreed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_binding_brings_back_a_switch_from_before_an_agreement() {
    let s = SignedIn::agreed_with_web().await;
    let home = s.cookie("ann").await;
    for key in [LETS_OUT_KEY, LETS_IN_KEY] {
        let browser = Browser::new();
        let offered = s.switch_offered(&home).await;
        let registered = s.switch_offered(&home).await;
        let pass = pass_at("partner", &s.registers(&registered, &browser).await);
        let with_a_pass = both(&registered, &pass);
        s.agrees_anew(key).await;
        let mut before = Vec::new();
        for made in [&offered, &registered] {
            before.push((made, s.switch_record(made).await.1.revision));
        }
        over_at("partner", &s.registers(&offered, &browser).await);
        for cookie in [&with_a_pass, &registered.cookie, &offered.cookie] {
            ended(&s.there(cookie).await);
        }
        for (made, before) in before {
            let now = s.switch_record(made).await.1.revision;
            assert_eq!(now, before, "{key}: it was written");
        }
        // One that is made now is good, and is bound.
        let made = s.switch_offered(&home).await;
        let pass = pass_at("partner", &s.registers(&made, &browser).await);
        assert_eq!(s.there(&both(&made, &pass)).await.0, 200, "{key}");
    }
    s.end().await;
}

/// The agreement ends between the read of it and each of the two writes, and is there again before the next
/// look: nothing is written, and the switch is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_that_ends_while_a_switch_is_bound_wins() {
    for (is_registered, key) in [
        (false, LETS_OUT_KEY),
        (false, LETS_IN_KEY),
        (true, LETS_OUT_KEY),
        (true, LETS_IN_KEY),
    ] {
        let mut s = SignedIn::agreed_with_web().await;
        let home = s.cookie("ann").await;
        let made = s.switch_offered(&home).await;
        let browser = Browser::new();
        // A registration reads the agreement for its decision first.
        let (req, reads) = match is_registered {
            true => {
                let pass = pass_at("partner", &s.registers(&made, &browser).await);
                (get(WHO, &both(&made, &pass)), 0)
            }
            false => {
                let shown = browser.registers(&made.challenge, &made.offer);
                (asks(&made.register, &made.cookie, Some(&shown)), 1)
            }
        };
        let before = s.switch_record(&made).await.1.revision;
        let held = s.held_after_reading_of(LETS_IN_KEY);
        s.app = web_app(&s.e.st, &s.keys);
        held.go.add_permits(reads);
        let meanwhile = async {
            held.until_entered(reads + 1).await;
            s.agrees_anew(key).await;
            held.go.add_permits(50);
        };
        let (told, ()) = tokio::join!(s.send(req), meanwhile);
        match is_registered {
            true => ended(&told),
            false => over_at("partner", &told),
        }
        let now = s.switch_record(&made).await.1.revision;
        assert_eq!(now, before, "{key} {is_registered}: it was written");
        ended(&s.there(&made.cookie).await);
        s.end().await;
    }
}

/// The super admin's is bound by the answer to its passkey, and its cookie alone opens the
/// organization no more. Its next sign-in is another session with another key, and a recovery ends it for its
/// browser too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_super_admin_s_session_is_bound_too() {
    let m = SuperAdmin::new().await;
    let (s, browser) = (&m.s, Browser::new());
    let signs_in = async || {
        let told = m.sign_in().await;
        assert_eq!(told.0, 201, "{}", told.2);
        assert_eq!(told.2["session"]["browser_bound"], false);
        made_at("acme", &told)
    };
    let made = signs_in().await;
    let pass = pass_of(&s.registers(&made, &browser).await);
    let first = both(&made, &pass);
    assert_eq!(s.who(&first).await, 200);
    assert_eq!(s.who(&made.cookie).await, 503);
    let record = s.e.raw(SESSION_KEY).await.value;
    s.e.put(SESSION_KEY, bound_before(&record)).await;
    ended(&s.send(get(WHOAMI, &made.cookie)).await);
    let creates = |cookie: &str| cooked("POST", NEW_NETWORK, cookie, network());
    ended(&s.send(creates(&made.cookie)).await);
    assert_eq!(s.send(creates(&first)).await.0, 200);

    let second = signs_in().await;
    assert_eq!(s.who(&first).await, 401);
    over(&s.send(asks(REFRESH, &made.cookie, None)).await);
    over(&s.registers(&made, &browser).await);
    assert_eq!(s.who(&second.cookie).await, 200, "it has no key yet");
    let pass = pass_of(&s.registers(&second, &browser).await);
    let second_both = both(&second, &pass);
    assert_eq!(s.who(&second_both).await, 200);
    m.recover(Vec::new()).await;
    ended(&s.send(get(WHOAMI, &second_both)).await);
    over(&s.send(asks(REFRESH, &second.cookie, None)).await);
    m.s.end().await;
}

/// The binding writes the record of the super admin's session too, so what ends that session looks
/// again when it changed: none is left that a sign-out, or a second key, was told of as ended. A sign-in that
/// takes its place meanwhile is another, and stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_of_the_super_admin_s_session_wins_over_its_binding() {
    let mut m = SuperAdmin::new().await;
    // The last read of the gate, which looks twice before a sign-out, and the first of the end.
    for (by_two_keys, read) in [(false, 2), (false, 3), (true, 1), (true, 2)] {
        let made = made_at("acme", &m.sign_in().await);
        let pass = pass_of(&m.s.registers(&made, &Browser::new()).await);
        let with_a_pass = both(&made, &pass);
        let req = match by_two_keys {
            true => {
                let shown = Browser::new().registers(&made.challenge, &made.offer);
                asks(&made.register, &made.cookie, Some(&shown))
            }
            false => cooked("DELETE", CURRENT, &made.cookie, json!({})),
        };
        let app = m.s.held_app(SESSION_KEY);
        let binds = async {
            assert_eq!(m.s.who(&with_a_pass).await, 200);
            bound_before(&m.s.e.raw(SESSION_KEY).await.value);
        };
        let (told, ()) = held_at(app, req, read, binds).await;
        match by_two_keys {
            true => over(&told),
            false => assert_eq!(told.0, 200, "{}", told.2),
        }
        let left = m.s.e.store.get(&at(SESSION_KEY)).await.unwrap();
        assert!(left.is_none(), "{by_two_keys} {read}: it is there");
        assert_eq!(m.s.who(&with_a_pass).await, 401);
    }
    for read in [2, 3] {
        let first = made_at("acme", &m.sign_in().await);
        let out = cooked("DELETE", CURRENT, &first.cookie, json!({}));
        let app = m.s.held_app(SESSION_KEY);
        let signs_in = async { made_at("acme", &m.sign_in().await).cookie };
        let (told, second) = held_at(app, out, read, signs_in).await;
        assert_eq!(told.0, 200, "{}", told.2);
        assert_eq!(m.s.who(&second).await, 200, "the end was not its");
    }
    m.s.end().await;
}

/// A session that is written again at each look is not said to be ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_of_the_super_admin_s_session_that_is_not_made_says_so() {
    let mut m = SuperAdmin::new().await;
    let made = made_at("acme", &m.sign_in().await);
    let out = cooked("DELETE", CURRENT, &made.cookie, json!({}));
    let (held, app) = m.s.held_app(SESSION_KEY);
    // Each try of the end reads it once, after the gate's two reads, which are left alone.
    let all = 2 + 5;
    let writes = async {
        for n in 1..=all {
            held.until_entered(n).await;
            if n > 2 {
                let record = m.s.e.raw(SESSION_KEY).await.value;
                m.s.e.put_raw(SESSION_KEY, record).await;
            }
            held.go.add_permits(1);
        }
    };
    let (told, ()) = tokio::join!(answer_of(app, out), writes);
    assert_eq!(told.0, 503, "{}", told.2);
    assert_eq!(held.entered.load(Ordering::SeqCst), all);
    assert_eq!(m.s.who(&made.cookie).await, 200);
    m.s.end().await;
}

/// A switch that its holder or a second key ends while a write of its binding is under way is not written
/// back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_that_ends_while_it_is_bound_is_not_written_back() {
    let mut s = SignedIn::agreed_with_web().await;
    let home = s.cookie("ann").await;
    // A registration by one key ends nothing of another's before it is written.
    for (is_registered, by_two_keys) in [(false, false), (true, false), (true, true)] {
        let made = s.switch_offered(&home).await;
        let browser = Browser::new();
        // The read before a write, as in the test above.
        let (req, read) = match is_registered {
            true => {
                let pass = pass_at("partner", &s.registers(&made, &browser).await);
                (get(WHO, &both(&made, &pass)), 1)
            }
            false => {
                let shown = browser.registers(&made.challenge, &made.offer);
                (asks(&made.register, &made.cookie, Some(&shown)), 2)
            }
        };
        let (key, _) = s.switch_record(&made).await;
        let app = s.held_app(LETS_IN_KEY);
        let ends = async {
            if by_two_keys {
                over_at("partner", &s.registers(&made, &Browser::new()).await);
            } else {
                let out = cooked("DELETE", HERE, &made.cookie, json!({}));
                assert_eq!(s.send(out).await.0, 200);
            }
        };
        let (told, ()) = held_at(app, req, read, ends).await;
        match is_registered {
            true => assert_eq!(told.0, 401, "{}", told.2),
            false => over_at("partner", &told),
        }
        let left = s.e.store.get(&at(&key)).await.unwrap();
        assert!(left.is_none(), "{is_registered} {by_two_keys}: it is back");
        assert_eq!(s.there(&made.cookie).await.0, 401);
    }
    s.end().await;
}

impl SignedIn {
    /// Another program of the API, whose requests wait once they have read `key`. This one's do not.
    fn held_app(&mut self, key: &'static str) -> (Arc<Held>, axum::Router) {
        let free = self.e.st.seam.clone();
        let held = self.held_after_reading_of(key);
        let app = web_app(&self.e.st, &self.keys);
        self.e.st.seam = free;
        (held, app)
    }
}

/// The answer of the held program to `req`, with what is done `meanwhile`: once its read number `read` was
/// made, and before it is told of it.
async fn held_at<T>(
    (held, app): (Arc<Held>, axum::Router),
    req: Request<Body>,
    read: usize,
    meanwhile: impl Future<Output = T>,
) -> (Answered, T) {
    held.go.add_permits(read - 1);
    let meanwhile = async {
        held.until_entered(read).await;
        let made = meanwhile.await;
        held.go.add_permits(50);
        made
    };
    tokio::join!(answer_of(app, req), meanwhile)
}
