use clap::Parser as _;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt as _;
use torngat_oidc::testing::{Answer, Double};

use super::*;
use crate::fake::Pki;
use crate::stats::Phase;
use crate::{Cli, Cmd};

const SESSION: &str = "torngatu1.a.b.c";

/// A request that the fake API read whole.
#[derive(Debug, Clone)]
struct Got {
    /// Its method and path.
    line: String,
    /// What it sent as its bearer.
    bearer: Option<String>,
    /// Whether its connection showed a key.
    key: bool,
    body: String,
}

type Seen = Arc<Mutex<Vec<Got>>>;

/// A cluster's API that answers each request with the status and the body that `answers` gives for it, and a
/// directory for the test's files.
struct Lab {
    dir: PathBuf,
    args: ApiArgs,
    seen: Seen,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Lab {
    async fn new(answers: impl Fn(&Got) -> (u16, Value) + Send + Sync + 'static) -> Self {
        let pki = Pki::new();
        let dir = std::env::temp_dir().join(format!("loadtest-people-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ca_file, key_file) = pki.admin_files(&dir);
        let (seen, answers) = (Seen::default(), Arc::new(answers));
        let serve = async |role| {
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(pki.server_config(role)));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = listener.local_addr().unwrap().to_string();
            let (kept, answers) = (seen.clone(), answers.clone());
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let (tls, seen, answers) = (tls.clone(), kept.clone(), answers.clone());
                    tokio::spawn(async move {
                        let mut to = tls.accept(tcp).await.unwrap();
                        let key = to.get_ref().1.peer_certificates().is_some();
                        while let Some(got) = read_one(&mut to).await {
                            let got = Got { key, ..got };
                            let (status, body) = answers(&got);
                            seen.lock().unwrap().push(got);
                            let body = body.to_string();
                            let head = format!(
                                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n",
                                body.len()
                            );
                            to.write_all((head + &body).as_bytes()).await.unwrap();
                        }
                    });
                }
            });
            vec![at]
        };
        let args = ApiArgs {
            api: serve(torngat_pki::ServerRole::Api).await,
            platform_api: serve(torngat_pki::ServerRole::Platform).await,
            ca_file,
            key_file,
        };
        Self { dir, args, seen }
    }

    fn seen(&self) -> Vec<Got> {
        self.seen.lock().unwrap().clone()
    }

    /// A file of these sessions, all of `acme`.
    fn sessions(&self, tokens: &[&str]) -> PathBuf {
        let file = self.dir.join("sessions");
        let lines: String = tokens.iter().map(|t| format!("acme {t}\n")).collect();
        std::fs::write(&file, lines).unwrap();
        file
    }
}

/// The next request, or `None` once there is none, or its body stays away.
async fn read_one(from: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Got> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(from.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).unwrap();
    let header = |name: &str| {
        let mut lines = head.lines().filter_map(|l| l.split_once(": "));
        lines.find(|(n, _)| *n == name).map(|(_, v)| v.to_owned())
    };
    let length = header("content-length").map_or(0, |n| n.parse().unwrap());
    let mut body = vec![0; length];
    from.read_exact(&mut body).await.ok()?;
    let bearer = header("authorization");
    Some(Got {
        line: head.split(" HTTP/").next().unwrap().to_owned(),
        bearer: bearer.map(|b| b.strip_prefix("Bearer ").unwrap().to_owned()),
        key: false,
        body: String::from_utf8(body).unwrap(),
    })
}

fn on() -> On {
    On {
        stats: Arc::default(),
        stop: Arc::default(),
    }
}

/// The step that `line` asks for.
fn op(line: &str) -> Op {
    match parse(line).unwrap().cmd {
        Cmd::People(args) => args.op,
        _ => unreachable!("the command is `people`"),
    }
}

fn parse(line: &str) -> Result<Cli, clap::Error> {
    let given = "x people --api a --platform-api p --ca-file c --key-file k";
    Cli::try_parse_from(given.split(' ').chain(line.split(' ')))
}

/// The phase of `work`, without its warm-up if `line` asks for none.
async fn work_as(lab: &Lab, line: &str) -> Phase {
    let on = on();
    let warm_up = if line.contains("--warm-up-secs") {
        ""
    } else {
        " --warm-up-secs 0"
    };
    let Op::Work(a) = op(&format!("work {line}{warm_up}")) else {
        unreachable!("the step is `work`")
    };
    work(&lab.args, a, &on).await.unwrap();
    on.stats.rotate("")
}

fn count(phase: &Phase, what: &str) -> u64 {
    phase.counts.get(what).copied().unwrap_or(0)
}

/// The provider is asked for a token with the hash of a secret, and the API gets both; a busy API is asked
/// again. The session is in the file, which its owner alone reads, and not in the report.
#[tokio::test]
async fn a_sign_in_is_the_client_s_and_its_session_is_kept_in_the_file_alone() {
    let provider = Double::start().await;
    let minted = Arc::new(Mutex::new(Vec::new()));
    let asked = minted.clone();
    provider.answers_by(move |_, path, _| {
        asked.lock().unwrap().push(path.to_owned());
        Some(Answer::ok(
            json!({"id_token": "of-the-provider"}).to_string(),
        ))
    });
    let first = AtomicBool::new(true);
    let lab = Lab::new(move |_| match first.swap(false, Ordering::SeqCst) {
        true => (503, json!({})),
        false => (201, json!({"token": SESSION, "session": {}})),
    })
    .await;
    let ca = lab.dir.join("provider.pem");
    std::fs::write(&ca, provider.ca()).unwrap();
    let file = lab.dir.join("kept");
    let line = format!(
        "sign-in --org acme --people 1 --from 7 --client app --provider {} --provider-ca {} --sessions {}",
        provider.address(),
        ca.display(),
        file.display()
    );
    let sign = async || {
        let Op::SignIn(a) = op(&line) else {
            unreachable!("the step is `sign-in`")
        };
        let on = on();
        let done = sign_in(&lab.args, a, &on).await;
        (done.map_err(|e| e.to_string()), on.stats.rotate(""))
    };
    let (done, phase) = sign().await;
    done.unwrap();
    assert_eq!(crate::failures(&phase), 0, "{:?}", phase.failures);
    assert_eq!(phase.hists["sign_in"].count, 1);
    assert_eq!(count(&phase, "sign_in.sent_again"), 1);
    assert!(phase.hists["sign_in"].min_us >= 1_000_000, "with its wait");

    let seen = lab.seen();
    assert_eq!(seen.len(), 2);
    for got in &seen {
        assert_eq!(got.line, "POST /v1/orgs/acme/sessions");
        assert_eq!(got.bearer.as_deref(), Some("of-the-provider"));
    }
    let body: Value = serde_json::from_str(&seen[1].body).unwrap();
    assert_eq!(body["grant"], "provider_token");
    let secret = body["secret"].as_str().unwrap();
    assert_eq!(secret.len(), 43);
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(secret));
    assert_eq!(
        *minted.lock().unwrap(),
        [format!(
            "/mint?client=app&sub=p-00007&nonce=torngatc1.{hash}"
        )]
    );

    let kept = std::fs::read_to_string(&file).unwrap();
    assert_eq!(kept, format!("acme {SESSION}\n"));
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let report = phase.text() + &serde_json::to_string(&phase).unwrap();
    for hidden in [SESSION, "of-the-provider", secret] {
        assert!(!report.contains(hidden), "{report}");
    }
    // A file that is there is not written over, and nobody signs in for it.
    assert!(sign().await.0.is_err());
    assert_eq!(lab.seen().len(), 2);
}

/// What `torngat login` asks again after, and what it does not.
#[tokio::test]
async fn a_sign_in_is_tried_again_when_the_client_would() {
    let provider = Double::start().await;
    provider.answers_by(|_, _, _| Some(Answer::ok(r#"{"id_token": "of-the-provider"}"#)));
    let full = json!({"error": {"details": [{"reason": "TOO_MANY_SESSIONS"}]}});
    let cases = [
        (429, json!({}), true),
        (500, json!({}), true),
        (429, full, false),
        (400, json!({}), false),
    ];
    for (status, body, again) in cases {
        let first = AtomicBool::new(true);
        let lab = Lab::new(move |_| match first.swap(false, Ordering::SeqCst) {
            true => (status, body.clone()),
            false => (201, json!({"token": SESSION})),
        })
        .await;
        let ca = lab.dir.join("provider.pem");
        std::fs::write(&ca, provider.ca()).unwrap();
        let line = format!(
            "sign-in --org acme --people 1 --client app --provider {} --provider-ca {} --sessions {}",
            provider.address(),
            ca.display(),
            lab.dir.join("kept").display()
        );
        let Op::SignIn(a) = op(&line) else {
            unreachable!("the step is `sign-in`")
        };
        let on = on();
        sign_in(&lab.args, a, &on).await.unwrap();
        let phase = on.stats.rotate("");
        assert_eq!(lab.seen().len(), if again { 2 } else { 1 }, "{status}");
        assert!(lab.seen().iter().all(|got| !got.key));
        assert_eq!(count(&phase, "sign_in.sent_again"), u64::from(again));
        assert_eq!(count(&phase, &format!("api.exchange.err.{status}")), 1);
        assert_eq!(outcome(&phase).is_ok(), again, "{status}");
        assert_eq!(phase.hists.contains_key("due.sign_in"), again);
    }
}

/// An answer that is no session is a failure, which does not quote it.
#[tokio::test]
async fn an_answer_that_is_not_understood_is_not_quoted() {
    let provider = Double::start().await;
    provider.answers_by(|_, _, _| Some(Answer::ok(r#"{"id_token": "of-the-provider"}"#)));
    let lab = Lab::new(|_| (201, json!({"token": {"x": SESSION}}))).await;
    let ca = lab.dir.join("provider.pem");
    std::fs::write(&ca, provider.ca()).unwrap();
    let line = format!(
        "sign-in --org acme --people 1 --sign-out --client app --provider {} --provider-ca {}",
        provider.address(),
        ca.display()
    );
    let Op::SignIn(a) = op(&line) else {
        unreachable!("the step is `sign-in`")
    };
    let on = on();
    sign_in(&lab.args, a, &on).await.unwrap();
    let phase = on.stats.rotate("");
    let said = "p-00000 of acme: sign-in: 0: the answer is no session";
    assert_eq!(phase.failures, [said]);
}

/// Each caller makes all the requests, then the next one does; a path has the caller's organization and the
/// next object.
#[tokio::test]
async fn the_callers_take_turns_at_the_rate_given() {
    let lab = Lab::new(|got| {
        let status = if got.line.starts_with("PATCH") {
            500
        } else {
            200
        };
        (status, json!({}))
    })
    .await;
    let file = lab.sessions(&["one", "two"]);
    let line = format!(
        "--sessions {} --get /v1/orgs/{{org}} --touch /v1/orgs/{{org}}/projects/web/instances/i-{{n}} --objects 3 --rate 16 \
         --secs 1 --in-flight 1",
        file.display()
    );
    let started = Instant::now();
    let phase = work_as(&lab, &line).await;
    assert!(started.elapsed() >= Duration::from_millis(900), "too fast");
    let seen = lab.seen();
    // The last ones are given up on a machine that is too slow for the rate.
    assert_eq!(seen.len() as u64 + count(&phase, "not_sent"), 16);
    for (n, got) in seen.iter().enumerate() {
        let who = ["one", "two"][n / 2 % 2];
        assert_eq!(got.bearer.as_deref(), Some(who), "{n}");
        let line = match n % 2 {
            0 => "GET /v1/orgs/acme".to_owned(),
            _ => format!(
                "PATCH /v1/orgs/acme/projects/web/instances/i-{:06}",
                n / 2 % 3
            ),
        };
        assert_eq!(got.line, line, "{n}");
    }
    assert_eq!(count(&phase, "largest_answer_bytes"), 2);
    let changes = seen.iter().filter(|got| got.line.starts_with("PATCH"));
    assert_eq!(count(&phase, NOT_SERVED), changes.count() as u64);
    assert!(outcome(&phase).is_err());
}

/// The administrator and a service account show their keys and no session.
#[tokio::test]
async fn a_key_is_shown_without_a_session() {
    let lab = Lab::new(|_| (200, json!({}))).await;
    let key = lab.args.key_file.display();
    let line = format!("--account-key acme={key} --get /v1/orgs/{{org}} --rate 2 --secs 1");
    let phase = work_as(&lab, &line).await;
    outcome(&phase).unwrap();
    let seen = lab.seen();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|got| got.bearer.is_none() && got.key));
    let phase = work_as(
        &lab,
        "--as-admin system --get /v1/orgs/{org} --rate 2 --secs 1",
    )
    .await;
    outcome(&phase).unwrap();
    assert!(lab.seen().iter().all(|got| got.key));
}

/// A session and somebody who guesses show no key, on the operators' side either: with the administrator's, they
/// would be let in as the administrator.
#[tokio::test]
async fn nobody_else_shows_the_administrator_s_key() {
    let lab = Lab::new(|_| (401, json!({}))).await;
    let file = lab.sessions(&["one"]);
    let sessions = format!("--sessions {}", file.display());
    let key = lab.args.key_file.display();
    let account = format!("--account-key acme={key}");
    for who in [&sessions, "--guess system", &account] {
        work_as(
            &lab,
            &format!("{who} --get /v1/orgs/system --rate 2 --secs 1"),
        )
        .await;
    }
    let seen = lab.seen();
    assert_eq!(seen.len(), 6);
    assert!(seen.iter().all(|got| !got.key), "{seen:?}");
}

/// Also from the moment it was due, so that a wait for those before is seen; with calls never made, the step
/// fails.
#[tokio::test]
async fn a_rate_that_is_not_reached_is_seen() {
    let lab = Lab::new(|_| {
        std::thread::sleep(Duration::from_millis(100));
        (200, json!({}))
    })
    .await;
    let file = lab.sessions(&["one"]);
    let line = format!(
        "--sessions {} --get /x --rate 20 --secs 1 --in-flight 1",
        file.display()
    );
    let phase = work_as(&lab, &line).await;
    let (sent, due) = (&phase.hists["api.get"], &phase.hists["due.get"]);
    assert_eq!(sent.count, due.count);
    assert!(due.max_us > sent.max_us + 200_000, "{phase:?}");
    assert!(count(&phase, "late") > 0);
    assert!(count(&phase, NOT_SENT) > 0);
    let said = outcome(&phase).unwrap_err().to_string();
    assert!(said.contains("the rate was not reached"), "{said}");
}

/// A call that begins a few milliseconds late is one: they are what is looked for.
#[tokio::test]
async fn a_few_milliseconds_are_late() {
    let on = on();
    let pace = Pace {
        total: 2,
        over: Duration::from_millis(100),
        all: true,
        in_flight: 1,
    };
    // The first holds the only place until 10 ms after the second is due.
    let sixty = || tokio::time::sleep(Duration::from_millis(60));
    pace.run(&on, |_, _| sixty()).await;
    assert_eq!(count(&on.stats.rotate(""), "late"), 1);
}

/// The times of the warm-up are not in the phase, and what went wrong in it is.
#[tokio::test]
async fn the_warm_up_is_not_measured() {
    let lab = Lab::new(|_| (200, json!({}))).await;
    let file = lab.sessions(&["one"]);
    let line = format!(
        "--sessions {} --get /x --rate 5 --secs 1 --warm-up-secs 1",
        file.display()
    );
    let phase = work_as(&lab, &line).await;
    assert_eq!(lab.seen().len(), 10);
    assert_eq!(phase.hists["api.get"].count, 5);
    assert_eq!(phase.hists["due.get"].count, 5);

    let first = AtomicU64::new(0);
    let lab = Lab::new(move |_| match first.fetch_add(1, Ordering::SeqCst) {
        0 => (500, json!({})),
        _ => (200, json!({})),
    })
    .await;
    lab.sessions(&["one"]);
    let line = line.replace(
        &file.display().to_string(),
        &lab.dir.join("sessions").display().to_string(),
    );
    assert_eq!(count(&work_as(&lab, &line).await, NOT_SERVED), 1);
}

/// Only the answers for something that is not there are expected.
#[tokio::test]
async fn a_delete_is_to_find_nothing() {
    for (status, fails) in [
        (404, false),
        (409, false),
        (200, true),
        (403, true),
        (500, true),
    ] {
        let lab = Lab::new(move |_| (status, json!({}))).await;
        let file = lab.sessions(&["one"]);
        let line = format!(
            "--sessions {} --delete /x --rate 2 --secs 1",
            file.display()
        );
        let phase = work_as(&lab, &line).await;
        assert_eq!(outcome(&phase).is_err(), fails, "{status}");
    }
}

/// `--touch` takes the path of one instance and nothing else.
#[test]
fn only_an_instance_is_touched() {
    let ok =
        |path: &str| parse(&format!("work --guess a --touch {path} --rate 1 --secs 1")).is_ok();
    assert!(ok("/v1/orgs/{org}/projects/web/instances/i-{n}"));
    for bad in [
        "/v1/orgs/{org}",
        "/v1/orgs/{org}/projects/web",
        "/v1/orgs/{org}/projects/web/networks/n",
        "/v1/orgs/{org}/projects/web/instances/",
        "/v1/orgs/{org}/projects/web/instances/i?x=y",
        "/v1/platform/nodes/n",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}

/// The pages of a list one after the other, and from the first again after the last.
#[tokio::test]
async fn the_pages_of_a_list_are_read_in_turn() {
    let lab = Lab::new(|got| {
        let more = !got.line.contains("page_token");
        let next = more.then_some("second");
        (200, json!({"items": [], "next_page_token": next}))
    })
    .await;
    let file = lab.sessions(&["one"]);
    let line = format!(
        "--sessions {} --get /l?page_size=5 --pages --rate 20 --secs 1 --in-flight 1",
        file.display()
    );
    work_as(&lab, &line).await;
    let seen = lab.seen();
    assert!(seen.len() >= 3, "{seen:?}");
    for (n, got) in seen.iter().enumerate() {
        let page = ["", "&page_token=second"][n % 2];
        assert_eq!(got.line, format!("GET /l?page_size=5{page}"));
    }
}

/// Another session each time; one that is let in is a failure, one that is refused is none.
#[tokio::test]
async fn a_guess_is_to_be_refused() {
    for (status, let_in, fails) in [
        (401, false, false),
        (429, false, false),
        (200, true, true),
        (503, false, true),
    ] {
        let lab = Lab::new(move |_| (status, json!({}))).await;
        let phase = work_as(&lab, "--guess acme --get /v1/orgs/{org} --rate 10 --secs 1").await;
        let mut sent: Vec<_> = lab.seen().into_iter().map(|got| got.bearer).collect();
        let all = sent.len();
        assert!(all > 1);
        sent.sort();
        sent.dedup();
        assert_eq!(sent.len(), all, "a session was sent twice");
        let session = SessionToken::parse(sent[0].as_ref().unwrap());
        assert!(session.is_ok(), "read as a session");
        assert_eq!(crate::failures(&phase) > 0, let_in);
        assert_eq!(outcome(&phase).is_err(), fails, "{status}");
    }
}

/// The file goes once every session has ended, one that was over before too; while one has not, it stays with
/// that one alone.
#[tokio::test]
async fn the_file_goes_with_the_last_session() {
    for (status, stays) in [(204, false), (401, false), (500, true)] {
        let lab = Lab::new(move |got| match got.bearer.as_deref() {
            Some("two") => (status, json!({})),
            _ => (200, json!({})),
        })
        .await;
        let file = lab.sessions(&["one", "two"]);
        let on = on();
        sign_out(&lab.args, &file, 1, &on).await.unwrap();
        let phase = on.stats.rotate("");
        let left = std::fs::read_to_string(&file).ok();
        assert_eq!(left.as_deref(), stays.then_some("acme two\n"), "{status}");
        if stays {
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(crate::failures(&phase) > 0, stays, "{status}");
        let seen = lab.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].line, "DELETE /v1/orgs/acme/sessions/current");
    }
}

/// A sign-out that is cut keeps those that it did not come to, and says so.
#[tokio::test]
async fn a_cut_sign_out_goes_on_where_it_was() {
    let on = on();
    let stop = on.stop.clone();
    let lab = Lab::new(move |_| {
        stop.send_replace(true);
        (200, json!({}))
    })
    .await;
    let file = lab.sessions(&["one", "two", "three"]);
    std::fs::write(lab.dir.join("sessions.left"), "of a run that was killed").unwrap();
    sign_out(&lab.args, &file, 1, &on).await.unwrap();
    assert!(outcome(&on.stats.rotate("")).is_err());
    let left = std::fs::read_to_string(&file).unwrap();
    assert_eq!(left, "acme two\nacme three\n");
    assert!(!lab.dir.join("sessions.left").exists());
}

/// A request is held to the end with a body that is never whole; an answer that comes before is counted.
#[tokio::test]
async fn a_held_request_is_never_whole() {
    let hold_at = async |args: &ApiArgs, line: &str| {
        let Op::Hold(a) = op(&format!("hold {line}")) else {
            unreachable!("the step is `hold`")
        };
        let on = on();
        hold(args, a, &on).await.unwrap();
        on.stats.rotate("")
    };
    let lab = Lab::new(|_| (200, json!({}))).await;
    let file = lab.sessions(&["one"]);
    let line = format!(
        "--sessions {} --post /v1/orgs/{{org}} --count 3 --secs 2",
        file.display()
    );
    let phase = hold_at(&lab.args, &line).await;
    assert_eq!(count(&phase, "hold.held"), 3, "{phase:?}");
    assert!(lab.seen().is_empty(), "a body was whole");

    // A server that answers as soon as it has read the head.
    let pki = Pki::new();
    let tls = pki.server_config(torngat_pki::ServerRole::Api);
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = vec![listener.local_addr().unwrap().to_string()];
    let (ca_file, key_file) = pki.admin_files(&lab.dir);
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut to = tls.accept(tcp).await.unwrap();
        let mut head = [0; 1024];
        let read = to.read(&mut head).await.unwrap();
        let head_read = String::from_utf8_lossy(&head[..read]).into_owned();
        assert!(head_read.starts_with("PUT /part HTTP/1.1\r\n"));
        // Without it the API answers before it has read any of the body: nothing is held.
        assert!(head_read.contains("\r\ncontent-type: application/json\r\n"));
        to.write_all(b"HTTP/1.1 413 X\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
        // Open until the other side has read it.
        while to.read(&mut head).await.is_ok_and(|n| n > 0) {}
    });
    let args = ApiArgs {
        api: at.clone(),
        platform_api: at,
        ca_file,
        key_file,
    };
    let line = format!(
        "--sessions {} --put /part --count 1 --secs 20",
        file.display()
    );
    let phase = hold_at(&args, &line).await;
    assert_eq!(count(&phase, "hold.answered.413"), 1, "{phase:?}");
}

/// A signal ends a step before its time; what was not sent is said.
#[tokio::test]
async fn a_step_ends_early_when_told() {
    let on = on();
    let pace = Pace {
        total: 1000,
        over: Duration::from_secs(1000),
        all: true,
        in_flight: 1,
    };
    let stop = on.stop.clone();
    pace.run(&on, move |_, _| {
        stop.send_replace(true);
        std::future::ready(())
    })
    .await;
    assert_eq!(count(&on.stats.rotate(""), NOT_SENT), 999);

    // Also while it waits for the next moment.
    let pace = Pace {
        total: 2,
        over: Duration::from_secs(1000),
        all: true,
        in_flight: 1,
    };
    on.stop.send_replace(false);
    let stop = on.stop.clone();
    tokio::spawn(async move {
        sleep(Duration::from_millis(50)).await;
        stop.send_replace(true);
    });
    let run = pace.run(&on, |_, _| std::future::ready(()));
    timeout(Duration::from_secs(10), run).await.unwrap();
    assert_eq!(count(&on.stats.rotate(""), NOT_SENT), 1);
}

/// No rate, number or time is without a bound, and a step says who asks and what.
#[test]
fn every_number_has_a_bound() {
    let work = "work --guess acme --get /x";
    assert!(parse(&format!("{work} --rate 5000 --secs 3600 --in-flight 1024")).is_ok());
    for bad in [
        "--rate 5001 --secs 1",
        "--rate 0 --secs 1",
        "--rate 1 --secs 3601",
        "--rate 1",
        "--secs 1",
        "--rate 1 --secs 1 --in-flight 1025",
    ] {
        assert!(parse(&format!("{work} {bad}")).is_err(), "{bad}");
    }
    assert!(parse("work --get /x --rate 1 --secs 1").is_err(), "nobody");
    assert!(
        parse("work --guess acme --rate 1 --secs 1").is_err(),
        "nothing"
    );
    let hold = "hold --guess acme --post /x";
    assert!(parse(&format!("{hold} --count 1024")).is_ok());
    assert!(parse(&format!("{hold} --count 1025")).is_err());
    assert!(parse("hold --guess acme --count 1").is_err(), "no path");
    let sign_in = "sign-in --org acme --client app --provider p --provider-ca c";
    assert!(parse(&format!("{sign_in} --people 512 --each 8 --sessions f")).is_ok());
    assert!(parse(&format!("{sign_in} --people 5001 --sessions f")).is_err());
    assert!(
        parse(&format!("{sign_in} --people 1")).is_err(),
        "sessions lost"
    );
}
