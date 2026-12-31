//! The client against a stand-in for the formula program, which says what each test has it say.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use torngat_api::custom_constraint::views::{Input, ProjectView, Seen};
use torngat_api::custom_constraint::{ConstrainedKind, MAX_EXPRESSION_LEN};
use torngat_api::view::samples;
use torngat_api::{Name, compute, image, meta, network, storage, tag};
use torngat_formula_client::frame::{read_frame, write_frame};
use torngat_formula_client::message::{Failed, Measured, Truth, names};
use torngat_formula_client::{
    ANSWER_WITHIN, CONNECTIONS, CallError, Checked, Down, Evaluated, Formulas, MAX_FORMULAS,
    MAX_INPUT, Reason,
};

const VM: ConstrainedKind = ConstrainedKind::Instance;
/// Longer than any answer takes, on a loaded machine too.
const LONG: Duration = Duration::from_secs(20);
/// For what is never answered.
const SHORT: Duration = Duration::from_millis(50);
const HELLO: &str = r#"{"protocol":1,"views":["limit/image/1","limit/instance/1","limit/instance/2","limit/network/1","limit/volume/1"],"implementation":"cel-go 0.33.5"}"#;
const TRUE: &str = r#"{"id":ID,"results":[{"value":true}]}"#;

/// What the stand-in does with a request.
#[derive(Clone, Copy)]
enum Act {
    /// Answers this, with the request's id for `ID`.
    Say(&'static str),
    /// The same, twice.
    Twice(&'static str),
    /// Answers that once the test lets it.
    Late(&'static str),
    Silent,
    Close,
}

#[derive(Default)]
struct Record {
    bodies: Mutex<Vec<String>>,
    connections: AtomicUsize,
    closed: AtomicUsize,
    /// For [`Act::Late`].
    late: Notify,
}

struct StandIn {
    dir: TempDir,
    seen: Arc<Record>,
    /// Ends with its connections.
    server: JoinHandle<()>,
}

impl StandIn {
    /// Says `hello`, then does each of `acts` in turn, over all connections, and the last again.
    fn new(hello: &'static str, acts: &[Act]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let seen = Arc::new(Record::default());
        let server = serve(socket(&dir), hello, acts.to_vec(), seen.clone());
        Self { dir, seen, server }
    }

    fn client(&self) -> Formulas {
        client(&self.dir, LONG)
    }

    fn bodies(&self) -> Vec<String> {
        self.seen.bodies.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    async fn sees_closed(&self, n: usize) {
        self.sees(|seen| seen.closed.load(Ordering::SeqCst) >= n)
            .await;
    }

    async fn sees(&self, what: impl Fn(&Record) -> bool) {
        let wait = async {
            while !what(&self.seen) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(LONG, wait).await.unwrap();
    }
}

fn client(dir: &TempDir, within: Duration) -> Formulas {
    let mut c = Formulas::new(socket(dir));
    c.set_within(within);
    c
}

fn socket(dir: &TempDir) -> PathBuf {
    dir.path().join("formulas.sock")
}

fn serve(path: PathBuf, hello: &'static str, acts: Vec<Act>, seen: Arc<Record>) -> JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    let next = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        let mut open = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            seen.connections.fetch_add(1, Ordering::SeqCst);
            let (acts, next, seen) = (acts.clone(), next.clone(), seen.clone());
            open.spawn(async move {
                talk(stream, hello, &acts, &next, &seen).await;
                seen.closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    })
}

/// Until either side closes.
async fn talk(
    mut stream: UnixStream,
    hello: &str,
    acts: &[Act],
    next: &AtomicUsize,
    seen: &Record,
) {
    let mut greeted = false;
    while let Ok(body) = read_frame(&mut stream).await {
        let body = String::from_utf8(body).unwrap();
        seen.bodies.lock().unwrap().push(body.clone());
        let said = if greeted {
            let at = next.fetch_add(1, Ordering::SeqCst).min(acts.len() - 1);
            let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"].to_string();
            match acts[at] {
                Act::Say(s) => s.replace("ID", &id),
                Act::Twice(s) => {
                    // In one piece, so that the second is there when the first is read.
                    let mut both = Vec::new();
                    for _ in 0..2 {
                        let said = s.replace("ID", &id);
                        write_frame(&mut both, said.as_bytes()).await.unwrap();
                    }
                    stream.write_all(&both).await.unwrap();
                    continue;
                }
                Act::Late(s) => {
                    seen.late.notified().await;
                    s.replace("ID", &id)
                }
                Act::Silent => continue,
                Act::Close => return,
            }
        } else {
            greeted = true;
            hello.to_owned()
        };
        if write_frame(&mut stream, said.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn failed(reason: Reason, at: Option<u32>) -> Failed {
    Failed { reason, at }
}

/// Every message of version 1, byte for byte as it goes over the socket.
#[tokio::test]
async fn the_formula_protocol_known_answers() {
    let p = StandIn::new(
        HELLO,
        &[
            Act::Say(
                r#"{"id":ID,"results":[{"names":["resource.spec.vcpus"],"depth":3,"nodes":5},{"failed":"not_allowed","at":4}]}"#,
            ),
            Act::Say(
                r#"{"id":ID,"results":[{"value":true},{"value":false},{"failed":"missing_key","at":2},{"failed":"too_slow"}]}"#,
            ),
            Act::Say(TRUE),
        ],
    );
    let c = p.client();
    let checked = c
        .check(VM, &["resource.spec.vcpus <= 8", "1.5 < 2.0"])
        .await
        .unwrap();
    assert_eq!(checked.implementation, "cel-go 0.33.5");
    let measured = Measured {
        names: vec!["resource.spec.vcpus".into()],
        depth: 3,
        nodes: 5,
    };
    assert_eq!(
        checked.results,
        [
            Checked::Measured(measured),
            Checked::Failed(failed(Reason::NotAllowed, Some(4))),
        ]
    );
    // A number that a floating point one cannot hold.
    let evaluated = c
        .evaluate(
            VM,
            &["a", "b", "c['d']", "e"],
            &json!({"n": 9_007_199_254_740_993_u64}),
        )
        .await
        .unwrap();
    assert_eq!(
        evaluated.results,
        [
            Evaluated::Truth(Truth { value: true }),
            Evaluated::Truth(Truth { value: false }),
            Evaluated::Failed(failed(Reason::MissingKey, Some(2))),
            Evaluated::Failed(failed(Reason::TooSlow, None)),
        ]
    );
    let passes: Vec<_> = evaluated.results.iter().map(Evaluated::passes).collect();
    assert_eq!(passes, [true, false, false, false]);
    let tried = c.try_out(VM, "a", &json!({})).await.unwrap();
    assert!(tried.results[0].passes());

    let hello = concat!(
        r#"{"protocol":1,"views":["limit/instance/1","limit/volume/1","limit/image/1","limit/network/1"],"implementation":"torngat "#,
        env!("CARGO_PKG_VERSION"),
        r#""}"#
    );
    assert_eq!(
        p.bodies(),
        [
            hello,
            r#"{"id":1,"op":"check","env":"limit/instance/1","formulas":["resource.spec.vcpus <= 8","1.5 < 2.0"]}"#,
            r#"{"id":2,"op":"evaluate","env":"limit/instance/1","formulas":["a","b","c['d']","e"],"keep":true,"input":{"n":9007199254740993}}"#,
            r#"{"id":3,"op":"evaluate","env":"limit/instance/1","formulas":["a"],"keep":false,"input":{}}"#,
        ]
    );
    for (reason, word) in [
        (Reason::Syntax, "syntax"),
        (Reason::UnknownName, "unknown_name"),
        (Reason::Type, "type"),
        (Reason::NotAllowed, "not_allowed"),
        (Reason::TooComplex, "too_complex"),
        (Reason::MissingKey, "missing_key"),
        (Reason::Arithmetic, "arithmetic"),
        (Reason::TooSlow, "too_slow"),
        (Reason::Other, "other"),
    ] {
        assert_eq!(serde_json::to_value(reason).unwrap(), json!(word));
    }
}

/// Whatever is not an answer in the protocol fails the call and closes the connection; the next
/// call is on another, and is answered.
#[tokio::test]
async fn an_answer_out_of_the_protocol_fails_every_formula() {
    for bad in [
        Act::Close,
        Act::Say(""),
        Act::Say("true"),
        // Another request's, or of another count.
        Act::Say(r#"{"id":7,"results":[{"value":true}]}"#),
        Act::Say(r#"{"id":ID,"results":[]}"#),
        Act::Say(r#"{"id":ID,"results":[{"value":true},{"value":true}]}"#),
        // No clear true.
        Act::Say(r#"{"id":ID,"results":[{"value":1}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"value":"true"}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"value":null}]}"#),
        Act::Say(r#"{"id":ID,"results":[{}]}"#),
        Act::Say(r#"{"id":ID,"results":[true]}"#),
        Act::Say(r#"{"id":ID,"results":[[true]]}"#),
        Act::Say(r#"[ID,[{"value":true}]]"#),
        Act::Say(r#"{"id":ID,"results":[{"value":false,"value":true}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"value":true,"failed":"type"}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"names":[],"depth":1,"nodes":1}]}"#),
        // Not known, or not possible.
        Act::Say(r#"{"id":ID,"results":[{"value":true}],"more":1}"#),
        Act::Say(r#"{"id":ID,"results":[{"value":true,"more":1}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"value":true}]} {}"#),
        Act::Say(r#"{"id":ID,"results":[{"failed":"because"}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"failed":"type","at":null}]}"#),
        Act::Say(r#"{"id":ID,"results":[{"failed":"type","at":2}]}"#),
    ] {
        let p = StandIn::new(HELLO, &[bad, Act::Say(TRUE)]);
        let c = p.client();
        let what = match bad {
            Act::Say(s) => s,
            _ => "closed",
        };
        let answer = c.evaluate(VM, &["a"], &json!({})).await;
        assert_eq!(answer, Err(CallError::Lost), "{what}");
        p.sees_closed(1).await;
        let next = c.evaluate(VM, &["a"], &json!({})).await.unwrap();
        assert!(next.results[0].passes(), "{what}");
        assert_eq!(p.connections(), 2, "{what}");
    }
}

/// So does no answer in time.
#[tokio::test]
async fn no_answer_in_time_fails_every_formula() {
    let p = StandIn::new(HELLO, &[Act::Say(TRUE), Act::Silent, Act::Say(TRUE)]);
    let mut c = p.client();
    c.evaluate(VM, &["a"], &json!({})).await.unwrap();
    c.set_within(SHORT);
    let answer = c.evaluate(VM, &["a"], &json!({})).await;
    assert_eq!(answer, Err(CallError::Lost));
    p.sees_closed(1).await;
    c.set_within(LONG);
    let next = c.evaluate(VM, &["a"], &json!({})).await.unwrap();
    assert!(next.results[0].passes());
    assert_eq!(p.connections(), 2);
}

/// What is said once more than asked is never read as an answer to the next request.
#[tokio::test]
async fn a_second_answer_is_not_the_next_request_s() {
    let no = r#"{"id":ID,"results":[{"value":false}]}"#;
    let p = StandIn::new(HELLO, &[Act::Twice(TRUE), Act::Say(no)]);
    let c = p.client();
    for passes in [true, false] {
        let answer = c.evaluate(VM, &["a"], &json!({})).await.unwrap();
        assert_eq!(answer.results[0].passes(), passes);
    }
    assert_eq!(p.connections(), 2);
}

/// What a check says of a formula is kept with it: only the names of its view are taken, each once,
/// and a place that is in it.
#[tokio::test]
async fn a_check_that_cannot_be_of_its_formula_is_no_answer() {
    for bad in [
        r#"{"id":ID,"results":[{"names":["resource.spec.size_gib"],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":["resource.name","resource.name"],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":["resource.name\n"],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":["resource.labels.team"],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":["resource.spec.disks.volume"],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":["object"],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":[""],"depth":1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"names":["resource"],"depth":1}]}"#,
        r#"{"id":ID,"results":[{"names":["resource"],"depth":-1,"nodes":1}]}"#,
        r#"{"id":ID,"results":[{"failed":"syntax","at":4}]}"#,
        TRUE,
    ] {
        let p = StandIn::new(HELLO, &[Act::Say(bad)]);
        // Three characters, four bytes.
        let answer = p.client().check(VM, &["'é'"]).await;
        assert_eq!(answer, Err(CallError::Lost), "{bad}");
    }
    let end = r#"{"id":ID,"results":[{"failed":"syntax","at":3}]}"#;
    let p = StandIn::new(HELLO, &[Act::Say(end)]);
    let answer = p.client().check(VM, &["'é'"]).await.unwrap();
    let at_its_end = Checked::Failed(failed(Reason::Syntax, Some(3)));
    assert_eq!(answer.results, [at_its_end]);

    // All that the views have at once.
    for kind in ConstrainedKind::ALL {
        let all: Vec<_> = names(kind).into_iter().collect();
        let measured = json!({"names": all, "depth": u32::MAX, "nodes": u32::MAX});
        let said = format!(r#"{{"id":ID,"results":[{measured}]}}"#);
        let p = StandIn::new(HELLO, &[Act::Say(said.leak())]);
        assert!(p.client().check(kind, &["a"]).await.is_ok(), "{kind:?}");
    }
    assert_eq!(
        Vec::from_iter(names(ConstrainedKind::Volume)),
        [
            "old",
            "old.labels",
            "old.name",
            "old.spec",
            "old.spec.delete_protection",
            "old.spec.size_gib",
            "old.spec.volume_type",
            "project",
            "project.name",
            "project.tags",
            "request",
            "request.method",
            "resource",
            "resource.labels",
            "resource.name",
            "resource.spec",
            "resource.spec.delete_protection",
            "resource.spec.size_gib",
            "resource.spec.volume_type",
        ]
    );
}

/// A program that does not run, or that this release cannot ask, is sent no formula.
#[tokio::test]
async fn a_program_that_cannot_be_asked_is_down() {
    let views = r#""limit/instance/1","limit/volume/1","limit/image/1","limit/network/1""#;
    let of = |protocol: u32, views: &str, implementation: &str| -> &'static str {
        format!(
            r#"{{"protocol":{protocol},"views":[{views}],"implementation":"{implementation}"}}"#
        )
        .leak()
    };
    let (longest, longer) = ("x".repeat(64), "x".repeat(65));
    let last = of(1, views, &longest);
    let p = StandIn::new(last, &[Act::Say(TRUE)]);
    let answer = p.client().evaluate(VM, &["a"], &json!({})).await.unwrap();
    assert_eq!(answer.implementation, longest);
    for hello in [
        of(2, views, "x"),
        of(1, &views.replace("network/1", "network/2"), "x"),
        of(1, "", "x"),
        of(1, views, ""),
        of(1, views, &longer),
        of(1, views, r"x\ny"),
        of(1, views, r#"x","more":"y"#),
        &last[..last.len() - 1],
        "",
    ] {
        let p = StandIn::new(hello, &[Act::Say(TRUE)]);
        let answer = p.client().evaluate(VM, &["a"], &json!({})).await;
        let down = Err(CallError::Down(Down::OtherVersion));
        assert_eq!(answer, down, "{hello}");
        assert_eq!(p.bodies().len(), 1, "{hello}");
    }
    let dir = tempfile::tempdir().unwrap();
    let nobody = client(&dir, SHORT);
    let down = async |why| assert_eq!(nobody.check(VM, &["a"]).await, Err(CallError::Down(why)));
    down(Down::NoSocket).await;
    // It takes the connection and says nothing; then it is gone, and its socket's name is not.
    let listener = UnixListener::bind(socket(&dir)).unwrap();
    down(Down::Silent).await;
    drop(listener);
    down(Down::NoSocket).await;
    let refused = Down::from(std::io::Error::from(ErrorKind::PermissionDenied));
    assert_eq!(refused, Down::NoPermission);
}

/// The program was started again since the last call: no formula is blamed for the connection that
/// it closed.
#[tokio::test]
async fn a_program_started_again_is_asked_on_a_new_connection() {
    let p = StandIn::new(HELLO, &[Act::Say(TRUE)]);
    let c = p.client();
    c.evaluate(VM, &["a"], &json!({})).await.unwrap();
    p.server.abort();
    let _ = p.server.await;
    std::fs::remove_file(socket(&p.dir)).unwrap();
    let down = Err(CallError::Down(Down::NoSocket));
    assert_eq!(c.check(VM, &["a"]).await, down);
    serve(
        socket(&p.dir),
        HELLO,
        vec![Act::Say(TRUE)],
        Arc::new(Record::default()),
    );
    let answer = c.evaluate(VM, &["a"], &json!({})).await.unwrap();
    assert!(answer.results[0].passes());
}

/// No more connections than their number, each used again; a call that finds none is told so.
#[tokio::test]
async fn calls_at_once_share_so_many_connections() {
    let p = StandIn::new(HELLO, &[Act::Say(TRUE)]);
    let c = Arc::new(p.client());
    let ask = |c: Arc<Formulas>| async move { c.evaluate(VM, &["a"], &json!({})).await };
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..40 {
        calls.spawn(ask(c.clone()));
    }
    while let Some(answer) = calls.join_next().await {
        assert!(answer.unwrap().unwrap().results[0].passes());
    }
    assert!(p.connections() <= CONNECTIONS, "{}", p.connections());

    // Those that wait take the places of the first ones once, and by then no other waits.
    let p = StandIn::new(HELLO, &[Act::Silent]);
    let c = Arc::new(client(&p.dir, ANSWER_WITHIN));
    for _ in 0..40 {
        calls.spawn(ask(c.clone()));
    }
    let (mut lost, mut busy) = (0, 0);
    while let Some(answer) = calls.join_next().await {
        match answer.unwrap() {
            Err(CallError::Lost) => lost += 1,
            Err(CallError::Busy) => busy += 1,
            other => panic!("{other:?}"),
        }
    }
    assert!((CONNECTIONS..=2 * CONNECTIONS).contains(&lost), "{lost}");
    assert_eq!(lost + busy, 40);
}

/// The program is at work on a request also when its caller has gone away: its place is held until
/// the answer, which reaches no other call.
#[tokio::test]
async fn a_dropped_call_holds_its_place_until_its_answer() {
    let no = r#"{"id":ID,"results":[{"value":false}]}"#;
    let mut acts = [Act::Late(no); CONNECTIONS + 1];
    acts[CONNECTIONS] = Act::Say(TRUE);
    let p = StandIn::new(HELLO, &acts);
    let c = Arc::new(p.client());
    let ask = |c: Arc<Formulas>| async move { c.evaluate(VM, &["a"], &json!({})).await };
    let dropped: Vec<_> = (0..CONNECTIONS)
        .map(|_| tokio::spawn(ask(c.clone())))
        .collect();
    // A hello and a request on each connection.
    let all = 2 * CONNECTIONS;
    p.sees(|seen| seen.bodies.lock().unwrap().len() == all)
        .await;
    for call in dropped {
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
    }

    let next = tokio::spawn(ask(c.clone()));
    tokio::time::sleep(SHORT).await;
    assert!(!next.is_finished());
    assert_eq!(p.bodies().len(), all);
    p.seen.late.notify_one();
    assert!(next.await.unwrap().unwrap().results[0].passes());
    // Its answer was right, so its connection is used again.
    assert_eq!(p.connections(), CONNECTIONS);
}

/// Nothing is sent of a request over a bound, nor of a formula that the scan refuses.
#[tokio::test]
async fn a_request_over_a_bound_is_not_sent() {
    let p = StandIn::new(HELLO, &[Act::Say(TRUE)]);
    let c = p.client();
    // With its quotes.
    let at = "a".repeat(MAX_INPUT - 2);
    assert!(c.evaluate(VM, &["a"], &at).await.is_ok());
    let sent = p.bodies().len();
    let over = format!("{at}a");
    assert_eq!(c.evaluate(VM, &["a"], &over).await, Err(CallError::Unasked));
    let nested = "(".repeat(30);
    for formulas in [
        &[][..],
        &["a"; MAX_FORMULAS + 1],
        &["a", nested.as_str()],
        // CEL, which the program itself would take.
        &["0x10"],
        &[r"'\u00e9'"],
        &["'''a'''"],
    ] {
        let unasked = CallError::Unasked;
        assert_eq!(c.check(VM, formulas).await, Err(unasked), "{formulas:?}");
        let answer = c.evaluate(VM, formulas, &"a").await;
        assert_eq!(answer, Err(unasked), "{formulas:?}");
    }
    assert_eq!(p.bodies().len(), sent);
}

/// The largest request that can be: the most formulas at their longest, each character written as
/// two, on the largest objects before and after an update.
#[tokio::test]
async fn the_largest_objects_and_formulas_fit_a_request() {
    let longest = |i: usize| Name::new(format!("a{i:062}")).unwrap();
    let labels = (0..meta::MAX_LABELS)
        .map(|i| {
            let key = format!("{i:0>width$}", width = meta::MAX_LABEL_KEY_LEN);
            (key, "\"".repeat(meta::MAX_LABEL_VALUE_LEN))
        })
        .collect();
    let project = ProjectView {
        name: longest(0).to_string(),
        // Its own, and its organization's for other keys.
        tags: (0..2 * tag::MAX_TAGS_PER_NODE)
            .map(|i| (longest(i), longest(i)))
            .collect(),
    };

    let mut vm = samples::instance();
    vm.metadata.name = longest(0);
    vm.metadata.labels = labels;
    vm.metadata.validate().unwrap();
    vm.spec.disks = (0..compute::MAX_DISKS)
        .map(|i| compute::DiskRef { volume: longest(i) })
        .collect();
    vm.spec.interfaces = (0..network::MAX_INTERFACES)
        .map(|i| network::InterfaceRef {
            network: longest(i),
        })
        .collect();
    vm.spec.capabilities = samples::instances()
        .into_iter()
        .flat_map(|i| i.spec.capabilities)
        .collect();

    let mut debian = samples::image();
    debian.metadata = vm.metadata.clone();
    debian.spec.description = "\"".repeat(storage::MAX_DESCRIPTION_LEN);
    let host = "a".repeat(image::MAX_URL_LEN - "https://".len());
    debian.spec.source.url = Some(format!("https://{host}"));
    debian.spec.validate().unwrap();
    assert_eq!(Seen::from(&debian).spec.source.host, host);

    let p = StandIn::new(
        HELLO,
        &[Act::Say(
            r#"{"id":ID,"results":[{"value":true},{"value":true},{"value":true},{"value":true},{"value":true},{"value":true},{"value":true},{"value":true}]}"#,
        )],
    );
    let c = p.client();
    let formula = format!("'{}'", r"\\".repeat((MAX_EXPRESSION_LEN - 2) / 2));
    let formulas = [formula.as_str(); MAX_FORMULAS];
    let vm = Input::update(&vm, &vm, project.clone());
    let image = Input::update(&debian, &debian, project);
    assert!(c.evaluate(VM, &formulas, &vm).await.is_ok());
    assert!(
        c.evaluate(ConstrainedKind::Image, &formulas, &image)
            .await
            .is_ok()
    );
    let largest = p.bodies().iter().map(String::len).max().unwrap();
    assert!(largest > 90 * 1024, "{largest}");
}
