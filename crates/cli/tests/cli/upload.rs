//! `torngat image upload`.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::IntoResponse as _;
use serde_json::json;
use torngat_apiserver::{Listener, testing};
use torngat_store::{Key, Precondition};

use super::{CA, Env, Fails, IN_ACME, Out, command, serve_app};

const PROJECT: &str = "acme/web";

/// A project and the volume type `fast`.
async fn env() -> Env {
    let e = Env::new().await;
    testing::write_project(&e.store, "acme", "web").await;
    e.ok(&[
        "pool", "create", "n1-data", "--node", "n1", "--driver", "lvm", "--source", "data",
    ])
    .await;
    e.ok(&["volume-type", "create", "fast", "--pool", "n1-data"])
        .await;
    e
}

/// `len` bytes that differ from part to part.
fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i / 4096 % 251) as u8).collect()
}

/// Three parts.
const THREE_PARTS: usize = 40 << 20;

fn file(e: &Env, name: &str, data: &[u8]) -> PathBuf {
    let path = e.dir.path().join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn upload<'a>(name: &'a str, path: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["--project", PROJECT, "image", "upload", name, path];
    args.extend(["--type", "fast"]);
    args.extend_from_slice(more);
    args
}

async fn run_at(e: &Env, api: &str, args: &[&str]) -> Out {
    e.exec(args, "key", api).await
}

async fn images(e: &Env, platform: bool) -> usize {
    let args: &[&str] = if platform {
        &["image", "--platform", "list", "-o", "json"]
    } else {
        &["--project", PROJECT, "image", "list", "-o", "json"]
    };
    e.ok(args).await.json().as_array().unwrap().len()
}

async fn shown(e: &Env, name: &str) -> serde_json::Value {
    e.ok(&["--project", PROJECT, "image", "show", name])
        .await
        .json()
}

/// A server of [`Env`]'s API that answers a part with what `answer` says of it, if anything, once it
/// read the part, as the API does: `answer` gets the part's number and how many were sent before.
/// Beside it, how many parts were sent.
async fn parts_api(
    e: &Env,
    answer: impl Fn(&str, usize) -> Option<u16> + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>) {
    let sent = Arc::new(AtomicUsize::new(0));
    let (count, answer) = (sent.clone(), Arc::new(answer));
    let app = testing::both_sides(testing::state(&e.store, e.dir.path())).layer(
        axum::middleware::from_fn(move |req: Request, next: Next| {
            let (count, answer) = (count.clone(), answer.clone());
            async move {
                let part = req.uri().path().rsplit_once("/upload/parts/");
                let code =
                    part.and_then(|(_, part)| answer(part, count.fetch_add(1, Ordering::SeqCst)));
                let Some(code) = code else {
                    return next.run(req).await;
                };
                let _ = axum::body::to_bytes(req.into_body(), usize::MAX).await;
                let error = json!({"error": {"code": code, "message": "made to fail by the test"}});
                let code = axum::http::StatusCode::from_u16(code).unwrap();
                (code, axum::Json(error)).into_response()
            }
        }),
    );
    (serve(e, app).await, sent)
}

async fn serve(e: &Env, app: axum::Router) -> String {
    let (chain, key) = &e.api_tls;
    serve_app(app, Listener::Loopback, chain.as_bytes(), key.as_bytes()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_uploaded_is_refused_before_anything_is_made() {
    let e = env().await;
    let empty = file(&e, "empty", b"");
    let good = file(&e, "good", b"an image");
    let huge = e.dir.path().join("huge");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len((625 << 30) + 1)
        .unwrap();
    let dir = e.dir.path().to_str().unwrap().to_owned();
    for (path, why) in [
        (dir.as_str(), "not a regular file"),
        ("/dev/null", "not a regular file"),
        ("no-such-file", "cannot read"),
        (empty.to_str().unwrap(), "is empty"),
        (huge.to_str().unwrap(), "is at most 671088640000"),
    ] {
        let o = e.run(&upload("debian", path, &[])).await;
        assert!(
            o.code == 1 && o.stderr.contains(why),
            "{path}: {}",
            o.stderr
        );
    }
    // The operator's limit, which the operator may read.
    e.store
        .put(
            Key::new("platform", ["settings", "images"]).unwrap(),
            serde_json::to_vec(&json!({"max_image_gib": 1})).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    std::fs::File::create(&huge)
        .unwrap()
        .set_len((1 << 30) + 1)
        .unwrap();
    let huge = huge.to_str().unwrap();
    let o = e
        .run(&[
            "image",
            "--platform",
            "upload",
            "debian",
            huge,
            "--type",
            "fast",
        ])
        .await;
    assert!(
        o.code == 1 && o.stderr.contains("is at most 1073741824"),
        "{}",
        o.stderr
    );

    let good = good.to_str().unwrap();
    let other = torngat_pki::hex_sha256(b"another image");
    let o = e
        .run(&upload("debian", good, &["--checksum", &other]))
        .await;
    let is = torngat_pki::hex_sha256(b"an image");
    assert!(
        o.code == 1 && o.stderr.contains(&is) && o.stderr.contains("nothing was sent"),
        "{}",
        o.stderr
    );
    let o = e.run(&upload("debian", good, &["--checksum", "abc"])).await;
    // Refused by the command line, before the file is read.
    assert!(
        o.code == 2 && o.stderr.contains("64 hex digits"),
        "{}",
        o.stderr
    );
    let o = e
        .run(&["image", "upload", "debian", good, "--type", "fast"])
        .await;
    assert!(
        o.code == 1 && o.stderr.contains("--project"),
        "{}",
        o.stderr
    );
    assert_eq!(images(&e, false).await + images(&e, true).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_is_made_from_a_file() {
    let e = env().await;
    let data = bytes(THREE_PARTS);
    let sha256 = torngat_pki::hex_sha256(&data);
    let path = file(&e, "debian.qcow2", &data);
    let path = path.to_str().unwrap();
    let (api, sent) = parts_api(&e, |_, _| None).await;
    let upper = sha256.to_ascii_uppercase();
    let more = ["--checksum", &upper, "--description", "Debian 13"];
    let o = run_at(&e, &api, &upload("debian", path, &more)).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(sent.load(Ordering::SeqCst), 3);
    // The create's operation, as `image import` answers it.
    let op = o.json();
    assert_eq!(
        (&op["verb"], &op["done"]),
        (&json!("create"), &json!(false))
    );
    // No terminal, no progress.
    assert_eq!(
        o.stderr,
        format!("{IN_ACME}the API's check matched: SHA-256 {sha256}\n")
    );
    let image = shown(&e, "debian").await;
    assert_eq!(image["status"]["pending_operation"], op["id"]);
    assert_eq!(image["status"]["uploaded"], true);
    assert_eq!(image["spec"]["source"]["checksum"]["sha256"], sha256);
    assert_eq!(image["spec"]["description"], "Debian 13");
    // Sent already: nothing is sent again, and the same operation is answered.
    let o = run_at(&e, &api, &upload("debian", path, &[])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["id"], op["id"]);
    assert_eq!(sent.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_image_is_uploaded_and_waited_for() {
    let e = env().await;
    let path = file(&e, "debian.raw", b"an image");
    let path = path.to_str().unwrap();
    let o = e
        .run(&[
            "-o",
            "json",
            "image",
            "--platform",
            "upload",
            "debian",
            path,
            "--type",
            "fast",
            "--wait",
            "--timeout",
            "0",
        ])
        .await;
    // Not done in time: nothing imports it here.
    assert_eq!(o.code, 3, "{}", o.stderr);
    assert_eq!(o.json()["verb"], "create");
    assert!(o.stderr.contains("check matched"), "{}", o.stderr);
    assert_eq!(images(&e, true).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_part_that_fails_is_sent_again() {
    let e = env().await;
    let path = file(&e, "d", &bytes(THREE_PARTS));
    let (api, sent) = parts_api(&e, |_, before| (before == 1).then_some(503)).await;
    let o = run_at(&e, &api, &upload("debian", path.to_str().unwrap(), &[])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(sent.load(Ordering::SeqCst), 4);
    assert!(o.stderr.contains("sending again"), "{}", o.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_ended_early_is_taken_up() {
    let e = env().await;
    let path = file(&e, "d", &bytes(THREE_PARTS));
    let path = path.to_str().unwrap();
    let (broken, sent) = parts_api(&e, |part, _| (part == "2").then_some(400)).await;
    let o = run_at(&e, &broken, &upload("debian", path, &[])).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    // A refusal is not asked again.
    assert_eq!(sent.load(Ordering::SeqCst), 2);
    for said in [
        "made to fail by the test",
        "run the same command again",
        "torngat image delete debian --project acme/web",
    ] {
        assert!(o.stderr.contains(said), "{said}: {}", o.stderr);
    }

    // A part past the file's last, which another client sent: it could not be taken out.
    let uid = shown(&e, "debian").await["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_owned();
    let past = e.dir.path().join("uploads").join(uid).join("part-00004");
    std::fs::write(&past, b"x").unwrap();
    let o = e.run(&upload("debian", path, &[])).await;
    assert!(
        o.code == 1 && o.stderr.contains("exists already"),
        "{}",
        o.stderr
    );
    std::fs::remove_file(past).unwrap();

    // Another file, or another --type, is not that upload.
    let other = file(&e, "other", b"another image");
    for args in [
        upload("debian", other.to_str().unwrap(), &[]),
        upload("debian", path, &["--description", "x"]),
    ] {
        let o = e.run(&args).await;
        assert!(
            o.code == 1 && o.stderr.contains("exists already"),
            "{}",
            o.stderr
        );
    }

    let (api, sent) = parts_api(&e, |part, _| (part == "1").then_some(400)).await;
    let o = run_at(&e, &api, &upload("debian", path, &[])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // Part 1 is there.
    assert_eq!(sent.load(Ordering::SeqCst), 2);
    assert_eq!(shown(&e, "debian").await["status"]["uploaded"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_changes_while_it_is_sent_makes_no_image() {
    let e = env().await;
    let data = bytes(THREE_PARTS);
    let path = file(&e, "d", &data);
    let mut within = data.clone();
    within[20 << 20] ^= 1;
    let mut longer = data.clone();
    longer.push(0);
    for after in [within, data[..20 << 20].to_vec(), longer] {
        std::fs::write(&path, &data).unwrap();
        let file = path.clone();
        let (api, _) = parts_api(&e, move |part, _| {
            if part == "1" {
                std::fs::write(&file, &after).unwrap();
            }
            None
        })
        .await;
        let o = run_at(&e, &api, &upload("debian", path.to_str().unwrap(), &[])).await;
        assert_eq!(o.code, 1, "{}", o.stderr);
        assert!(
            o.stderr.contains("changed while it was being sent")
                && o.stderr.contains("the upload is cancelled"),
            "{}",
            o.stderr
        );
        assert!(!o.stderr.contains("check matched"), "{}", o.stderr);
        assert_eq!(images(&e, false).await, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_check_of_the_api_that_does_not_match_is_said() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let uploads = e.dir.path().join("uploads");
    let fails: Fails = Arc::new(move |_, path, _| {
        if path.ends_with("/upload:finish") {
            // Damaged where it is kept.
            for dir in std::fs::read_dir(&uploads).unwrap() {
                std::fs::write(dir.unwrap().path().join("part-00001"), b"an imagE").unwrap();
            }
        }
        None
    });
    let api = e.api_failing(fails).await;
    let o = run_at(&e, &api, &upload("debian", path.to_str().unwrap(), &[])).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(
        o.stderr.contains("did not match")
            && o.stderr
                .contains("torngat image delete debian --project acme/web"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains("to go on"), "{}", o.stderr);
}

/// The answer to the create, and to the finish, is lost once each was done.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_is_lost_is_not_the_end_of_an_upload() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let path = path.to_str().unwrap();
    let lost = Arc::new(AtomicUsize::new(0));
    let app = testing::both_sides(testing::state(&e.store, e.dir.path())).layer(
        axum::middleware::from_fn(move |req: Request, next: Next| {
            let lost = lost.clone();
            async move {
                let post = req.method() == "POST";
                let asked = req.uri().path().to_owned();
                let answer = next.run(req).await;
                let nth = || lost.fetch_add(1, Ordering::SeqCst);
                if post && (asked.ends_with("/images") || asked.ends_with(":finish")) && nth() < 2 {
                    return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                answer
            }
        }),
    );
    let api = serve(&e, app).await;
    let o = run_at(&e, &api, &upload("debian", path, &[])).await;
    assert!(
        o.code == 1 && o.stderr.contains("the same command takes it up"),
        "{}",
        o.stderr
    );
    let o = run_at(&e, &api, &upload("debian", path, &[])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains("check matched"), "{}", o.stderr);
    assert_eq!(shown(&e, "debian").await["status"]["uploaded"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn progress_is_shown_on_a_terminal() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let e = env().await;
    let path = file(&e, "d", &bytes(THREE_PARTS));
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = std::fs::File::options()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let mut args = upload("debian", path.to_str().unwrap(), &[]);
    args.extend(["-o", "json"]);
    let ca = e.dir.path().join(CA);
    let mut cmd = command(e.dir.path(), &args, "key", [&e.api, &e.api], Some(&ca));
    cmd.stdout(Stdio::piped()).stderr(terminal);
    let child = cmd.spawn().unwrap();
    // The command keeps the terminal's other side: only the child has it now.
    drop(cmd);
    let mut master = std::fs::File::from(master);
    let (said, out) = tokio::task::spawn_blocking(move || {
        let mut said = Vec::new();
        // Ends with an error once the child closed the terminal.
        let _ = master.read_to_end(&mut said);
        (said, child.wait_with_output().unwrap())
    })
    .await
    .unwrap();
    let said = String::from_utf8_lossy(&said);
    assert!(out.status.success(), "{said}");
    for shown in [
        "checking: 100%",
        "sending: 40% (16 of 40 MiB)",
        "sending: 100%",
    ] {
        assert!(said.contains(shown), "{shown}: {said:?}");
    }
    let op: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(op["verb"], "create");
}
