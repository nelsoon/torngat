//! `torngat image upload`.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::IntoResponse as _;
use serde_json::json;
use torngat_api::image::Checksum;
use torngat_api::{Name, Scope};
use torngat_apiserver::{Listener, testing};
use torngat_store::{Key, Precondition, Store};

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

/// The key of the image `name` of the project.
fn key(name: &str) -> Key {
    let [org, project, name] = ["acme", "web", name].map(|n| Name::new(n).unwrap());
    torngat_seam::record::image_key(&Scope::Project { org, project }, &name).unwrap()
}

/// Changes what the store holds of the image `name`, as the controller or another client would.
async fn change(store: &Store, name: &str, change: impl FnOnce(&mut serde_json::Value)) {
    let held = store.get(&key(name)).await.unwrap().unwrap();
    let mut image = serde_json::from_slice(&held.value).unwrap();
    change(&mut image);
    let image = serde_json::to_vec(&image).unwrap();
    let at = Precondition::Revision(held.revision);
    store.put(key(name), image, at).await.unwrap();
}

/// The directory of the parts of the image `name`.
async fn parts_of(e: &Env, name: &str) -> PathBuf {
    let image = shown(e, name).await;
    let uid = image["metadata"]["uid"].as_str().unwrap();
    e.dir.path().join("uploads").join(uid)
}

/// A server of [`Env`]'s API that gives the name of the image `debian` to another image, or to none,
/// when a request whose path ends with `at` comes: before it is served, or after, and then its answer
/// is lost.
async fn passing_on(e: &Env, at: &'static str, to_another: bool, after: bool) -> String {
    let pass_on = async move |store: &Store| {
        if to_another {
            let uid = "0193a5b0-7e00-7000-8000-000000000001";
            change(store, "debian", |i| i["metadata"]["uid"] = json!(uid)).await;
        } else {
            store
                .delete(key("debian"), Precondition::None)
                .await
                .unwrap();
        }
    };
    let store = e.store.clone();
    let app = testing::both_sides(testing::state(&e.store, e.dir.path())).layer(
        axum::middleware::from_fn(move |req: Request, next: Next| {
            let store = store.clone();
            async move {
                if !req.uri().path().ends_with(at) {
                    return next.run(req).await;
                }
                if !after {
                    pass_on(&store).await;
                    return next.run(req).await;
                }
                let served = next.run(req).await;
                if !served.status().is_success() {
                    return served;
                }
                pass_on(&store).await;
                axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
        }),
    );
    serve(e, app).await
}

/// A server of [`Env`]'s API that loses the parts `lost` of every upload when a finish comes, `times`
/// times, as when the lead passed to a controller that does not have them. Beside it, how many parts
/// were sent.
async fn losing_api(
    e: &Env,
    lost: &'static [&'static str],
    times: usize,
) -> (String, Arc<AtomicUsize>) {
    let (sent, finishes) = (Arc::new(AtomicUsize::new(0)), AtomicUsize::new(0));
    let (count, uploads) = (sent.clone(), e.dir.path().join("uploads"));
    let fails: Fails = Arc::new(move |_, path, _| {
        if path.contains("/upload/parts/") {
            count.fetch_add(1, Ordering::SeqCst);
        }
        if path.ends_with("/upload:finish") && finishes.fetch_add(1, Ordering::SeqCst) < times {
            for dir in std::fs::read_dir(&uploads).unwrap() {
                let dir = dir.unwrap().path();
                for part in lost {
                    std::fs::remove_file(dir.join(part)).unwrap();
                }
            }
        }
        None
    });
    (e.api_failing(fails).await, sent)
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
    let of_another = torngat_pki::hex_sha256(b"another image");
    let of_512 = "0".repeat(128);
    let is = torngat_pki::hex_sha256(b"an image");
    for (given, code, why) in [
        (&["--sha256", &of_another][..], 1, is.as_str()),
        (&["--sha256", &of_another], 1, "Nothing was sent"),
        (&["--sha512", &of_512], 1, "Nothing was sent"),
        // As the API takes one, before the file is read.
        (&["--sha256", "abc"], 1, "must be lowercase hex"),
        (&["--sha512", &is], 1, "must be lowercase hex"),
        (
            &["--sha256", &is, "--sha512", &of_512],
            2,
            "cannot be used with",
        ),
    ] {
        let o = e.run(&upload("debian", good, given)).await;
        assert!(
            o.code == code && o.stderr.contains(why),
            "{given:?}: {}",
            o.stderr
        );
    }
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
    let more = ["--sha256", &sha256, "--description", "Debian 13"];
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
    assert!(o.stderr.contains("is uploaded already"), "{}", o.stderr);
}

/// The publisher's SHA-512 is what the API checks then, and a run without it knows the upload again.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_is_made_with_the_sha512_that_is_given() {
    let e = env().await;
    let path = file(&e, "d", b"abc");
    let path = path.to_str().unwrap();
    // FIPS 180-4's example.
    let sha512 = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                  2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    let o = e.run(&upload("debian", path, &["--sha512", sha512])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let matched = format!("check matched: SHA-512 {sha512}\n");
    assert!(o.stderr.ends_with(&matched), "{}", o.stderr);
    let checksum = &shown(&e, "debian").await["spec"]["source"]["checksum"];
    assert_eq!(*checksum, json!({"sha512": sha512}));
    let o = e.run(&upload("debian", path, &[])).await;
    assert!(
        o.code == 0 && o.stderr.contains("is uploaded already: SHA-512"),
        "{}",
        o.stderr
    );
}

/// The same file again, whatever became of its image: one that can be used is never said to be in
/// the way.
#[tokio::test(flavor = "multi_thread")]
async fn a_rerun_says_what_became_of_the_image() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let path = path.to_str().unwrap();
    let op = e.ok(&upload("debian", path, &[])).await.json();

    change(&e.store, "debian", |i| {
        i["status"]["phase"] = json!("importing");
    })
    .await;
    let o = e.run(&upload("debian", path, &[])).await;
    assert_eq!((o.code, &o.json()["id"]), (0, &op["id"]), "{}", o.stderr);
    let wait = ["--wait", "--timeout", "0"];
    let o = e.run(&upload("debian", path, &wait)).await;
    // It is waited for as ever: nothing imports it here.
    assert_eq!(o.code, 3, "{}", o.stderr);

    change(&e.store, "debian", |i| {
        i["status"]["phase"] = json!("ready");
        i["status"]["pending_operation"].take();
    })
    .await;
    for more in [&[][..], &wait, &["--description", "x"]] {
        let o = e.run(&upload("debian", path, more)).await;
        assert!(
            o.code == 0 && o.stderr.contains("is uploaded already") && !o.stderr.contains("delete"),
            "{}",
            o.stderr
        );
        assert_eq!(o.json()["status"]["phase"], "ready");
        let stays = o.stderr.contains("its description is not changed");
        assert_eq!(stays, more.contains(&"--description"), "{}", o.stderr);
    }
    // Another file's: in the way, and in use.
    let other = file(&e, "other", b"another image");
    let o = e.run(&upload("debian", other.to_str().unwrap(), &[])).await;
    assert!(
        o.code == 1 && o.stderr.contains("exists already") && !o.stderr.contains("delete"),
        "{}",
        o.stderr
    );

    change(&e.store, "debian", |i| {
        i["status"]["phase"] = json!("failed");
        i["status"]["message"] = json!("it is no qcow2");
    })
    .await;
    let o = e.run(&upload("debian", path, &[])).await;
    for said in ["failed: it is no qcow2", "torngat image delete debian"] {
        assert!(o.code == 1 && o.stderr.contains(said), "{}", o.stderr);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_upload_that_ended_early_is_taken_up() {
    let e = env().await;
    let path = file(&e, "d", &bytes(THREE_PARTS));
    let path = path.to_str().unwrap();
    let args = [
        "image",
        "--platform",
        "upload",
        "debian",
        path,
        "--type",
        "fast",
    ];
    let (broken, _) = parts_api(&e, |part, _| (part == "2").then_some(400)).await;
    let o = run_at(&e, &broken, &args).await;
    assert!(
        o.code == 1 && o.stderr.contains("torngat image --platform delete debian"),
        "{}",
        o.stderr
    );
    let (api, sent) = parts_api(&e, |_, _| None).await;
    for said in ["check matched", "is uploaded already"] {
        let o = run_at(&e, &api, &args).await;
        assert!(o.code == 0 && o.stderr.contains(said), "{}", o.stderr);
        assert_eq!(sent.load(Ordering::SeqCst), 2);
    }
}

/// A part, and a finish, that one address answers `503` go to the next at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_part_and_a_finish_go_on_at_the_next_address() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let fails: Fails = Arc::new(|_, path, _| path.contains("/upload").then_some(503));
    let apis = format!("{},{}", e.api_failing(fails).await, e.api);
    let o = run_at(&e, &apis, &upload("debian", path.to_str().unwrap(), &[])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stderr.contains("sending again"), "{}", o.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_part_is_not_sent_again_before_the_api_said() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let tries = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = tries.clone();
    let fails: Fails = Arc::new(move |_, path, _| {
        if !path.ends_with("/upload/parts/1") {
            return None;
        }
        let mut seen = seen.lock().unwrap();
        seen.push(Instant::now());
        // The client makes a second round of its addresses by itself.
        (seen.len() <= 2).then_some(503)
    });
    let api = e.api_failing_after(fails, Some("4")).await;
    let o = run_at(&e, &api, &upload("debian", path.to_str().unwrap(), &[])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let tries = tries.lock().unwrap();
    assert_eq!(tries.len(), 3);
    assert!(tries[2] - tries[1] >= Duration::from_secs(4), "{tries:?}");
}

/// The lead passed to a controller that holds none, or not all, of what was sent: what is missing is
/// sent, but not for ever.
#[tokio::test(flavor = "multi_thread")]
async fn parts_that_are_gone_at_the_finish_are_sent_again() {
    let e = env().await;
    let path = file(&e, "d", &bytes(THREE_PARTS));
    let path = path.to_str().unwrap();
    for (name, lost, sent) in [
        ("one", &["part-00001"][..], 4),
        ("all", &["part-00001", "part-00002", "part-00003"], 6),
    ] {
        let (api, count) = losing_api(&e, lost, 1).await;
        let o = run_at(&e, &api, &upload(name, path, &[])).await;
        assert!(
            o.code == 0 && o.stderr.contains("check matched"),
            "{}",
            o.stderr
        );
        assert_eq!(count.load(Ordering::SeqCst), sent);
        // Else the next one's are looked for here too.
        std::fs::remove_dir_all(parts_of(&e, name).await).unwrap();
    }
    let small = file(&e, "small", b"an image");
    let (api, count) = losing_api(&e, &["part-00001"], usize::MAX).await;
    let o = run_at(&e, &api, &upload("small", small.to_str().unwrap(), &[])).await;
    assert!(
        o.code == 1 && o.stderr.contains("run the same command again"),
        "{}",
        o.stderr
    );
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

/// The API took the parts as the upload and could not write it in the image: it shows no part and
/// takes none.
#[tokio::test(flavor = "multi_thread")]
async fn a_finish_that_was_not_recorded_is_gone_on_with() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let path = path.to_str().unwrap();
    let fails: Fails = Arc::new(|_, path, _| path.ends_with(":finish").then_some(400));
    let broken = e.api_failing(fails).await;
    let o = run_at(&e, &broken, &upload("debian", path, &[])).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    let uid = shown(&e, "debian").await["metadata"]["uid"].take();
    let uploads = testing::state(&e.store, e.dir.path()).uploads.unwrap();
    let checksum = Checksum::Sha256(torngat_pki::hex_sha256(b"an image"));
    let uid = serde_json::from_value(uid).unwrap();
    uploads.finish(uid, &checksum, u64::MAX).await.unwrap();

    let (api, sent) = parts_api(&e, |_, _| None).await;
    let o = run_at(&e, &api, &upload("debian", path, &[])).await;
    assert!(
        o.code == 0 && o.stderr.contains("check matched"),
        "{}",
        o.stderr
    );
    assert_eq!(sent.load(Ordering::SeqCst), 0);
}

/// Another image of the name is neither this upload, done, nor one to delete.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_whose_name_passed_on_is_not_taken_for_the_upload() {
    for (at, to_another, after) in [
        ("/upload/parts/1", true, false),
        ("/upload/parts/1", false, false),
        ("/upload:finish", true, false),
        ("/upload:finish", false, false),
        // `uploaded`, but another's.
        ("/upload:finish", true, true),
    ] {
        let e = env().await;
        let path = file(&e, "d", b"an image");
        let api = passing_on(&e, at, to_another, after).await;
        let o = run_at(&e, &api, &upload("debian", path.to_str().unwrap(), &[])).await;
        assert!(
            o.code == 1
                && o.stderr.contains("another one has its name now")
                && !o.stderr.contains("check matched")
                && !o.stderr.contains("image delete"),
            "{at} {to_another} {after}: {}",
            o.stderr
        );
    }
}

/// A project does not read the operator's limit: it is the finish that is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_over_the_limit_is_not_to_be_sent_again() {
    let e = env().await;
    let path = file(&e, "d", b"an image");
    let limit = serde_json::to_vec(&json!({"max_image_gib": 0})).unwrap();
    let settings = Key::new("platform", ["settings", "images"]).unwrap();
    e.store
        .put(settings, limit, Precondition::Absent)
        .await
        .unwrap();
    let o = e.run(&upload("debian", path.to_str().unwrap(), &[])).await;
    let delete = "delete it with: torngat image delete debian --project acme/web";
    assert!(
        o.code == 1
            && o.stderr.contains("the upload is larger than 0 bytes")
            && o.stderr.contains(delete)
            && !o.stderr.contains("command again"),
        "{}",
        o.stderr
    );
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
    // `408`: it did not arrive in time.
    for (name, code) in [("one", 503), ("two", 408)] {
        let (api, sent) = parts_api(&e, move |_, before| (before == 1).then_some(code)).await;
        let o = run_at(&e, &api, &upload(name, path.to_str().unwrap(), &[])).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(sent.load(Ordering::SeqCst), 4);
        assert!(o.stderr.contains("sending again"), "{}", o.stderr);
    }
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
    let parts = parts_of(&e, "debian").await;
    let past = parts.join("part-00004");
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
    e.ok(&["volume-type", "create", "slow", "--pool", "n1-data"])
        .await;
    let mut slow = upload("debian", path, &[]);
    *slow.last_mut().unwrap() = "slow";
    for args in [
        upload("debian", other.to_str().unwrap(), &[]),
        upload("debian", path, &["--description", "x"]),
        slow,
    ] {
        let o = e.run(&args).await;
        assert!(
            o.code == 1 && o.stderr.contains("exists already"),
            "{}",
            o.stderr
        );
    }

    // Of another size than this command sends: it is not the part.
    std::fs::write(parts.join("part-00002"), b"x").unwrap();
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
                && o.stderr
                    .contains("torngat image delete debian --project acme/web"),
            "{}",
            o.stderr
        );
        assert!(!o.stderr.contains("check matched"), "{}", o.stderr);
        // It never becomes an image that can be used, and is the user's to delete.
        let image = shown(&e, "debian").await;
        assert_eq!(image["status"]["phase"], "pending");
        assert_eq!(image["status"]["uploaded"], json!(null));
        e.ok(&["image", "delete", "debian", "--project", PROJECT])
            .await;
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
