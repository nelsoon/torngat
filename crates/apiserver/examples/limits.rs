//! Asks the API to keep limits with a formula and to hold creates and changes to them, with the real
//! formula program: that what the API sends, the program understands, and that its answers refuse.
//! `scripts/formulas-check.sh` runs it.
//!
//! `limits PROGRAM`

use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, header};
use serde_json::{Value, json};
use torngat_apiserver::routes::Side;
use torngat_apiserver::{AppState, Formulas, testing};
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

type Failure = Box<dyn std::error::Error>;

const ORG: &str = "/v1/orgs/acme";
const LIMITS: &str = "/v1/orgs/acme/constraints/custom";
const WEB: &str = "/v1/orgs/acme/projects/web";

/// The program, stopped when this goes.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // Nothing to do about one that is gone.
        let _ = self.0.kill().and_then(|()| self.0.wait());
    }
}

struct Api {
    st: AppState,
    store: Store,
}

impl Api {
    /// The answer to a request of the administrator's key.
    async fn send(&self, ask: &str, body: &Value) -> Result<(u16, Value), Failure> {
        let (method, uri) = ask.split_once(' ').ok_or("no method")?;
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(testing::admin())
            .body(Body::from(body.to_string()))?;
        // The customers' side, with what it may read and write alone.
        let app = testing::router_of(Side::Tenant, self.st.clone());
        let (head, body) = app.oneshot(request).await?.into_parts();
        let body = to_bytes(body, usize::MAX).await?;
        Ok((head.status.as_u16(), serde_json::from_slice(&body)?))
    }

    /// Sends it until the program has answered, as a client does on a loaded machine, and checks the
    /// answer: `want` is `200`, or the limits that the refusal names after its status.
    async fn expect(&self, ask: &str, body: Value, want: &str) -> Result<(), Failure> {
        for _ in 0..100 {
            let (status, said) = self.send(ask, &body).await?;
            if status == 503 && want != "503" {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            let error = &said["error"];
            let detail = &error["details"][0];
            let of = ["violations", "failures"].map(|list| detail[list].as_array());
            let names = of.into_iter().flatten().flatten();
            let names = names.filter_map(|v| v["constraint"].as_str());
            let got = match status {
                400 => error["status"]
                    .as_str()
                    .into_iter()
                    .chain(names)
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            let got = if got.is_empty() {
                status.to_string()
            } else {
                got.join(" ")
            };
            if got == want {
                return Ok(());
            }
            return Err(format!("{ask} {body}: {got}, and not {want}: {said}").into());
        }
        Err(format!("{ask}: the program does not answer").into())
    }

    /// A limit on the creates and changes of `kind`.
    async fn limit(&self, name: &str, kind: &str, formula: &str) -> Result<(), Failure> {
        let limit = json!({
            "kind": kind, "on": ["create", "update"], "expression": formula, "message": "No.",
        });
        let ask = format!("POST {LIMITS}?custom_constraint_id={name}");
        self.expect(&ask, limit, "200").await
    }
}

fn key(path: &str) -> Result<Key, Failure> {
    let mut segments = path.split('/');
    Ok(Key::new(segments.next().unwrap_or_default(), segments)?)
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    let [_, program] = &args[..] else {
        return Err("usage: limits PROGRAM".into());
    };
    let dir = tempfile::tempdir()?;
    let of_program = dir.path().join("formulas");
    std::fs::create_dir(&of_program)?;
    // As its unit's: the program refuses another.
    std::fs::set_permissions(&of_program, PermissionsExt::from_mode(0o2750))?;
    let socket = of_program.join("s");

    let store = testing::open_store(dir.path()).await;
    testing::write_project(&store, "acme", "web").await;
    let uid = uuid::Uuid::now_v7();
    let fast = json!({
        "metadata": {"name": "fast", "scope": {"kind": "platform"}, "uid": uid},
        "spec": {"pools": []}, "status": {},
    });
    let fast = fast.to_string().into_bytes();
    let any = Precondition::None;
    store
        .put(key("platform/volumetypes/fast")?, fast, any)
        .await?;
    let mut st = testing::state(&store, dir.path());
    st.formulas = Formulas::at(socket.clone(), "no-conditions".into());
    let api = Api { st, store };

    let running = Running(Command::new(program).arg(&socket).spawn()?);
    let tag_key = json!({"name": "env", "values": [{"name": "prod"}, {"name": "dev"}]});
    api.expect(&format!("POST {ORG}/tagKeys"), tag_key, "200")
        .await?;
    for (name, kind, formula) in [
        (
            "size",
            "volume",
            "resource.spec.size_gib <= 100 || resource.spec.size_gib <= old.spec.size_gib",
        ),
        (
            "prod",
            "volume",
            "'env' in project.tags && project.tags['env'] == 'prod' || resource.spec.size_gib < 50",
        ),
        ("team", "volume", "resource.labels['team'] != ''"),
        (
            "cpus",
            "instance",
            "resource.spec.vcpus <= 4 && resource.spec.boot_disk.size_gib <= 20",
        ),
        ("hosts", "image", "!resource.spec.source.fetched"),
        ("nets", "network", "resource.spec.cidr.startsWith('10.')"),
    ] {
        api.limit(name, kind, formula).await?;
    }
    let volumes = format!("{WEB}/volumes");
    let new = |name: &str| format!("POST {volumes}?volume_id={name}");
    let volume = |gib: u64| {
        let spec = json!({"volume_type": "fast", "size_gib": gib});
        json!({"spec": spec, "labels": {"team": "a"}})
    };
    let instance = |cpus: u32| {
        let disk = json!({"volume_type": "fast", "size_gib": 10});
        json!({"spec": {"vcpus": cpus, "memory_mib": 512, "boot_disk": disk}})
    };
    let network = |cidr: &str| json!({"spec": {"private": {"cidr": cidr}}});
    let mut image =
        json!({"volume_type": "fast", "source": {"checksum": {"sha256": "0".repeat(64)}}});
    let uploaded = json!({ "spec": image });
    image["source"]["url"] = json!("https://images.example/a");
    let fetched = json!({ "spec": image });
    let no_label = json!({"spec": volume(1)["spec"]});
    let env = |value: &str| json!({"key": "env", "value": value});
    let bind = format!("POST {WEB}/tagBindings");
    let one = format!("PATCH {volumes}/one");
    let to = |gib: u64| json!({"spec": {"size_gib": gib}});
    for (ask, body, want) in [
        (
            &new("one")[..],
            volume(101),
            "CONSTRAINT_VIOLATED custom/prod custom/size",
        ),
        (&new("one"), volume(60), "CONSTRAINT_VIOLATED custom/prod"),
        (&new("one"), no_label, "CONSTRAINT_FAILED custom/team"),
        (&bind, env("dev"), "200"),
        (&new("one"), volume(60), "CONSTRAINT_VIOLATED custom/prod"),
        (&bind, env("prod"), "200"),
        (&new("one"), volume(60), "200"),
        (&one, to(101), "CONSTRAINT_VIOLATED custom/size"),
        (&one, to(70), "200"),
        (
            &one,
            json!({"labels": {"team": ""}}),
            "CONSTRAINT_VIOLATED custom/team",
        ),
        (&one, json!({"labels": {"team": "b"}}), "200"),
        (
            &format!("POST {WEB}/instances?instance_id=big"),
            instance(5),
            "CONSTRAINT_VIOLATED custom/cpus",
        ),
        (
            &format!("POST {WEB}/instances?instance_id=vm"),
            instance(4),
            "200",
        ),
        (
            &format!("POST {WEB}/images?image_id=far"),
            fetched,
            "CONSTRAINT_VIOLATED custom/hosts",
        ),
        (&format!("POST {WEB}/images?image_id=near"), uploaded, "200"),
        (
            &format!("POST {WEB}/networks?network_id=other"),
            network("192.168.0.0/24"),
            "CONSTRAINT_VIOLATED custom/nets",
        ),
        (
            &format!("POST {WEB}/networks?network_id=ours"),
            network("10.0.0.0/24"),
            "200",
        ),
    ] {
        api.expect(ask, body, want).await?;
    }

    // Tried on an object, given and existing: one answer of each sort.
    let project = json!({"name": "web", "tags": {"env": "prod"}});
    for (formula, want) in [
        ("resource.spec.size_gib <= 100", "true"),
        ("project.tags['env'] != 'prod'", "false"),
        ("resource.labels['none'] == ''", "no_answer"),
    ] {
        let given =
            json!({"volume": {"name": "one", "spec": {"volume_type": "fast", "size_gib": 9}}});
        let existing = json!({"kind": "volume", "project": "web", "name": "one"});
        for on in [
            json!({"expression": formula, "object": given, "project": project}),
            json!({"expression": formula, "existing": existing}),
        ] {
            let ask = format!("POST {LIMITS}:test");
            api.expect(&ask, on.clone(), "200").await?;
            let (_, said) = api.send(&ask, &on).await?;
            if said["result"] != want {
                return Err(format!("{on}: {said}, and not {want}").into());
            }
        }
    }

    // Checked by another program before: this one checks them again, and takes them.
    let record = key("iam/orgs/acme/customlimits")?;
    let stored = api.store.get(&record).await?.ok_or("no record")?.value;
    let mut older: Value = serde_json::from_slice(&stored)?;
    for limit in older["limits"].as_array_mut().ok_or("no limits")? {
        limit["checked_with"] = json!("another 1");
    }
    let older = older.to_string().into_bytes();
    api.store.put(record, older, Precondition::None).await?;
    api.expect(&new("two"), volume(60), "200").await?;
    api.expect(
        &new("three"),
        volume(101),
        "CONSTRAINT_VIOLATED custom/size",
    )
    .await?;

    drop(running);
    api.expect(&new("three"), volume(1), "503").await?;
    api.expect(&format!("DELETE {volumes}/two"), json!(null), "200")
        .await?;
    api.store.shutdown().await?;
    println!("limits: creates and changes are held to the formulas by the real program");
    Ok(())
}
