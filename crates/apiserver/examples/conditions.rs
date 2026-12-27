//! Asks the API for a project's networks as a service account whose role has a condition, and to make
//! one under a deny rule with a condition, with the real formula program: that it understands the tags
//! and the time that the API sends it, and that its answers decide. `scripts/formulas-check.sh` runs it.
//!
//! `conditions PROGRAM`

use std::process::{Child, Command};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, header};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use torngat_apiserver::routes::Side;
use torngat_apiserver::{AppState, Formulas, Listener, customers_router, testing};
use torngat_oidc::ProviderKeys;
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

type Failure = Box<dyn std::error::Error>;

const ACME: &str = "/v1/orgs/acme";
const WEB: &str = "/v1/orgs/acme/projects/web";
/// The key of the service account.
const APP: AdminFingerprint = AdminFingerprint([7; 32]);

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
    async fn send(
        &self,
        by: AdminFingerprint,
        method: &str,
        uri: &str,
        body: &Value,
    ) -> Result<(u16, Value), Failure> {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(testing::proved(Some(by)))
            .extension(Listener::Network)
            .body(Body::from(body.to_string()))?;
        // As customers' requests come from the network, where a service account's key is known. No token
        // is sent, so no provider is asked for its keys.
        let app = customers_router(self.st.clone(), ProviderKeys::new());
        let (head, body) = app.oneshot(request).await?.into_parts();
        let body = to_bytes(body, usize::MAX).await?;
        Ok((head.status.as_u16(), serde_json::from_slice(&body)?))
    }

    /// Made by the administrator's key.
    async fn made(&self, uri: &str, body: Value) -> Result<Value, Failure> {
        let by = testing::admin_key().1;
        match self.send(by, "POST", uri, &body).await? {
            (200, made) => Ok(made),
            (status, said) => Err(format!("{uri}: {status} {said}").into()),
        }
    }

    /// Gives what is stored at `path` the condition `condition`: no request takes one yet.
    async fn put_under(&self, path: &str, condition: Value) -> Result<(), Failure> {
        let mut segments = path.split('/');
        let key = Key::new(segments.next().unwrap_or_default(), segments)?;
        let stored = self.store.get(&key).await?.ok_or("not stored")?;
        let mut stored: Value = serde_json::from_slice(&stored.value)?;
        stored["condition"] = condition;
        let value = stored.to_string().into_bytes();
        self.store.put(key, value, Precondition::None).await?;
        Ok(())
    }

    /// Asks as the service account until the program has answered, as a client does on a loaded machine.
    async fn expect(&self, method: &str, formula: &str, want: u16) -> Result<(), Failure> {
        let networks = format!("{WEB}/networks");
        for _ in 0..100 {
            let (status, said) = self.send(APP, method, &networks, &json!({})).await?;
            if status == 503 {
                let reason = &said["error"]["details"][0]["reason"];
                if reason != "CONDITION_UNANSWERED" {
                    return Err(said.to_string().into());
                }
                if want != 503 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
            if status != want {
                return Err(format!("{method}, {formula}: {status}, not {want}: {said}").into());
            }
            return Ok(());
        }
        Err(format!("{method}, {formula}: the program does not answer").into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let args: Vec<String> = std::env::args().collect();
    let [_, program] = &args[..] else {
        return Err("usage: conditions PROGRAM".into());
    };
    let dir = tempfile::tempdir()?;
    let of_program = dir.path().join("conditions");
    std::fs::create_dir(&of_program)?;
    // As its unit's: the program refuses another.
    std::fs::set_permissions(&of_program, PermissionsExt::from_mode(0o2750))?;
    let socket = of_program.join("s");

    let store = testing::open_store(dir.path()).await;
    testing::write_project(&store, "acme", "web").await;
    let mut st = testing::state_of(Side::Tenant, &store, dir.path());
    // The first is the program's for limits, which nothing here asks.
    st.formulas = Formulas::at(dir.path().join("none"), socket.clone());
    let api = Api { st, store };

    let accounts = format!("{ACME}/serviceAccounts");
    api.made(&format!("{accounts}?service_account_id=app"), json!({}))
        .await?;
    let key = json!({"name": "k", "fingerprint": APP.to_string()});
    api.made(&format!("{accounts}/app/keys"), key).await?;
    let env = json!({"name": "env", "values": [{"name": "prod"}, {"name": "dev"}]});
    let env = api.made(&format!("{ACME}/tagKeys"), env).await?;
    let tag = json!({"key": "env", "value": "prod"});
    api.made(&format!("{WEB}/tagBindings"), tag).await?;
    let gives = async |role: &str| -> Result<String, Failure> {
        let owner = json!({"kind": "organization", "org": "acme"});
        let app = json!({"kind": "service_account", "owner": owner, "account": "app"});
        let spec = json!({"spec": {"role": role, "principal": app}});
        let made = api.made(&format!("{WEB}/roleBindings"), spec).await?;
        let uid = made["metadata"]["uid"].as_str().ok_or("no uid")?;
        Ok(format!("iam/orgs/acme/projects/web/bindings/{uid}"))
    };
    let condition = |formula: &str| {
        json!({"title": "", "formula": {"env": "condition/1", "text": formula, "tags": [{
            "key": "env", "key_uid": env["uid"],
            "values": [{"name": "prod", "uid": env["values"][0]["uid"]}],
        }]}})
    };

    let mut run = Command::new(program);
    let running = Running(run.arg(&socket).arg("conditions").spawn()?);
    let formulas = [
        ("resource.tags['env'] == 'prod'", true),
        ("resource.tags['env'] != 'prod'", false),
        ("'env' in resource.tags", true),
        ("request.time < timestamp('2200-01-01T00:00:00Z')", true),
        ("request.time < timestamp('2020-01-01T00:00:00Z')", false),
    ];
    let viewer = gives("viewer").await?;
    for (formula, holds) in formulas {
        api.put_under(&viewer, condition(formula)).await?;
        let want = if holds { 200 } else { 403 };
        api.expect("GET", formula, want).await?;
    }
    // Refused by the rule, else let in and then told what is wrong with the empty body.
    gives("editor").await?;
    let on = json!({"kind": "organization", "org": "acme"});
    let rule = json!({"node": on, "spec": {
        "principals": [{"kind": "service_accounts"}], "except": [], "permissions": [],
        "sets": ["changes"],
    }});
    api.made(&format!("{ACME}/denyRules?deny_rule_id=r"), rule)
        .await?;
    for (formula, holds) in formulas {
        let rule = "iam/orgs/acme/denyrules/r";
        api.put_under(rule, condition(formula)).await?;
        let want = if holds { 403 } else { 400 };
        api.expect("POST", formula, want).await?;
    }
    drop(running);
    api.expect("POST", "without the program", 503).await?;
    api.expect("GET", "without the program", 200).await?;
    api.store.shutdown().await?;
    println!("conditions: the real program's answers decide who gets in");
    Ok(())
}
