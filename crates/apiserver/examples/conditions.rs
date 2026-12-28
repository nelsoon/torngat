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
use torngat_store::Store;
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
        let app = if by == testing::admin_key().1 {
            testing::router_of(Side::Tenant, self.st.clone())
        } else {
            // As customers' requests come from the network, where a service account's key is known. No
            // token is sent, so no provider is asked for its keys.
            customers_router(self.st.clone(), ProviderKeys::new())
        };
        let (head, body) = app.oneshot(request).await?.into_parts();
        let body = to_bytes(body, usize::MAX).await?;
        Ok((head.status.as_u16(), serde_json::from_slice(&body)?))
    }

    /// Made by the administrator's key, which only a test's router takes in a customer's organization.
    async fn made(&self, uri: &str, body: Value) -> Result<Value, Failure> {
        let by = testing::admin_key().1;
        match self.send(by, "POST", uri, &body).await? {
            (200, made) => Ok(made),
            (status, said) => Err(format!("{uri}: {status} {said}").into()),
        }
    }

    /// [`Api::made`] with the condition `formula`, asked again until the program has checked it.
    async fn made_under(
        &self,
        uri: &str,
        mut body: Value,
        formula: &str,
    ) -> Result<Value, Failure> {
        body["spec"]["condition"] = json!({ "formula": formula });
        let by = testing::admin_key().1;
        for _ in 0..100 {
            match self.send(by, "POST", uri, &body).await? {
                (200, made) => return Ok(made),
                (503, _) => tokio::time::sleep(Duration::from_millis(100)).await,
                (status, said) => return Err(format!("{formula}: {status} {said}").into()),
            }
        }
        Err(format!("{formula}: the program does not check it").into())
    }

    async fn gone(&self, uri: &str) -> Result<(), Failure> {
        let by = testing::admin_key().1;
        match self.send(by, "DELETE", uri, &json!({})).await? {
            (200, _) => Ok(()),
            (status, said) => Err(format!("{uri}: {status} {said}").into()),
        }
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
    let bindings = format!("{WEB}/roleBindings");
    let role = |role: &str| {
        let owner = json!({"kind": "organization", "org": "acme"});
        let app = json!({"kind": "service_account", "owner": owner, "account": "app"});
        json!({"spec": {"role": role, "principal": app}})
    };
    // What the formulas below name of the tags, with the uids that these have.
    let prod = json!({"name": "prod", "uid": env["values"][0]["uid"]});
    let named = |formula: &str| match formula {
        f if f.contains("'prod'") => {
            json!([{"key": "env", "key_uid": env["uid"], "values": [prod]}])
        }
        f if f.contains("'env'") => json!([{"key": "env", "key_uid": env["uid"], "values": []}]),
        _ => json!([]),
    };
    let names = |formula: &str, made: &Value| -> Result<(), Failure> {
        let tags = &made["spec"]["condition"]["tags"];
        match *tags == named(formula) {
            true => Ok(()),
            false => Err(format!("{formula}: saved as naming {tags}").into()),
        }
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
    for (formula, holds) in formulas {
        let made = api.made_under(&bindings, role("viewer"), formula).await?;
        names(formula, &made)?;
        let want = if holds { 200 } else { 403 };
        api.expect("GET", formula, want).await?;
        let uid = made["metadata"]["uid"].as_str().ok_or("no uid")?;
        api.gone(&format!("{bindings}/{uid}")).await?;
    }
    // What the program refuses to have saved.
    for formula in ["resource.tags['env'] ==", "resource.name == 'a'", "1 + 1"] {
        let mut body = role("viewer");
        body["spec"]["condition"] = json!({ "formula": formula });
        let by = testing::admin_key().1;
        let (status, said) = api.send(by, "POST", &bindings, &body).await?;
        let message = said["error"]["message"].as_str().unwrap_or_default();
        if status != 400 || !message.contains("condition.formula ") {
            return Err(format!("{formula}: {status} {said}").into());
        }
    }
    // Refused by the rule, else let in and then told what is wrong with the empty body.
    api.made(&bindings, role("editor")).await?;
    let always = "request.time < timestamp('2200-01-01T00:00:00Z')";
    api.made_under(&bindings, role("viewer"), always).await?;
    let on = json!({"kind": "organization", "org": "acme"});
    let rule = json!({"node": on, "spec": {
        "principals": [{"kind": "service_accounts"}], "except": [], "permissions": [],
        "sets": ["changes"],
    }});
    let rules = format!("{ACME}/denyRules");
    let new = format!("{rules}?deny_rule_id=r");
    for (formula, holds) in formulas {
        let made = api.made_under(&new, rule.clone(), formula).await?;
        names(formula, &made)?;
        let want = if holds { 403 } else { 400 };
        api.expect("POST", formula, want).await?;
        api.gone(&format!("{rules}/r")).await?;
    }
    api.made_under(&new, rule, always).await?;
    drop(running);
    api.expect("POST", "without the program", 503).await?;
    api.expect("GET", "without the program", 200).await?;
    api.store.shutdown().await?;
    println!("conditions: the real program's answers decide who gets in");
    Ok(())
}
