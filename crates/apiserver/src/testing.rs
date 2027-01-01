//! A single-node store and an `AppState` for tests (feature `test-util`), with an administrator
//! key.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use tokio_rustls::rustls;
use torngat_pki::admin::AdminFingerprint;
use torngat_seam::Caller;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, Store, default_config};

use crate::admin_keys::{AdminKeys, admin_keys_key};
use crate::routes::Side;
use crate::{AppState, Backup, ClientKey, ConsoleError, Consoles};

/// The administrator key of [`open_store`]: its key file (certificate and key, PEM) and its
/// fingerprint. Made once per test process.
pub fn admin_key() -> &'static (String, AdminFingerprint) {
    static KEY: OnceLock<(String, AdminFingerprint)> = OnceLock::new();
    KEY.get_or_init(|| {
        let (file, fp) = torngat_pki::admin::new_admin_key("test").unwrap();
        (file.to_string(), fp)
    })
}

/// What [`crate::serve_tls`] puts on a request of a connection whose client proved
/// [`admin_key`]: for tests that call the router directly.
pub fn admin() -> ClientKey {
    ClientKey(Some(admin_key().1))
}

/// What [`crate::serve_tls`] puts on a request of a connection whose client proved the key `key`,
/// or presented none.
pub fn proved(key: Option<AdminFingerprint>) -> ClientKey {
    ClientKey(key)
}

/// Who the holder of [`admin_key`] is to a handler: for tests that call one directly.
pub fn principal() -> torngat_iam::Principal {
    torngat_iam::Principal::AdminKey {
        name: torngat_api::Name::new("test").unwrap(),
        fingerprint: admin_key().1,
    }
}

/// A service account of the platform with this uid, named as [`admin_key`] is, its key too.
pub fn service_account(uid: u128) -> torngat_iam::Principal {
    let test = || torngat_api::Name::new("test").unwrap();
    torngat_iam::Principal::ServiceAccount {
        account: torngat_iam::Account {
            owner: torngat_api::iam::AccountOwner::Platform {},
            owner_uid: None,
            name: test(),
            uid: uuid::Uuid::from_u128(uid),
            acting_for: None,
        },
        key: test(),
    }
}

/// The person `subject` of the provider of this uid of an organization, with no group. No request
/// can come from one yet.
pub fn person(provider: u128, subject: &str) -> torngat_iam::Principal {
    let owner = torngat_iam::PersonOwner::Organization {
        name: torngat_api::Name::new("acme").unwrap(),
        uid: uuid::Uuid::from_u128(1),
    };
    person_of(owner, provider, subject)
}

/// The same of a provider of the platform: an operator.
pub fn operator(provider: u128, subject: &str) -> torngat_iam::Principal {
    person_of(torngat_iam::PersonOwner::Platform, provider, subject)
}

fn person_of(
    owner: torngat_iam::PersonOwner,
    provider: u128,
    subject: &str,
) -> torngat_iam::Principal {
    torngat_iam::Principal::User(torngat_iam::Person {
        owner,
        provider: torngat_api::Name::new("idp").unwrap(),
        provider_uid: uuid::Uuid::from_u128(provider),
        subject: torngat_iam::Subject::new(subject).unwrap(),
        groups: torngat_api::identity::Groups::NotStated,
        groups_are_names: false,
        until: time::OffsetDateTime::UNIX_EPOCH,
        super_admin: false,
    })
}

/// A store of one node, in `dir`, with itself as leader, holding [`admin_key`] as the one
/// administrator key (named `test`), as `torngatd init` writes it.
pub async fn open_store(dir: &Path) -> Store {
    let net = TestNet::default();
    let store = Store::open(dir, 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    store
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    write_admin_key(&store).await;
    // As `torngatd init` writes it: the cluster level, at release 2026.1.
    torngat_members::level::write_first(
        &store,
        torngat_members::level::Level::new(2026, 1).unwrap(),
    )
    .await
    .unwrap();
    store
}

/// Writes [`admin_key`] as the one administrator key (named `test`), as `torngatd init` writes it.
pub async fn write_admin_key(store: &Store) {
    write_keys(
        store,
        &AdminKeys::one(torngat_api::Name::new("test").unwrap(), admin_key().1),
    )
    .await;
}

/// Lifts every limit of the quotas, for a test that makes more than an organization may from the start.
pub async fn resume_quotas(store: &Store) {
    use torngat_api::quota::{QuotaLimit, QuotaLimits};
    use torngat_seam::quotas::{Limits, VERSION, defaults_key};

    let limits = Limits {
        v: VERSION,
        of: None,
        limits: QuotaLimits::new(|_| Some(QuotaLimit::UNLIMITED)),
        by: "test".into(),
        time: time::OffsetDateTime::now_utc(),
    };
    let value = serde_json::to_vec(&limits).unwrap();
    let put = store.put(
        defaults_key().unwrap(),
        value,
        torngat_store::Precondition::None,
    );
    put.await.unwrap();
}

/// Makes the project `project` in the organization `org`, and `org` too where there is none, by the
/// API's own creates: nothing is made in a project that does not exist. One that is there stays as
/// it is; any other refusal fails the test.
pub async fn write_project(store: &Store, org: &str, project: &str) {
    use torngat_api::{Name, Scope};

    use crate::ApiError;
    use crate::crud::Input;
    use crate::platform::organizations::create_organization_as;
    use crate::tenancy::{create_project_in, resolve};

    fn input<S: Default>() -> Input<S> {
        Input {
            labels: BTreeMap::new(),
            spec: S::default(),
        }
    }
    // These creates keep no upload: the directory is not used.
    let of = |side| state_of(side, store, Path::new(""));
    let (st, by) = (of(Side::Platform), principal());
    let (org, project) = (Name::new(org).unwrap(), Name::new(project).unwrap());
    let on_platform = crate::auth::proof::let_in(&st, &Scope::Platform);
    let on_platform = on_platform.await.unwrap();
    let made = create_organization_as(&st, &on_platform, org.clone(), input(), None).await;
    assert!(
        matches!(made, Ok(_) | Err(ApiError::AlreadyExists(_))),
        "{made:?}"
    );
    let st = of(Side::Tenant);
    let in_org = Scope::Organization { org: org.clone() };
    let within = resolve(&st, &in_org).await.unwrap();
    let made = create_project_in(&st, &by, within, (org, project), input()).await;
    assert!(
        matches!(made, Ok(_) | Err(ApiError::AlreadyExists(_))),
        "{made:?}"
    );
}

/// Opens the super admin of `org`, which is there: what comes before an identity provider is recorded.
pub async fn open_super_admin(store: &Store, org: &str) {
    use torngat_accounts::testing::{Device, opened, site};
    use torngat_iam::{super_admin_code_path, super_admin_path};

    let org = torngat_api::Name::new(org).unwrap();
    let of = torngat_api::Scope::Organization { org: org.clone() };
    let key = crate::tenancy::state_key(&of).unwrap();
    let state = store.get(&key).await.unwrap().unwrap();
    let state = crate::tenancy::read_state(&of, &state).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let (code, account) = opened(&site(), &mut Device::es256(), state.uid, now);
    let (keyspace, path) = super_admin_code_path(&org);
    let code = (keyspace, path.to_vec(), code.encode().unwrap());
    let (keyspace, path) = super_admin_path(&org);
    let account = (keyspace, path.to_vec(), account.encode().unwrap());
    for (keyspace, path, value) in [code, account] {
        let key = crate::handlers::store_key(keyspace, &path).unwrap();
        let put = store.put(key, value, torngat_store::Precondition::None);
        put.await.unwrap();
    }
}

/// A security key in software that holds a passkey of a super admin.
pub struct SecurityKey(torngat_accounts::testing::Device);

impl std::fmt::Debug for SecurityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecurityKey(..)")
    }
}

/// What a security key is asked, from the API's answer `v`.
fn asked_of_a_key(v: &Value) -> torngat_accounts::Asked {
    torngat_accounts::Asked {
        options: serde_json::json!({"publicKey": {"challenge": v["challenge"]}}),
        sealed: v["sealed"].as_str().unwrap().to_owned(),
    }
}

impl SecurityKey {
    /// The answer to `v`, a challenge of the API, as the sign-in's page sends it.
    pub fn answer(&self, v: &Value) -> Value {
        use base64::Engine as _;
        let text = |b: Vec<u8>| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let signed = self.0.signed(&asked_of_a_key(v));
        serde_json::json!({
            "sealed": v["sealed"],
            "credential_id": text(signed.credential_id),
            "client_data_json": text(signed.client_data_json),
            "authenticator_data": text(signed.authenticator_data),
            "signature": text(signed.signature),
            "user_handle": text(signed.user_handle),
        })
    }
}

/// Makes the first passkey of the super admin of `acme` with `code`, by the three steps of the
/// sign-in's page at `https://login.example`: `ask` gives the answer to a step and its body.
pub fn use_super_admin_code(code: &str, ask: impl Fn(&str, Value) -> Value) -> SecurityKey {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
    use serde_json::json;
    use torngat_accounts::testing::{Device, ORIGIN};

    let mut device = Device::es256();
    device.name = "login.example";
    device.client = |text| text.replace(ORIGIN, "https://login.example");

    let v = ask("beginEnrolment", json!({"code": code}));
    device.account = BASE64.decode(v["user_id"].as_str().unwrap()).unwrap();
    let made = device.enrolled(&asked_of_a_key(&v));
    let body = json!({
        "code": code, "sealed": v["sealed"],
        "client_data_json": BASE64.encode(made.client_data_json),
        "attestation_object": BASE64.encode(made.attestation_object),
    });
    let v = ask("enrol", body);
    let key = SecurityKey(device);
    let answer = key.answer(&v);
    ask(
        "confirmEnrolment",
        json!({"code": code, "name": "safe", "answer": answer}),
    );
    key
}

/// Writes an operation that is done in the project `web` of the organization `org`, which is there: its
/// id.
pub async fn write_operation(store: &Store, org: &str) -> uuid::Uuid {
    let id = uuid::Uuid::now_v7();
    let name = |n: &str| torngat_api::Name::new(n).unwrap();
    let scope = torngat_api::Scope::Project {
        org: name(org),
        project: name("web"),
    };
    let target = format!("{}/instances/vm", scope.segments().join("/"));
    let state = crate::tenancy::state_key(&scope).unwrap();
    let state = store.get(&state).await.unwrap().unwrap();
    let kind = torngat_api::tenancy::TenancyKind::Project;
    let of = torngat_api::tenancy::StateKey::decode(kind, &state.value).unwrap();
    let op = serde_json::json!({
        "id": id, "target": target, "project_uid": of.uid, "done": true,
    });
    let key = torngat_seam::operation_key(&scope, id).unwrap();
    let put = store.put(
        key,
        op.to_string().into_bytes(),
        torngat_store::Precondition::None,
    );
    put.await.unwrap();
    id
}

/// Writes `keys` as the administrator keys, whatever was there.
pub async fn write_keys(store: &Store, keys: &AdminKeys) {
    store
        .put(
            admin_keys_key().unwrap(),
            keys.encode().unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// A client TLS configuration as the CLI's: it trusts the CA certificate `ca_der` alone and verifies
/// the server as `api.torngat`, and presents the key file `key` (certificate, then key, PEM) if
/// given.
pub fn client_config(ca_der: &[u8], key: Option<&str>) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let b = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut c = match key {
        Some(file) => b
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(file.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(file.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

/// The API's server TLS as the controller sets it up ([`torngat_pki::admin::api_server_config`]),
/// presenting `chain_pem` and `key_pem` (the API's certificate).
pub fn server_config(chain_pem: &str, key_pem: &str) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certified = rustls::sign::CertifiedKey::from_der(
        CertificateDer::pem_slice_iter(chain_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap(),
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
        &torngat_pki::tls::provider(),
    )
    .unwrap();
    Arc::new(
        torngat_pki::admin::api_server_config(Arc::new(rustls::sign::SingleCertAndKey::from(
            certified,
        )))
        .unwrap(),
    )
}

/// The cluster uid of [`state`]: the etags it gives carry it.
pub fn cluster() -> torngat_store::ClusterUid {
    torngat_store::ClusterUid::from_bytes([7; 16])
}

/// A state on `store` (its administrator keys written by [`open_store`]), no backup, uploads in
/// `dir/uploads` and consoles that are unreachable. Its handle is the operators' program's until a
/// router of a side is made of it ([`router_of`], [`both_sides`]).
pub fn state(store: &Store, dir: &Path) -> AppState {
    AppState {
        seam: torngat_seam::Seam::serving(store.clone(), None).for_operators(),
        admin_keys: crate::admin_keys::KeyCache::new().unwrap(),
        ca_hash: torngat_pki::CaHash([7; 32]),
        cluster: cluster(),
        backup: Backup::new(|| async { Ok(None) }),
        uploads: Some(torngat_uploads::Uploads::new(dir.join("uploads"))),
        consoles: Consoles::new(
            |_, _, _| async { Err(ConsoleError::Unreachable) },
            |_, _, _| async { Err(ConsoleError::Unreachable) },
        ),
        leader: torngat_members::leader::Leader::unnamed(store.clone()),
        current: torngat_members::leader::Current::new(store.clone()),
        runs: crate::Runs::Services,
        on_nodes: torngat_seam::InstancesByNode::default(),
        places: crate::places::Places::default(),
        loads: crate::load::Loads::default(),
        formulas: crate::Formulas::default(),
    }
}

/// [`state`], its list of the administrator keys kept for an hour once read, not for a second: for a
/// test that counts the reads of a request, which are then the same however long the test takes.
pub fn state_that_keeps_the_keys(store: &Store, dir: &Path) -> AppState {
    let kept = crate::admin_keys::KeyCache::with_max_age(Duration::from_secs(3600));
    AppState {
        admin_keys: kept.unwrap(),
        ..state(store, dir)
    }
}

/// What the program for formulas is given in tests: time enough on a loaded machine.
const ENOUGH: Duration = Duration::from_secs(20);

/// A stand-in for the formula program (`formulas/`), on a socket: it speaks the protocol and knows
/// no CEL. Ends when it is dropped.
#[derive(Debug)]
pub struct FormulaProgram {
    socket: PathBuf,
    /// Each request as it came.
    asked: Arc<Mutex<Vec<Vec<u8>>>>,
    server: tokio::task::JoinHandle<()>,
}

impl FormulaProgram {
    /// Answers each request, on a connection at `socket`, with the results that `says` gives for it;
    /// `None` ends the connection, as when the program ends.
    pub fn start(
        socket: PathBuf,
        says: impl Fn(&Value) -> Option<Value> + Send + Sync + 'static,
    ) -> Self {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let asked = Arc::<Mutex<Vec<_>>>::default();
        let (says, seen) = (Arc::new(says), asked.clone());
        let server = tokio::spawn(async move {
            let mut open = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let (says, seen) = (says.clone(), seen.clone());
                open.spawn(async move { answer_formulas(stream, &*says, &seen).await });
            }
        });
        Self {
            socket,
            asked,
            server,
        }
    }

    /// What a check of any formula answers: it can be kept, and reads nothing. Of an object each is
    /// true.
    pub fn takes_all(request: &Value) -> Option<Value> {
        let formulas = request["formulas"].as_array().unwrap();
        let said = match request["op"].as_str().unwrap() {
            "check" => json!({"names": [], "depth": 1, "nodes": 1}),
            _ => json!({"value": true}),
        };
        Some(formulas.iter().map(|_| said.clone()).collect())
    }

    /// The API's side of it, both units of the program in one, with time enough on a loaded machine.
    pub fn formulas(&self) -> crate::Formulas {
        self.formulas_within(ENOUGH)
    }

    /// The same, with this time for all the conditions of a decision.
    pub fn formulas_within(&self, decided_within: Duration) -> crate::Formulas {
        self.formulas_of(decided_within, ENOUGH)
    }

    /// The same, with this time for a formula to be saved or tried to wait for its turn.
    pub fn formulas_with_turn_within(&self, turn_within: Duration) -> crate::Formulas {
        self.formulas_of(ENOUGH, turn_within)
    }

    fn formulas_of(&self, decided_within: Duration, turn_within: Duration) -> crate::Formulas {
        let mut limits = torngat_formula_client::Formulas::new(self.socket.clone());
        let mut conditions = torngat_formula_client::Formulas::for_conditions(self.socket.clone());
        for client in [&mut limits, &mut conditions] {
            client.set_within(ENOUGH);
        }
        crate::Formulas::new(limits, conditions, decided_within, turn_within)
    }

    /// Every request so far.
    pub fn asked(&self) -> Vec<Value> {
        let asked = self.asked.lock().unwrap();
        let requests = asked.iter().map(|r| serde_json::from_slice(r).unwrap());
        requests.collect()
    }
}

impl Drop for FormulaProgram {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn answer_formulas(
    mut stream: tokio::net::UnixStream,
    says: &(dyn Fn(&Value) -> Option<Value> + Send + Sync),
    asked: &Mutex<Vec<Vec<u8>>>,
) {
    use torngat_api::custom_constraint::ConstrainedKind;
    use torngat_formula_client::PROTOCOL;
    use torngat_formula_client::frame::{read_frame, write_frame};
    let mut greeted = false;
    while let Ok(body) = read_frame(&mut stream).await {
        let request: Value = serde_json::from_slice(&body).unwrap();
        let said = if greeted {
            asked.lock().unwrap().push(body);
            let Some(results) = says(&request) else {
                return;
            };
            json!({"id": request["id"], "results": results})
        } else {
            greeted = true;
            let mut views = ConstrainedKind::ALL.map(ConstrainedKind::view).to_vec();
            views.push("condition/1");
            json!({"protocol": PROTOCOL, "views": views, "implementation": "stand-in 1"})
        };
        let said = said.to_string();
        if write_frame(&mut stream, said.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// The caller that `side` of the API is to the controller program (#571).
pub fn caller_of(side: Side) -> Caller {
    match side {
        Side::Tenant => Caller::Tenant,
        Side::Platform => Caller::Platform,
    }
}

/// [`state`], its handle that of `side`'s caller: for tests that call a side's handlers directly.
pub fn state_of(side: Side, store: &Store, dir: &Path) -> AppState {
    given_to(side, state(store, dir))
}

/// `state` with its handle as `side`'s caller's; one over the socket stays its server's.
pub(crate) fn given_to(side: Side, mut state: AppState) -> AppState {
    state.seam = state.seam.of_caller(caller_of(side));
    state
}

/// [`crate::router`] with the routes of `side` alone, and the handle that `state` has.
fn routes_of(side: Side, state: AppState) -> axum::Router {
    crate::router_for(Some(side), state, Arc::new(torngat_iam::Roles::default()))
}

/// [`crate::router`] with the routes of `side` alone and a handle of its caller's, as the program
/// of one side will serve them (#571): a route that needs a key or a call off its caller's lists is
/// refused.
pub fn router_of(side: Side, state: AppState) -> axum::Router {
    routes_of(side, given_to(side, state))
}

/// Whether `path` is an instance's console or console output, not an object of that name.
fn is_console(path: &str) -> bool {
    let segs: Vec<_> = path.split('/').collect();
    matches!(
        segs[..],
        [
            "",
            "v1",
            "orgs",
            _,
            "projects",
            _,
            "instances",
            _,
            "console" | "consoleOutput"
        ]
    )
}

/// Both sides of the API, each request served by the router of the side its path, or the
/// organization in it, is on ([`router_of`]): what
/// the tests of the API run on, so that each proves its routes to stay on their caller's lists.
///
/// But for an instance's console and console output where the state's consoles find the node
/// themselves ([`Consoles::new`], for tests alone): they read its record, off the customers' list, so
/// they have the operators' program's handle, whose list has it (#571).
/// `a_customers_route_that_reads_outside_its_list_is_refused` shows them refused on their own
/// caller's. Consoles on the local channel ([`Consoles::by_channel`]) are served on it.
pub fn both_sides(state: AppState) -> axum::Router {
    both_sides_by(state, routes_of)
}

/// [`both_sides`] of the routers that `routes_of` makes: of a side, with the handle in the state.
pub(crate) fn both_sides_by(
    state: AppState,
    routes_of: impl Fn(Side, AppState) -> axum::Router,
) -> axum::Router {
    use tower::ServiceExt;
    let by_channel = state.consoles.are_by_channel();
    let consoles = routes_of(Side::Tenant, given_to(Side::Platform, state.clone()));
    let tenant = routes_of(Side::Tenant, given_to(Side::Tenant, state.clone()));
    let platform = routes_of(Side::Platform, given_to(Side::Platform, state));
    let by_side = move |req: axum::extract::Request, _: axum::middleware::Next| {
        let path = req.uri().path();
        let org = path.strip_prefix("/v1/orgs/").unwrap_or_default();
        let org = org.split('/').next().unwrap_or_default();
        let platform_s = Side::of_organization(org) == Side::Platform;
        let side = if platform_s || crate::routes::sides_of(path) == [Side::Platform] {
            &platform
        } else if is_console(path) && !by_channel {
            &consoles
        } else {
            &tenant
        };
        let answer = side.clone().oneshot(req);
        async move { answer.await.unwrap() }
    };
    axum::Router::new().layer(axum::middleware::from_fn(by_side))
}

/// Every place of `places` that the holder of the administrator key `key` can take now, by requests
/// that came `from` this listener; given back when they are dropped.
pub fn hold_places(
    places: &crate::places::Places,
    from: crate::Listener,
    key: AdminFingerprint,
) -> Vec<crate::places::Held> {
    let who = torngat_iam::Principal::AdminKey {
        name: torngat_api::Name::new("holder").unwrap(),
        fingerprint: key,
    };
    std::iter::from_fn(|| places.take(from, &who).ok()).collect()
}

/// Every place of `places` that requests from the network can take now, by administrator keys that
/// are none of the store's.
pub fn hold_network_places(places: &crate::places::Places) -> Vec<crate::places::Held> {
    let keys = (1..=u8::MAX).map(|i| AdminFingerprint([i; 32]));
    keys.map(|key| hold_places(places, crate::Listener::Network, key))
        .take_while(|held| !held.is_empty())
        .flatten()
        .collect()
}

/// [`state`], its handle the second form (#144 S2-5d): the seam's client of a server, on a socket
/// in a temporary directory, of the first form's handle on `store` (no operation of its own). The
/// server stops when the [`torngat_seam::testing::OverSocket`] is dropped. That handle is of
/// `side`'s caller, so only the routes of `side` work on the state.
pub async fn state_over_socket(
    side: Side,
    store: &Store,
    dir: &Path,
) -> (AppState, torngat_seam::testing::OverSocket) {
    state_over_socket_of(
        side,
        store,
        dir,
        torngat_seam::Seam::serving(store.clone(), None),
    )
    .await
}

/// [`state_over_socket`], the server's handle `here` (one on `store`), as `side`'s caller's.
pub async fn state_over_socket_of(
    side: Side,
    store: &Store,
    dir: &Path,
    here: torngat_seam::Seam,
) -> (AppState, torngat_seam::testing::OverSocket) {
    let over = torngat_seam::testing::over_socket(
        here.of_caller(caller_of(side)),
        Arc::new(torngat_seam::testing::LeaderReads(store.clone())),
        Arc::new(|_| None),
        cluster(),
        "the CA's certificate".into(),
    )
    .await;
    let st = AppState {
        seam: over.seam.clone(),
        ..state(store, dir)
    };
    (st, over)
}

/// [`crate::serve_tls`] of `app`: [`crate::router`] with a layer of the test's around it (one that
/// makes chosen requests fail, for example), each request still carrying the key its connection's
/// client proved.
pub async fn serve_tls_app<S>(
    incoming: S,
    app: axum::Router,
    listener: crate::Listener,
) -> Result<(), crate::ServeError>
where
    S: futures_util::Stream<
            Item = std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
        >,
{
    let never = (std::future::pending(), std::time::Duration::ZERO);
    crate::serve_app(incoming, app, listener, never).await
}

/// The loopback address of controller `id` in [`Three`]: `127.0.0.<id>`.
pub fn ip(id: torngat_store::NodeId) -> std::net::IpAddr {
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        127,
        0,
        0,
        u8::try_from(id).unwrap(),
    ))
}

/// Tries of [`fronts`] at finding one port free on the three addresses.
const FRONT_TRIES: usize = 32;

/// Binds `127.0.0.1..3` at one port, free on all three: a port free on the first and taken on
/// another is tried again with a new one, [`FRONT_TRIES`] times at most.
#[allow(clippy::panic)]
async fn fronts() -> (
    u16,
    BTreeMap<torngat_store::NodeId, tokio::net::TcpListener>,
) {
    use std::net::SocketAddr;
    let mut last = None;
    for _ in 0..FRONT_TRIES {
        let first = tokio::net::TcpListener::bind(SocketAddr::new(ip(1), 0))
            .await
            .unwrap();
        let port = first.local_addr().unwrap().port();
        let mut all = BTreeMap::from([(1, first)]);
        for id in [2, 3] {
            match tokio::net::TcpListener::bind(SocketAddr::new(ip(id), port)).await {
                Ok(l) => {
                    all.insert(id, l);
                }
                Err(e) => {
                    last = Some(format!("{}:{port}: {e}", ip(id)));
                    break;
                }
            }
        }
        if all.len() == 3 {
            return (port, all);
        }
    }
    panic!(
        "no port free on 127.0.0.1, 127.0.0.2 and 127.0.0.3 after {FRONT_TRIES} tries (last: {})",
        last.unwrap_or_default()
    );
}

/// Read indexes of the leader for the replica `me`, carried by the in-process Raft network `net`
/// (under its cuts, [`TestNet::call`]): the leader among `all` that `me` knows gives one
/// ([`Store::read_index`]; `me` itself when it takes itself for the leader) and `me` applies it
/// ([`Store::linearized`]), as the peer transport's `ReadIndexClient` does between machines.
pub fn reads_in_process(
    net: TestNet,
    me: Store,
    all: BTreeMap<torngat_store::NodeId, Store>,
) -> Arc<dyn torngat_members::leader::ReadIndexed> {
    struct InProcess {
        net: TestNet,
        me: Store,
        all: BTreeMap<torngat_store::NodeId, Store>,
    }
    impl InProcess {
        /// One read behind a read index, and the log index it waited for.
        async fn read(
            &self,
            deadline: tokio::time::Instant,
        ) -> Result<(torngat_store::Linearized, u64), torngat_members::leader::ReadIndexError>
        {
            let id = self.me.known_leader().ok_or("no leader known")?;
            // As the peer transport: the leader reads its own index, with no hop.
            let index = if id == self.me.id() {
                self.me.read_index().await?
            } else {
                let leader = self.all.get(&id).ok_or("no leader known")?;
                self.net
                    .call(self.me.id(), id, leader.read_index())
                    .await
                    .map_err(|e| e.to_string())??
            };
            let at = index.index();
            Ok((self.me.linearized(index, deadline).await?, at))
        }
    }
    impl torngat_members::leader::ReadIndexed for InProcess {
        fn apply_read_index(
            &self,
            deadline: tokio::time::Instant,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<u64, torngat_members::leader::ReadIndexError>,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async move { Ok(self.read(deadline).await?.1) })
        }

        fn read_prefixes(
            &self,
            prefixes: Vec<torngat_store::Prefix>,
            deadline: tokio::time::Instant,
        ) -> torngat_members::leader::Answer<'_, torngat_members::leader::Read> {
            Box::pin(async move { Ok(self.read(deadline).await?.0.read_prefixes(&prefixes)?) })
        }

        fn read_set(
            &self,
            set: torngat_store::ReadSet,
            deadline: tokio::time::Instant,
        ) -> torngat_members::leader::Answer<'_, torngat_store::SetRead> {
            Box::pin(async move { Ok(self.read(deadline).await?.0.read_set(&set)?) })
        }
    }
    Arc::new(InProcess { net, me, all })
}

/// Serves the router of `side` on `front`, presenting `config`, for as long as the test runs.
fn serve_side(
    front: tokio::net::TcpListener,
    config: &Arc<rustls::ServerConfig>,
    side: Side,
    state: AppState,
    listener: crate::Listener,
) {
    let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
    let incoming = futures_util::stream::unfold((front, acceptor), |(l, a)| async move {
        let (tcp, _) = l.accept().await.ok()?;
        let tls = a.accept(tcp).await;
        Some((tls, (l, a)))
    });
    tokio::spawn(crate::serve_tls(incoming, side, state, listener));
}

/// Three controllers `m1..m3` (Raft ids 1..3), all voters of one store on the in-process Raft
/// network, each serving the API over TLS on its own loopback address, as `torngatd serve` does:
/// the customers' side at `127.0.0.<id>:port`, the operators' at `127.0.0.<id>:platform_port`,
/// each with its own certificate (#571). Its member record's address is `127.0.0.<id>:7444`, so a
/// controller that does not lead sends the administrator to `127.0.0.<leader>` at the port of the
/// side asked. The administrator key is [`admin_key`]; each member's state is under
/// its own directory of `base` (`m<id>`, uploads included).
pub struct Three {
    pub net: TestNet,
    /// The cluster CA, whose certificates of the two sides every controller presents.
    pub ca: torngat_pki::Ca,
    /// The customers' API's port, on every controller.
    pub port: u16,
    /// The operators' API's.
    pub platform_port: u16,
    stores: BTreeMap<torngat_store::NodeId, Store>,
    currents: BTreeMap<torngat_store::NodeId, torngat_members::leader::Current>,
    /// The same of each member served without the controller's services
    /// ([`Three::serve_without_services`]).
    others_currents:
        std::sync::Mutex<BTreeMap<torngat_store::NodeId, torngat_members::leader::Current>>,
    /// The operators' API's server TLS every member presents.
    config: Arc<rustls::ServerConfig>,
    /// Where member `id` is found, as the peer roster gives it.
    records: torngat_members::leader::Records,
    /// The bounds `(confirmed_for, grace)` of every member's `Current`.
    bounds: (Duration, Duration),
}

impl std::fmt::Debug for Three {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Three")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[allow(clippy::panic)]
impl Three {
    /// The cluster, each controller's API on `listener`, the administrator's key written and
    /// applied by every member; consoles that cannot be reached, and whether each controller is
    /// current as the leader never recorded (nothing confirms it).
    pub async fn form(base: &Path, listener: crate::Listener) -> Self {
        let unreachable = |_| {
            Consoles::new(
                |_, _, _| async { Err(ConsoleError::Unreachable) },
                |_, _, _| async { Err(ConsoleError::Unreachable) },
            )
        };
        let bounds = (
            torngat_members::leader::CONFIRMED_FOR,
            torngat_members::leader::CONFIRM_GRACE,
        );
        Self::form_with(base, listener, unreachable, bounds).await
    }

    /// [`Three::form`], member `id` reaching consoles through `consoles(id)`, and whether it is
    /// current as the leader kept with the bounds `(confirmed_for, grace)` ([`Three::current`]:
    /// the test records the confirmations), as is each member served without the controller's
    /// services ([`Three::serve_without_services`]).
    pub async fn form_with(
        base: &Path,
        listener: crate::Listener,
        consoles: impl Fn(torngat_store::NodeId) -> Consoles,
        (confirmed_for, grace): (Duration, Duration),
    ) -> Self {
        use torngat_members::leader::{Current, Leader};
        let net = TestNet::default();
        let ca = torngat_pki::Ca::generate().unwrap();
        let of = |role| {
            let issued = ca.issue_server(role).unwrap();
            server_config(&issued.chain_pem, &issued.key_pem.unwrap())
        };
        let customers = of(torngat_pki::ServerRole::Api);
        let config = of(torngat_pki::ServerRole::Platform);
        let (port, fronts) = fronts().await;
        let (platform_port, platform_fronts) = self::fronts().await;
        let fronts = fronts.into_values().zip(platform_fronts.into_values());
        // Where member `id` is found: its name and peer address, as the peer roster gives them.
        let records: torngat_members::leader::Records = Arc::new(|id| {
            Some((
                torngat_api::Name::new(format!("m{id}")).unwrap(),
                std::net::SocketAddr::new(ip(id), 7444),
            ))
        });
        let mut stores = BTreeMap::new();
        for id in 1..=3 {
            let dir = base.join(format!("m{id}"));
            std::fs::create_dir_all(&dir).unwrap();
            let store = Store::open(&dir, id, default_config(), net.factory(id))
                .await
                .unwrap();
            net.register(id, store.raft().clone());
            stores.insert(id, store);
        }
        stores[&1]
            .initialize((1..=3).map(|id| (id, Node::default())).collect())
            .await
            .unwrap();
        let mut currents = BTreeMap::new();
        for ((id, store), (front, platform_front)) in stores.iter().zip(fronts) {
            let mut state = state(store, &base.join(format!("m{id}")));
            state.leader = Leader::new(store.clone(), records.clone())
                .with_ports(7443, port)
                .with_platform_port(platform_port);
            state.consoles = consoles(*id);
            state.current = Current::with_bounds(store.clone(), confirmed_for, grace);
            // A member that does not lead catches up before it checks a key (Q102 a).
            let reads = reads_in_process(net.clone(), store.clone(), stores.clone());
            state.current.read_from(reads.clone());
            // What a decision needs is read so too, as the seam's server reads for `torngatd api`.
            state.seam = state.seam.with_read_index(reads);
            currents.insert(*id, state.current.clone());
            let operators = AppState {
                places: crate::places::Places::operators(),
                loads: crate::load::Loads::default(),
                ..state.clone()
            };
            serve_side(front, &customers, Side::Tenant, state, listener);
            serve_side(platform_front, &config, Side::Platform, operators, listener);
        }
        let three = Self {
            net,
            ca,
            port,
            platform_port,
            stores,
            currents,
            others_currents: std::sync::Mutex::default(),
            config,
            records,
            bounds: (confirmed_for, grace),
        };
        // At the leader, again while leadership moves.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let leader = three.leader().await;
            let written = leader
                .put(
                    admin_keys_key().unwrap(),
                    AdminKeys::one(torngat_api::Name::new("test").unwrap(), admin_key().1)
                        .encode()
                        .unwrap(),
                    torngat_store::Precondition::None,
                )
                .await;
            match written {
                Ok(revision) => {
                    three.applied_everywhere(revision).await;
                    return three;
                }
                Err(e) => {
                    assert!(tokio::time::Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// Waits until every member has applied `revision`.
    pub async fn applied_everywhere(&self, revision: u64) {
        for s in self.stores.values() {
            s.raft()
                .wait(Some(Duration::from_secs(20)))
                .applied_index_at_least(Some(revision), "applied")
                .await
                .unwrap();
        }
    }

    /// The members' ids.
    pub fn ids(&self) -> Vec<torngat_store::NodeId> {
        self.stores.keys().copied().collect()
    }

    pub fn store(&self, id: torngat_store::NodeId) -> &Store {
        &self.stores[&id]
    }

    /// Whether member `id` is current as the leader, as its API sees it: what the node index
    /// records in `torngatd run`, the test here.
    pub fn current(&self, id: torngat_store::NodeId) -> &torngat_members::leader::Current {
        &self.currents[&id]
    }

    /// Whether the member `id` served without the controller's services is current, as its API
    /// sees it ([`Three::serve_without_services`]).
    pub fn standby_current(&self, id: torngat_store::NodeId) -> torngat_members::leader::Current {
        self.others_currents.lock().unwrap()[&id].clone()
    }

    /// The customers' API of member `id`.
    pub fn api(&self, id: torngat_store::NodeId) -> std::net::SocketAddr {
        std::net::SocketAddr::new(ip(id), self.port)
    }

    /// The operators' API of member `id`.
    pub fn platform(&self, id: torngat_store::NodeId) -> std::net::SocketAddr {
        std::net::SocketAddr::new(ip(id), self.platform_port)
    }

    /// The id of the member that takes itself for the leader, once there is one (within 20 s),
    /// and that every other member names as such.
    pub async fn leader_id(&self) -> torngat_store::NodeId {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some((id, _)) = self.stores.iter().find(|(_, s)| s.believes_leader())
                && self.stores.values().all(|s| s.known_leader() == Some(*id))
            {
                return *id;
            }
            assert!(tokio::time::Instant::now() < deadline, "no leader");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn leader(&self) -> Store {
        let id = self.leader_id().await;
        self.store(id).clone()
    }

    /// The other members than `id`.
    pub fn others(&self, id: torngat_store::NodeId) -> Vec<torngat_store::NodeId> {
        self.stores.keys().copied().filter(|m| *m != id).collect()
    }

    /// A member `id` of this cluster without the controller's services (#144 8c: a standby), its
    /// store opened in `dir` on the cluster's network but not added to Raft's membership yet (its
    /// copy holds nothing), serving the operators' API on `ip:0`
    /// ([`Three::serve_without_services`]): its store and its API's address.
    pub async fn standby(
        &self,
        id: torngat_store::NodeId,
        dir: &Path,
        ip: std::net::IpAddr,
        listener: crate::Listener,
    ) -> (Store, std::net::SocketAddr) {
        std::fs::create_dir_all(dir).unwrap();
        let store = Store::open(dir, id, default_config(), self.net.factory(id))
            .await
            .unwrap();
        self.net.register(id, store.raft().clone());
        let api = self.serve_without_services(&store, dir, ip, listener).await;
        (store, api)
    }

    /// Serves the operators' API of `store` as a member without the controller's services
    /// ([`crate::Runs::NoServices`]) does, on `ip:0`, with this cluster's certificate for it and
    /// its members' records (a leader is sent to at `127.0.0.<id>` and this cluster's operators'
    /// port): its address. It has no customers' API.
    pub async fn serve_without_services(
        &self,
        store: &Store,
        dir: &Path,
        ip: std::net::IpAddr,
        listener: crate::Listener,
    ) -> std::net::SocketAddr {
        use torngat_members::leader::{Current, Leader};
        let front = tokio::net::TcpListener::bind(std::net::SocketAddr::new(ip, 0))
            .await
            .unwrap();
        let at = front.local_addr().unwrap();
        let mut state = state(store, dir);
        state.uploads = None;
        state.runs = crate::Runs::NoServices;
        state.leader = Leader::new(store.clone(), self.records.clone())
            .with_ports(7443, self.port)
            .with_platform_port(self.platform_port);
        let (confirmed_for, grace) = self.bounds;
        state.current = Current::with_bounds(store.clone(), confirmed_for, grace);
        let reads = reads_in_process(self.net.clone(), store.clone(), self.stores.clone());
        state.current.read_from(reads.clone());
        state.seam = state.seam.with_read_index(reads);
        self.others_currents
            .lock()
            .unwrap()
            .insert(store.id(), state.current.clone());
        serve_side(front, &self.config, Side::Platform, state, listener);
        at
    }

    /// Heals the network and stops every member.
    pub async fn shutdown(self) {
        self.net.heal();
        for s in self.stores.values() {
            s.shutdown().await.unwrap();
        }
    }
}
