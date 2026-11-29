//! `torngat`: a command-line client for the Torngat API.

mod http;
mod output;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use std::fmt::Write as _;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use torngat_api::compute::{BootDisk, DiskRef, ImageRef, InstanceSpec, PowerState};
use torngat_api::{Name, NameError};

use http::{ApiError, Client};
use output::Columns;

/// Tries of a read-modify-write: the first, and retries after `409`.
const RMW_TRIES: u32 = 4;
const PAGE_SIZE: u32 = 100;

#[derive(Parser, Debug)]
#[command(
    name = "torngat",
    version,
    about = "Command-line client for the Torngat API"
)]
struct Cli {
    /// API address: http://, to a loopback host (use an SSH tunnel for a remote controller).
    #[arg(
        long,
        global = true,
        env = "TORNGAT_API",
        default_value = "http://127.0.0.1:8080"
    )]
    api: String,
    /// File holding the admin token.
    #[arg(
        long,
        global = true,
        env = "TORNGAT_TOKEN_FILE",
        default_value = "/var/lib/torngat/admin-token"
    )]
    token_file: PathBuf,
    /// Project for volumes and instances, as ORG/PROJECT.
    #[arg(long, global = true, env = "TORNGAT_PROJECT")]
    project: Option<String>,
    /// Output format (default: a table for lists, JSON for get).
    #[arg(short, long, global = true, value_enum)]
    output: Option<Format>,
    #[command(subcommand)]
    command: Command,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Table,
    Json,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Nodes
    #[command(subcommand)]
    Node(Crud),
    /// Storage pools
    #[command(subcommand)]
    Pool(PoolCmd),
    /// Volume types
    #[command(subcommand)]
    VolumeType(TypeCmd),
    /// Volumes (needs --project)
    #[command(subcommand)]
    Volume(VolumeCmd),
    /// Instances (needs --project)
    #[command(subcommand)]
    Instance(InstanceCmd),
    /// A raw API call: prints the answer
    Api {
        /// GET, POST, PATCH, PUT or DELETE
        method: String,
        /// Path and query, e.g. /v1/platform/nodes
        path: String,
        /// File with the JSON body, or - for standard input
        #[arg(long)]
        data: Option<String>,
    },
}

#[derive(Args, Debug)]
struct NameArg {
    #[arg(value_parser = parse_name)]
    name: Name,
}

/// What every kind has.
#[derive(Subcommand, Debug)]
enum Crud {
    List,
    Get(NameArg),
    Delete(NameArg),
}

#[derive(Subcommand, Debug)]
enum PoolCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Node that holds the storage
        #[arg(long, value_parser = parse_name)]
        node: Name,
        #[arg(long, value_enum)]
        driver: Driver,
        /// Volume group or ZFS pool name
        #[arg(long)]
        source: String,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum Driver {
    Lvm,
    Zfs,
}

#[derive(Subcommand, Debug)]
enum TypeCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Pool behind the type (repeatable)
        #[arg(long = "pool", required = true, value_parser = parse_name)]
        pools: Vec<Name>,
        #[arg(long)]
        description: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum VolumeCmd {
    #[command(flatten)]
    Crud(Crud),
    Create {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Volume type
        #[arg(long = "type", value_parser = parse_name)]
        volume_type: Name,
        #[arg(long)]
        size_gib: u64,
    },
    /// Grow a volume
    Resize {
        #[arg(value_parser = parse_name)]
        name: Name,
        #[arg(long)]
        size_gib: u64,
    },
}

#[derive(Subcommand, Debug)]
enum InstanceCmd {
    #[command(flatten)]
    Crud(Crud),
    Create(Box<InstanceCreate>),
    Start(NameArg),
    Stop(NameArg),
    /// Print the end of the serial console log
    Console {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// How much of the end to print
        #[arg(long)]
        bytes: Option<u32>,
    },
}

#[derive(Args, Debug)]
struct InstanceCreate {
    #[arg(value_parser = parse_name)]
    name: Name,
    #[arg(long)]
    vcpus: u32,
    #[arg(long)]
    memory_mib: u64,
    /// Volume type of the boot disk
    #[arg(long, value_parser = parse_name, requires = "boot_size_gib")]
    boot_type: Option<Name>,
    #[arg(long, requires = "boot_type")]
    boot_size_gib: Option<u64>,
    /// Image the boot disk is copied from
    #[arg(long, value_parser = parse_name, requires = "boot_type")]
    image: Option<Name>,
    /// The image is the platform's, not the project's
    #[arg(long, requires = "image")]
    platform_image: bool,
    /// Existing volume to attach (repeatable)
    #[arg(long = "disk", value_parser = parse_name)]
    disks: Vec<Name>,
    /// File of SSH public keys for the guest (repeatable)
    #[arg(long = "ssh-key-file")]
    ssh_key_files: Vec<PathBuf>,
    /// Create it stopped
    #[arg(long)]
    stopped: bool,
}

fn parse_name(s: &str) -> Result<Name, NameError> {
    Name::new(s)
}

/// `ORG/PROJECT` as the path of the project.
fn project_path(project: Option<&str>) -> Result<String, String> {
    let p = project.ok_or("this command needs --project ORG/PROJECT (or TORNGAT_PROJECT)")?;
    let bad = || "--project must be ORG/PROJECT, with valid names".to_string();
    let (o, p) = p.split_once('/').ok_or_else(bad)?;
    let (o, p) = (
        Name::new(o).map_err(|_| bad())?,
        Name::new(p).map_err(|_| bad())?,
    );
    Ok(format!("/v1/orgs/{o}/projects/{p}"))
}

struct Kind {
    /// Collection path under the platform or project.
    collection: &'static str,
    id_param: &'static str,
    project: bool,
    columns: &'static Columns,
}

const NODE: Kind = Kind {
    collection: "nodes",
    id_param: "node_id",
    project: false,
    columns: &output::NODES,
};
const POOL: Kind = Kind {
    collection: "storagePools",
    id_param: "storage_pool_id",
    project: false,
    columns: &output::POOLS,
};
const VOLUME_TYPE: Kind = Kind {
    collection: "volumeTypes",
    id_param: "volume_type_id",
    project: false,
    columns: &output::VOLUME_TYPES,
};
const VOLUME: Kind = Kind {
    collection: "volumes",
    id_param: "volume_id",
    project: true,
    columns: &output::VOLUMES,
};
const INSTANCE: Kind = Kind {
    collection: "instances",
    id_param: "instance_id",
    project: true,
    columns: &output::INSTANCES,
};

impl Kind {
    fn collection_path(&self, project: Option<&str>) -> Result<String, String> {
        let base = if self.project {
            project_path(project)?
        } else {
            "/v1/platform".to_string()
        };
        Ok(format!("{base}/{}", self.collection))
    }

    fn item_path(&self, project: Option<&str>, name: &Name) -> Result<String, String> {
        Ok(format!("{}/{name}", self.collection_path(project)?))
    }
}

// ---------- request bodies ----------

fn pool_body(node: &Name, driver: Driver, source: &str) -> Value {
    let driver = match driver {
        Driver::Lvm => "lvm",
        Driver::Zfs => "zfs",
    };
    json!({"spec": {"node": node, "driver": driver, "source": source}})
}

fn type_body(pools: &[Name], description: Option<&str>) -> Value {
    let mut spec = json!({"pools": pools});
    if let Some(d) = description {
        spec["description"] = json!(d);
    }
    json!({"spec": spec})
}

fn volume_body(volume_type: &Name, size_gib: u64) -> Value {
    json!({"spec": {"volume_type": volume_type, "size_gib": size_gib}})
}

/// The instance's spec, checked as the API checks it.
fn instance_spec(a: &InstanceCreate, ssh_keys: Vec<String>) -> Result<InstanceSpec, String> {
    let boot_disk = match (&a.boot_type, a.boot_size_gib) {
        (Some(t), Some(size)) => Some(BootDisk {
            volume_type: t.clone(),
            size_gib: size,
            keep: false,
            image: a.image.as_ref().map(|name| ImageRef {
                name: name.clone(),
                platform: a.platform_image,
            }),
        }),
        _ => None,
    };
    let spec = InstanceSpec {
        vcpus: a.vcpus,
        memory_mib: a.memory_mib,
        capabilities: Default::default(),
        power_state: if a.stopped {
            PowerState::Stopped
        } else {
            PowerState::Running
        },
        claims: Vec::new(),
        boot_disk,
        disks: a
            .disks
            .iter()
            .map(|v| DiskRef { volume: v.clone() })
            .collect(),
        interfaces: Vec::new(),
        ssh_keys,
        user_data: None,
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

fn instance_body(a: &InstanceCreate, ssh_keys: Vec<String>) -> Result<Value, String> {
    let spec = serde_json::to_value(instance_spec(a, ssh_keys)?).map_err(|e| e.to_string())?;
    Ok(json!({"spec": spec}))
}

/// The keys in a file: one per line, blank lines and `#` comments skipped.
fn parse_ssh_keys(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

/// A `PATCH` body from an object that was read: its etag, and its spec after `change`. The spec
/// stays a plain value, so that fields this client does not know are sent back unchanged.
fn update_body(obj: &Value, change: impl FnOnce(&mut Value)) -> Result<Value, String> {
    let etag = obj
        .pointer("/metadata/etag")
        .and_then(Value::as_str)
        .ok_or("the object has no etag")?;
    let mut spec = obj.get("spec").cloned().ok_or("the object has no spec")?;
    change(&mut spec);
    Ok(json!({"etag": etag, "spec": spec}))
}

// ---------- calls ----------

fn parse(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|_| "the answer is not JSON".to_string())
}

fn print(text: &str) {
    // A closed pipe (`| head`) is not an error worth reporting.
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn print_json(v: &Value) {
    print(&format!("{}\n", output::pretty_json(v)));
}

/// Percent-encodes a query value.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn list_all(c: &Client, path: &str) -> Result<Vec<Value>, String> {
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    loop {
        let mut url = format!("{path}?page_size={PAGE_SIZE}");
        if let Some(t) = &token {
            let _ = write!(url, "&page_token={}", encode(t));
        }
        let mut page = parse(&c.request("GET", &url, None).await?)?;
        if let Some(Value::Array(a)) = page.get_mut("items") {
            items.append(a);
        }
        match page.get("next_page_token").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => token = Some(t.to_string()),
            _ => return Ok(items),
        }
    }
}

async fn crud(c: &Client, kind: &Kind, cli: &Cli, cmd: &Crud) -> Result<(), String> {
    let project = cli.project.as_deref();
    match cmd {
        Crud::List => {
            let items = list_all(c, &kind.collection_path(project)?).await?;
            if cli.output == Some(Format::Json) {
                print_json(&Value::Array(items));
            } else {
                print(&output::render(kind.columns, &items));
            }
        }
        Crud::Get(a) => {
            let path = kind.item_path(project, &a.name)?;
            print_json(&parse(&c.request("GET", &path, None).await?)?);
        }
        Crud::Delete(a) => {
            let path = kind.item_path(project, &a.name)?;
            answer(&c.request("DELETE", &path, None).await?);
        }
    }
    Ok(())
}

async fn create(
    c: &Client,
    kind: &Kind,
    cli: &Cli,
    name: &Name,
    body: Value,
) -> Result<(), String> {
    let path = format!(
        "{}?{}={name}",
        kind.collection_path(cli.project.as_deref())?,
        kind.id_param
    );
    answer(
        &c.request("POST", &path, Some(body.to_string().into_bytes()))
            .await?,
    );
    Ok(())
}

/// What a change answered (an operation, an object), if anything.
fn answer(body: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<Value>(body)
        && !v.is_null()
    {
        print_json(&v);
    }
}

/// Reads an object, changes its spec and sends it back with its etag; again if someone else
/// changed it meanwhile (`409`).
async fn patch_spec(c: &Client, path: &str, change: impl Fn(&mut Value)) -> Result<(), String> {
    let mut last: Option<ApiError> = None;
    for _ in 0..RMW_TRIES {
        let obj = parse(&c.request("GET", path, None).await?)?;
        let body = update_body(&obj, &change)?;
        match c
            .request("PATCH", path, Some(body.to_string().into_bytes()))
            .await
        {
            Ok(out) => {
                answer(&out);
                return Ok(());
            }
            Err(e) if e.status == 409 => last = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last.map_or_else(|| "no tries".to_string(), String::from))
}

async fn run(cli: &Cli) -> Result<(), String> {
    let client = Client::new(&cli.api, &cli.token_file)?;
    let c = &client;
    let project = cli.project.as_deref();
    match &cli.command {
        Command::Node(k) => crud(c, &NODE, cli, k).await,
        Command::Pool(PoolCmd::Crud(k)) => crud(c, &POOL, cli, k).await,
        Command::Pool(PoolCmd::Create {
            name,
            node,
            driver,
            source,
        }) => create(c, &POOL, cli, name, pool_body(node, *driver, source)).await,
        Command::VolumeType(TypeCmd::Crud(k)) => crud(c, &VOLUME_TYPE, cli, k).await,
        Command::VolumeType(TypeCmd::Create {
            name,
            pools,
            description,
        }) => {
            let body = type_body(pools, description.as_deref());
            create(c, &VOLUME_TYPE, cli, name, body).await
        }
        Command::Volume(VolumeCmd::Crud(k)) => crud(c, &VOLUME, cli, k).await,
        Command::Volume(VolumeCmd::Create {
            name,
            volume_type,
            size_gib,
        }) => create(c, &VOLUME, cli, name, volume_body(volume_type, *size_gib)).await,
        Command::Volume(VolumeCmd::Resize { name, size_gib }) => {
            let path = VOLUME.item_path(project, name)?;
            patch_spec(c, &path, |spec| spec["size_gib"] = json!(size_gib)).await
        }
        Command::Instance(InstanceCmd::Crud(k)) => crud(c, &INSTANCE, cli, k).await,
        Command::Instance(InstanceCmd::Create(a)) => {
            let mut keys = Vec::new();
            for f in &a.ssh_key_files {
                let text = std::fs::read_to_string(f)
                    .map_err(|e| format!("cannot read {}: {e}", f.display()))?;
                keys.extend(parse_ssh_keys(&text));
            }
            create(c, &INSTANCE, cli, &a.name, instance_body(a, keys)?).await
        }
        Command::Instance(InstanceCmd::Start(a)) => power(c, cli, &a.name, "running").await,
        Command::Instance(InstanceCmd::Stop(a)) => power(c, cli, &a.name, "stopped").await,
        Command::Instance(InstanceCmd::Console { name, bytes }) => {
            let mut path = format!("{}/consoleOutput", INSTANCE.item_path(project, name)?);
            if let Some(b) = bytes {
                let _ = write!(path, "?bytes={b}");
            }
            print(&output::sanitize(&c.request("GET", &path, None).await?));
            Ok(())
        }
        Command::Api { method, path, data } => {
            if !path.starts_with('/') {
                return Err("the path must start with /".into());
            }
            let body = match data.as_deref() {
                None => None,
                Some("-") => {
                    let mut b = Vec::new();
                    std::io::stdin()
                        .read_to_end(&mut b)
                        .map_err(|e| format!("cannot read standard input: {e}"))?;
                    Some(b)
                }
                Some(f) => Some(std::fs::read(f).map_err(|e| format!("cannot read {f}: {e}"))?),
            };
            let out = c.request(method, path, body).await?;
            // JSON stays JSON (hidden characters escaped); anything else is shown safely.
            match serde_json::from_slice::<Value>(&out) {
                Ok(v) => print_json(&v),
                Err(_) => {
                    print(&output::sanitize(&out));
                    if !out.ends_with(b"\n") && !out.is_empty() {
                        print("\n");
                    }
                }
            }
            Ok(())
        }
    }
}

async fn power(c: &Client, cli: &Cli, name: &Name, state: &'static str) -> Result<(), String> {
    let path = INSTANCE.item_path(cli.project.as_deref(), name)?;
    patch_spec(c, &path, |spec| spec["power_state"] = json!(state)).await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Error text may echo what a tenant wrote.
            let text = output::sanitize(e.as_bytes()).replace(['\n', '\t'], " ");
            eprintln!("error: {text}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    fn create_args(extra: &[&str]) -> InstanceCreate {
        let mut argv = vec![
            "torngat",
            "instance",
            "create",
            "vm-1",
            "--vcpus",
            "2",
            "--memory-mib",
            "2048",
        ];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Instance(InstanceCmd::Create(a)) => *a,
            _ => panic!("not a create"),
        }
    }

    #[test]
    fn names_and_projects() {
        assert!(parse_name("vm-1").is_ok());
        for bad in ["", "1a", "A", "a_b", "a/b", "a?b", "../x", "a-"] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
        assert_eq!(
            project_path(Some("acme/web")).unwrap(),
            "/v1/orgs/acme/projects/web"
        );
        assert!(project_path(Some("acme")).is_err());
        assert!(project_path(Some("acme/web/x")).is_err());
        assert!(project_path(Some("acme/web-")).is_err());
        assert!(project_path(None).is_err());
    }

    #[test]
    fn paths() {
        assert_eq!(
            POOL.item_path(None, &n("p")).unwrap(),
            "/v1/platform/storagePools/p"
        );
        assert_eq!(
            VOLUME.collection_path(Some("a/b")).unwrap(),
            "/v1/orgs/a/projects/b/volumes"
        );
        assert!(VOLUME.collection_path(None).is_err());
    }

    #[test]
    fn simple_bodies() {
        assert_eq!(
            pool_body(&n("n1"), Driver::Zfs, "tank"),
            json!({"spec": {"node": "n1", "driver": "zfs", "source": "tank"}})
        );
        assert_eq!(
            type_body(&[n("a"), n("b")], Some("d")),
            json!({"spec": {"pools": ["a", "b"], "description": "d"}})
        );
        assert_eq!(
            type_body(&[n("a")], None),
            json!({"spec": {"pools": ["a"]}})
        );
        assert_eq!(
            volume_body(&n("fast"), 10),
            json!({"spec": {"volume_type": "fast", "size_gib": 10}})
        );
    }

    #[test]
    fn instance_bodies() {
        let body = instance_body(&create_args(&[]), vec![]).unwrap();
        assert_eq!(body["spec"]["vcpus"], 2);
        assert_eq!(body["spec"]["memory_mib"], 2048);
        assert_eq!(body["spec"]["power_state"], "running");
        assert!(body["spec"].get("boot_disk").is_none());

        let a = create_args(&[
            "--boot-type",
            "fast",
            "--boot-size-gib",
            "20",
            "--image",
            "debian",
            "--platform-image",
            "--disk",
            "data-1",
            "--disk",
            "data-2",
            "--stopped",
        ]);
        let spec = &instance_body(&a, vec![]).unwrap()["spec"];
        assert_eq!(spec["power_state"], "stopped");
        assert_eq!(
            spec["boot_disk"],
            json!({"volume_type": "fast", "size_gib": 20, "keep": false,
                "image": {"name": "debian", "platform": true}})
        );
        assert_eq!(
            spec["disks"],
            json!([{"volume": "data-1"}, {"volume": "data-2"}])
        );
    }

    #[test]
    fn instance_specs_are_validated() {
        let mut a = create_args(&[]);
        a.vcpus = 0;
        assert!(instance_body(&a, vec![]).unwrap_err().contains("vcpus"));
        let a = create_args(&["--disk", "d", "--disk", "d"]);
        assert!(instance_body(&a, vec![]).is_err());
        assert!(instance_body(&create_args(&[]), vec!["not a key".into()]).is_err());
    }

    #[test]
    fn boot_options_go_together() {
        let try_parse = |extra: &[&str]| {
            let mut argv = vec![
                "torngat",
                "instance",
                "create",
                "v",
                "--vcpus",
                "1",
                "--memory-mib",
                "64",
            ];
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv).is_ok()
        };
        assert!(!try_parse(&["--boot-type", "fast"]));
        assert!(!try_parse(&["--image", "debian"]));
        assert!(!try_parse(&["--platform-image"]));
        assert!(try_parse(&["--boot-type", "fast", "--boot-size-gib", "5"]));
    }

    #[test]
    fn ssh_key_files() {
        assert_eq!(
            parse_ssh_keys("# mine\nssh-ed25519 AAAA a\n\n  ssh-rsa BBBB b  \n"),
            ["ssh-ed25519 AAAA a", "ssh-rsa BBBB b"]
        );
    }

    #[test]
    fn updates_keep_the_whole_spec() {
        let obj = json!({"metadata": {"etag": "7"},
            "spec": {"vcpus": 2, "memory_mib": 64, "power_state": "running", "future": [1]}, "status": {}});
        assert_eq!(
            update_body(&obj, |s| s["power_state"] = json!("stopped")).unwrap(),
            json!({"etag": "7", "spec": {"vcpus": 2, "memory_mib": 64,
                "power_state": "stopped", "future": [1]}})
        );
        assert!(update_body(&json!({"spec": {}}), |_| {}).is_err());
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(encode("abc-1._~"), "abc-1._~");
    }
}
