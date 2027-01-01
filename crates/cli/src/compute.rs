use std::path::PathBuf;
use std::process::ExitCode;

use crate::common::{
    INSTANCE, Kind, Read, answer, parse, parse_name, print, print_json, send_create,
};
use crate::http::Client;
use crate::input::path_arg;
use crate::operation::{OneArgs, WaitArgs, follow, wait_command};
use crate::output;
use crate::{Cli, Format};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::compute::{BootDisk, DiskRef, ImageRef, InstanceSpec, PowerState};
use torngat_api::image::{Checksum, ImageSource, ImageSpec};

#[derive(Subcommand, Debug)]
pub(crate) enum InstanceCmd {
    #[command(flatten)]
    Read(Read),
    /// Delete an instance; its answer is an operation
    Delete(OneArgs),
    /// Create an instance; its answer is an operation
    Create(Box<InstanceCreate>),
    /// Start an instance; its answer is an operation, which says why if it cannot be started now
    Start(OneArgs),
    /// Stop an instance; its answer is an operation, which is done once it is stopped. It takes the
    /// place of a start that is not done. The size (`vcpus`, `memory_mib`) changes only while it is
    /// stopped: with `torngat api PATCH`
    Stop(OneArgs),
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
pub(crate) struct InstanceCreate {
    #[arg(value_parser = parse_name)]
    pub(crate) name: Name,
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
    #[arg(long = "ssh-key-file", value_parser = path_arg())]
    pub(crate) ssh_key_files: Vec<PathBuf>,
    /// Create it stopped
    #[arg(long)]
    stopped: bool,
    #[command(flatten)]
    pub(crate) wait: WaitArgs,
}

#[derive(Args, Debug)]
pub(crate) struct ImageArgs {
    /// The platform's images, not the project's (which need --project)
    #[arg(long, global = true)]
    pub(crate) platform: bool,
    #[command(subcommand)]
    pub(crate) cmd: ImageCmd,
}

#[derive(Subcommand, Debug)]
pub(crate) enum ImageCmd {
    #[command(flatten)]
    Read(Read),
    /// Delete an image; its answer is an operation
    Delete(OneArgs),
    /// Import an image from an https URL
    #[command(alias = "create")]
    Import(ImageImport),
    /// Create an image from a local file: its checksum is taken before it is sent and checked by the
    /// API after. Run again, it takes up an upload that ended early
    Upload(crate::upload::ImageUpload),
}

#[derive(Args, Debug)]
pub(crate) struct ImageImport {
    #[arg(value_parser = parse_name)]
    pub(crate) name: Name,
    /// https:// URL of the file
    #[arg(long)]
    url: String,
    /// Expected SHA-256 of the file, lowercase hex
    #[arg(long, conflicts_with = "sha512", required_unless_present = "sha512")]
    sha256: Option<String>,
    /// Expected SHA-512 of the file, lowercase hex
    #[arg(long)]
    sha512: Option<String>,
    /// Volume type that keeps the image
    #[arg(long = "type", value_parser = parse_name)]
    volume_type: Name,
    #[arg(long)]
    description: Option<String>,
    #[command(flatten)]
    pub(crate) wait: WaitArgs,
}

/// What `--sha256` or `--sha512` gives; the command line takes one of them.
pub(crate) fn checksum(sha256: Option<&String>, sha512: Option<&String>) -> Option<Checksum> {
    let sha256 = sha256.cloned().map(Checksum::Sha256);
    sha256.or_else(|| sha512.cloned().map(Checksum::Sha512))
}

/// The body of an image import, checked as the API checks it.
pub(crate) fn image_body(a: &ImageImport) -> Result<Value, String> {
    let checksum = checksum(a.sha256.as_ref(), a.sha512.as_ref());
    let checksum = checksum.ok_or("give --sha256 or --sha512")?;
    let spec = ImageSpec {
        source: ImageSource {
            url: Some(a.url.clone()),
            checksum,
        },
        volume_type: a.volume_type.clone(),
        description: a.description.clone().unwrap_or_default(),
    };
    spec.validate().map_err(|e| e.to_string())?;
    let spec = serde_json::to_value(&spec).map_err(|e| e.to_string())?;
    Ok(json!({"spec": spec}))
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

pub(crate) fn instance_body(a: &InstanceCreate, ssh_keys: Vec<String>) -> Result<Value, String> {
    let spec = serde_json::to_value(instance_spec(a, ssh_keys)?).map_err(|e| e.to_string())?;
    Ok(json!({"spec": spec}))
}

/// The keys in a file: one per line, blank lines and `#` comments skipped.
pub(crate) fn parse_ssh_keys(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

/// Creates an instance or an image, whose answer is an operation; waits for that if it is asked to.
pub(crate) async fn create(
    c: &Client,
    cli: &Cli,
    kind: &Kind,
    (name, body): (&Name, Value),
    wait: &WaitArgs,
) -> Result<ExitCode, String> {
    let op = send_create(c, kind, cli, name, body).await?;
    began(c, cli, kind, &op, wait).await
}

/// Prints the operation `op` that a change to something of `kind` answered, or waits for it if asked to.
async fn began(
    c: &Client,
    cli: &Cli,
    kind: &Kind,
    op: &[u8],
    wait: &WaitArgs,
) -> Result<ExitCode, String> {
    if let Some(limit) = wait.limit() {
        return follow(c, cli, kind, op, limit).await;
    }
    answer(op);
    Ok(ExitCode::SUCCESS)
}

/// Deletes an instance, a volume or an image (`what`), and waits until it is gone or says how to.
pub(crate) async fn delete(
    c: &Client,
    cli: &Cli,
    (kind, what): (&Kind, &str),
    OneArgs { name, wait }: &OneArgs,
) -> Result<ExitCode, String> {
    let path = kind.item_path(kind.project_of(cli)?, name)?;
    let op = c.request("DELETE", &path, None).await?;
    if let Some(limit) = wait.limit() {
        return follow(c, cli, kind, &op, limit).await;
    }
    let op = parse(&op)?;
    if cli.output == Some(Format::Json) {
        print_json(&op);
    } else {
        print(&format!("{}\n", delete_text(what, name, &op)));
    }
    Ok(ExitCode::SUCCESS)
}

/// What the delete of an instance, a volume or an image (`what`) says of the operation it got: one on a node
/// stays, being deleted, until its node let go of it; one that was on none is gone at once.
fn delete_text(what: &str, name: &Name, op: &Value) -> String {
    let id = op["id"].as_str().unwrap_or("?");
    let text = if op["done"] == true && op["error"].is_null() {
        format!("{what} {name} removed at once (operation {id}, done)")
    } else {
        let wait = op["message"]
            .as_str()
            .map(|m| format!(": {m}"))
            .unwrap_or_default();
        let follow = wait_command(op["name"].as_str().unwrap_or("?"));
        format!(
            "{what} {name} is being deleted (operation {id}{wait}); follow it with: \
             {follow}"
        )
    };
    output::sanitize(text.as_bytes())
}

/// Starts or stops an instance (`method`).
pub(crate) async fn power(
    c: &Client,
    cli: &Cli,
    method: &'static str,
    OneArgs { name, wait }: &OneArgs,
) -> Result<ExitCode, String> {
    let path = INSTANCE.item_path(cli.project()?, name)?;
    let op = c.request("POST", &format!("{path}:{method}"), None).await?;
    began(c, cli, &INSTANCE, &op, wait).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::{n, parsed};
    use crate::{Cli, Command};
    use clap::Parser;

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
    fn instance_delete_says_what_happened() {
        let id = "0192f0a0-0000-7000-8000-000000000001";
        let done = json!({"id": id, "target": "t", "done": true});
        assert_eq!(
            delete_text("instance", &n("vm-1"), &done),
            format!("instance vm-1 removed at once (operation {id}, done)")
        );
        assert_eq!(
            delete_text("volume", &n("data"), &done),
            format!("volume data removed at once (operation {id}, done)")
        );
        let name = format!("orgs/acme/projects/web/operations/{id}");
        let waiting = json!({"id": id, "name": name, "target": "t", "done": false,
            "message": "waiting for the instance's node to stop it"});
        assert_eq!(
            delete_text("instance", &n("vm-1"), &waiting),
            format!(
                "instance vm-1 is being deleted (operation {id}: waiting for the instance's \
                 node to stop it); follow it with: torngat operation wait {id} \
                 --project acme/web"
            )
        );
        // An operation that is done with an error is not "removed".
        let failed = json!({"id": id, "target": "t", "done": true,
            "error": {"code": "CANCELLED", "message": "x"}});
        assert!(delete_text("instance", &n("vm-1"), &failed).contains("being deleted"));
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
    fn image_commands() {
        let hex = "ab".repeat(32);
        let import = |extra: &[&str]| {
            let mut v = vec![
                "torngat",
                "image",
                "import",
                "debian",
                "--url",
                "https://cloud.example/d.qcow2",
                "--type",
                "fast",
            ];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        // A checksum is required, and only one.
        assert!(import(&[]).is_err());
        assert!(import(&["--sha256", &hex, "--sha512", &hex]).is_err());
        let Command::Image(ImageArgs {
            platform,
            cmd: ImageCmd::Import(a),
        }) = import(&["--sha256", &hex, "--description", "Debian 13", "--platform"])
            .unwrap()
            .command
        else {
            panic!("not an import");
        };
        assert!(platform);
        assert_eq!(
            image_body(&a).unwrap(),
            json!({"spec": {"source": {"url": "https://cloud.example/d.qcow2",
                "checksum": {"sha256": hex}}, "volume_type": "fast",
                "description": "Debian 13"}})
        );
        // The API's checks, before the request.
        let mut bad = a;
        bad.url = "http://cloud.example/d".into();
        assert!(image_body(&bad).unwrap_err().contains("https"));
        bad.url = "https://cloud.example/d".into();
        bad.sha256 = Some("ABC".into());
        assert!(image_body(&bad).unwrap_err().contains("checksum"));
        // `create` and `show` are other names for `import` and `get`.
        assert!(matches!(
            parsed(&["image", "show", "debian"]),
            Command::Image(ImageArgs {
                cmd: ImageCmd::Read(Read::Get(_)),
                ..
            })
        ));
        assert!(
            Cli::try_parse_from([
                "torngat",
                "image",
                "create",
                "d",
                "--url",
                "https://h/x",
                "--sha512",
                "ab",
                "--type",
                "fast"
            ])
            .is_ok()
        );
    }
}
