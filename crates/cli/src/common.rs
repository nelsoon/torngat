use std::io::Write;
use std::path::{Path, PathBuf};

use std::fmt::Write as _;

use crate::http::{self, ApiError, Client};
use crate::output::{self, Columns, FileArg};
use crate::{Cli, Format};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::{Name, NameError};

/// Tries of a read-modify-write: the first, and retries after `409`.
pub(crate) const RMW_TRIES: u32 = 4;
const PAGE_SIZE: u32 = 100;

#[derive(Args, Debug)]
pub(crate) struct NameArg {
    #[arg(value_parser = parse_name)]
    pub(crate) name: Name,
}

/// What every kind has.
#[derive(Subcommand, Debug)]
pub(crate) enum Read {
    List,
    #[command(visible_alias = "show")]
    Get(NameArg),
}

/// What a kind has whose delete is over once it is answered.
#[derive(Subcommand, Debug)]
pub(crate) enum Crud {
    #[command(flatten)]
    Read(Read),
    Delete(NameArg),
}

pub(crate) fn parse_name(s: &str) -> Result<Name, NameError> {
    Name::new(s)
}

/// The two names of `ORG/PROJECT`.
pub(crate) fn org_and_project(s: &str) -> Option<(Name, Name)> {
    let (org, project) = s.split_once('/')?;
    Some((Name::new(org).ok()?, Name::new(project).ok()?))
}

/// `ORG/PROJECT` as the path of the project.
pub(crate) fn project_path(project: Option<&str>) -> Result<String, String> {
    let p = project.ok_or("this command needs --project ORG/PROJECT (or TORNGAT_PROJECT)")?;
    let (o, p) = org_and_project(p).ok_or("--project must be ORG/PROJECT, with valid names")?;
    Ok(format!("/v1/orgs/{o}/projects/{p}"))
}

pub(crate) struct Kind {
    /// Collection path under the platform or project.
    collection: &'static str,
    id_param: &'static str,
    project: bool,
    columns: &'static Columns,
}

pub(crate) const NODE_REGISTRATION: Kind = Kind {
    collection: "nodeRegistrations",
    id_param: "node_registration_id",
    project: false,
    columns: &output::NODE_REGISTRATIONS,
};
pub(crate) const NODE: Kind = Kind {
    collection: "nodes",
    id_param: "node_id",
    project: false,
    columns: &output::NODES,
};
pub(crate) const POOL: Kind = Kind {
    collection: "storagePools",
    id_param: "storage_pool_id",
    project: false,
    columns: &output::POOLS,
};
pub(crate) const VOLUME_TYPE: Kind = Kind {
    collection: "volumeTypes",
    id_param: "volume_type_id",
    project: false,
    columns: &output::VOLUME_TYPES,
};
pub(crate) const VOLUME: Kind = Kind {
    collection: "volumes",
    id_param: "volume_id",
    project: true,
    columns: &output::VOLUMES,
};
pub(crate) const INSTANCE: Kind = Kind {
    collection: "instances",
    id_param: "instance_id",
    project: true,
    columns: &output::INSTANCES,
};

pub(crate) const PLATFORM_IMAGE: Kind = Kind {
    collection: "images",
    id_param: "image_id",
    project: false,
    columns: &output::IMAGES,
};
pub(crate) const IMAGE: Kind = Kind {
    project: true,
    ..PLATFORM_IMAGE
};
pub(crate) const HOST_NETWORK: Kind = Kind {
    collection: "hostNetworks",
    id_param: "host_network_id",
    project: false,
    columns: &output::HOST_NETWORKS,
};
pub(crate) const PROVIDER_NETWORK: Kind = Kind {
    collection: "providerNetworks",
    id_param: "provider_network_id",
    project: false,
    columns: &output::PROVIDER_NETWORKS,
};
pub(crate) const NETWORK: Kind = Kind {
    collection: "networks",
    id_param: "network_id",
    project: true,
    columns: &output::NETWORKS,
};

impl Kind {
    /// The project that `cli` names, if the kind's objects are in one.
    pub(crate) fn project_of<'a>(&self, cli: &'a Cli) -> Result<Option<&'a str>, String> {
        if self.project {
            cli.project()
        } else {
            Ok(None)
        }
    }

    /// The path of the project, or of the platform, that the kind's objects are in.
    pub(crate) fn within(&self, project: Option<&str>) -> Result<String, String> {
        if self.project {
            project_path(project)
        } else {
            Ok("/v1/platform".to_string())
        }
    }

    pub(crate) fn collection_path(&self, project: Option<&str>) -> Result<String, String> {
        Ok(format!("{}/{}", self.within(project)?, self.collection))
    }

    pub(crate) fn item_path(&self, project: Option<&str>, name: &Name) -> Result<String, String> {
        Ok(format!("{}/{name}", self.collection_path(project)?))
    }
}

// ---------- calls ----------

pub(crate) fn parse(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|_| "the answer is not JSON".to_string())
}

pub(crate) fn print(text: &str) {
    // A closed pipe (`| head`) is not an error worth reporting.
    let _ = std::io::stdout().write_all(text.as_bytes());
}

pub(crate) fn print_json(v: &Value) {
    print(&format!("{}\n", output::pretty_json(v)));
}

/// Percent-encodes a query value, or one part of a path.
pub(crate) fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    torngat_fetch::encode_to(&mut out, s);
    out
}

pub(crate) async fn list_all(c: &Client, path: &str) -> Result<Vec<Value>, String> {
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    let more = if path.contains('?') { '&' } else { '?' };
    loop {
        let mut url = format!("{path}{more}page_size={PAGE_SIZE}");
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

/// Prints every object of the collection `path`.
pub(crate) async fn show_list(
    c: &Client,
    cli: &Cli,
    path: &str,
    columns: &Columns,
) -> Result<(), String> {
    show_items(cli, list_all(c, path).await?, columns);
    Ok(())
}

pub(crate) fn show_items(cli: &Cli, items: Vec<Value>, columns: &Columns) {
    if cli.output == Some(Format::Json) {
        print_json(&Value::Array(items));
    } else {
        print(&output::render(columns, &items));
    }
}

/// An API path as people read it: `orgs/acme/projects/web`.
pub(crate) fn place(path: &str) -> &str {
    path.trim_start_matches("/v1/")
}

/// Before a change in the project of `TORNGAT_PROJECT`, which the command line does not show: says on
/// standard error what is done (`doing`) to what is at `path`, the whole of it.
pub(crate) fn say_of_variable(doing: &str, path: &str) {
    eprintln!("{doing} {} (project of TORNGAT_PROJECT)", place(path));
}

pub(crate) async fn read(c: &Client, kind: &Kind, cli: &Cli, cmd: &Read) -> Result<(), String> {
    let project = kind.project_of(cli)?;
    match cmd {
        Read::List => {
            show_list(c, cli, &kind.collection_path(project)?, kind.columns).await?;
        }
        Read::Get(a) => {
            let path = kind.item_path(project, &a.name)?;
            print_json(&parse(&c.request("GET", &path, None).await?)?);
        }
    }
    Ok(())
}

pub(crate) async fn crud(c: &Client, kind: &Kind, cli: &Cli, cmd: &Crud) -> Result<(), String> {
    match cmd {
        Crud::Read(cmd) => read(c, kind, cli, cmd).await?,
        Crud::Delete(a) => {
            let path = kind.item_path(kind.project_of(cli)?, &a.name)?;
            if kind.project && !cli.project_typed {
                say_of_variable("deleting", &path);
            }
            answer(&c.request("DELETE", &path, None).await?);
        }
    }
    Ok(())
}

pub(crate) async fn create(
    c: &Client,
    kind: &Kind,
    cli: &Cli,
    name: &Name,
    body: Value,
) -> Result<(), String> {
    answer(&send_create(c, kind, cli, name, body).await?);
    Ok(())
}

/// Sends a create: what it answered.
pub(crate) async fn send_create(
    c: &Client,
    kind: &Kind,
    cli: &Cli,
    name: &Name,
    body: Value,
) -> Result<Vec<u8>, String> {
    let path = format!(
        "{}?{}={name}",
        kind.collection_path(kind.project_of(cli)?)?,
        kind.id_param
    );
    let body = body.to_string().into_bytes();
    Ok(c.request("POST", &path, Some(body)).await?)
}

/// What a change answered (an operation, an object), if anything.
pub(crate) fn answer(body: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<Value>(body)
        && !v.is_null()
    {
        print_json(&v);
    }
}

/// The etag of the object at `path`, for a change that is made on it as it is now.
pub(crate) async fn etag_of(c: &Client, path: &str) -> Result<String, String> {
    let read = parse(&c.request("GET", path, None).await?)?;
    let etag = read["metadata"]["etag"].as_str();
    Ok(etag.ok_or("the object has no etag")?.to_owned())
}

/// Does `act` to the object at `path`, `:rename` for one, and prints the answer.
pub(crate) async fn act_on(c: &Client, path: &str, act: &str, body: &Value) -> Result<(), String> {
    let body = body.to_string().into_bytes();
    let path = format!("{path}:{act}");
    answer(&c.request("POST", &path, Some(body)).await?);
    Ok(())
}

/// Sends a change of the object at `path`, and prints the answer. `change` holds only what changes:
/// the server keeps the rest as it is.
pub(crate) async fn patch(c: &Client, path: &str, change: &Value) -> Result<Vec<u8>, ApiError> {
    let body = change.to_string().into_bytes();
    let out = c.request("PATCH", path, Some(body)).await?;
    answer(&out);
    Ok(out)
}

/// [`patch`] of an object's spec.
pub(crate) async fn patch_spec(c: &Client, path: &str, spec: Value) -> Result<Vec<u8>, String> {
    Ok(patch(c, path, &json!({ "spec": spec })).await?)
}

/// [`patch`] of what `change` makes of the object as read, with its etag: for a change that must be
/// made on what was seen. Again if someone else changed it meanwhile (`409`).
pub(crate) async fn patch_read(
    c: &Client,
    path: &str,
    change: impl Fn(&Value) -> Value,
) -> Result<Vec<u8>, String> {
    let mut last: Option<ApiError> = None;
    for _ in 0..RMW_TRIES {
        let obj = parse(&c.request("GET", path, None).await?)?;
        match patch(c, path, &with_etag(&obj, change(&obj))?).await {
            Ok(out) => return Ok(out),
            Err(e) if e.status == 409 => last = Some(e),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last.map_or_else(|| "no tries".to_string(), String::from))
}

/// `change`, on the condition that the object is still `obj`.
fn with_etag(obj: &Value, mut change: Value) -> Result<Value, String> {
    let etag = obj.pointer("/metadata/etag").filter(|e| e.is_string());
    change["etag"] = etag.ok_or("the object has no etag")?.clone();
    Ok(change)
}

/// `~/.config/torngat/<file>`, the default place of the administrator's key and CA files.
pub(crate) fn config_file(file: &str) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or("HOME is not set: give the file's path")?;
    Ok(PathBuf::from(home).join(".config/torngat").join(file))
}

/// --ca-file, or its default: `~/.config/torngat/ca.pem` if it exists, else the node's copy.
pub(crate) fn ca_file(cli: &Cli) -> FileArg {
    match &cli.ca_file {
        Some(p) => FileArg::given(p.clone(), "--ca-file or TORNGAT_CA_FILE"),
        None => FileArg::default(
            config_file("ca.pem")
                .ok()
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(http::DEFAULT_CA_FILE)),
        ),
    }
}

/// --key-file, or its default.
pub(crate) fn key_file(cli: &Cli) -> Result<FileArg, String> {
    match &cli.key_file {
        Some(p) => Ok(FileArg::given(p.clone(), "--key-file or TORNGAT_KEY_FILE")),
        None => config_file("admin.pem").map(FileArg::default),
    }
}

/// Makes the directory of `file` (0700) if it is missing.
pub(crate) fn make_folder_of(file: &FileArg) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    let folder = file.path().parent().filter(|d| !d.as_os_str().is_empty());
    let Some(folder) = folder else {
        return Ok(());
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
        .map_err(|e| format!("cannot make the folder of {file}: {e}"))
}

/// Writes `data` to the new file `path` (refused if it exists), only its owner may read it, its
/// directory made first (0700) if missing. A power loss after it does not take the file,
/// where the file system can sync a folder and this user may read it.
pub(crate) fn write_new_private(file: &FileArg, data: &[u8]) -> Result<(), String> {
    use std::io::ErrorKind::{InvalidInput, PermissionDenied, Unsupported};
    use std::os::unix::fs::OpenOptionsExt;
    let path = file.path();
    let fail = |e: std::io::Error| format!("cannot write {file}: {e}");
    let here = |d: &Path| d.as_os_str().is_empty();
    let folder = path.parent().filter(|d| !here(d)).unwrap_or(Path::new("."));
    // The folders to make are entries of the ones above them.
    let missing = folder.ancestors().take_while(|d| !d.exists()).count();
    make_folder_of(file)?;
    let sync_folders = || {
        folder.ancestors().take(missing + 1).try_for_each(|d| {
            let d = if here(d) { Path::new(".") } else { d };
            match std::fs::File::open(d).and_then(|d| d.sync_all()) {
                // Some network file systems, and a folder that one may only write to.
                Err(e) if matches!(e.kind(), InvalidInput | Unsupported | PermissionDenied) => {
                    Ok(())
                }
                synced => synced,
            }
        })
    };
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(fail)?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| sync_folders())
        .map_err(|e| {
            let _ = std::fs::remove_file(path);
            fail(e)
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::n;
    use serde_json::json;

    /// A folder that one may write to and not read cannot be synced: the file is written.
    #[test]
    fn a_file_is_written_to_a_folder_that_cannot_be_synced() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("drop");
        std::fs::create_dir(&folder).unwrap();
        let mode =
            |m| std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o300);
        // Root reads any folder: nothing to test.
        if std::fs::File::open(&folder).is_ok() {
            return;
        }
        let file = FileArg::given(folder.join("k.pem"), "--out");
        let written = write_new_private(&file, b"text");
        mode(0o700);
        assert_eq!(written, Ok(()));
        assert_eq!(std::fs::read(file.path()).unwrap(), b"text");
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
    fn a_change_of_what_was_read_has_its_etag() {
        let obj = json!({"metadata": {"etag": "7"}, "spec": {"vcpus": 2, "memory_mib": 64}});
        let change = json!({"spec": {"vcpus": 4}});
        assert_eq!(
            with_etag(&obj, change.clone()).unwrap(),
            json!({"etag": "7", "spec": {"vcpus": 4}})
        );
        for none in [json!({"spec": {}}), json!({"metadata": {"etag": null}})] {
            assert!(with_etag(&none, change.clone()).is_err());
        }
    }

    #[test]
    fn image_and_network_paths() {
        assert_eq!(
            IMAGE.item_path(Some("a/b"), &n("d")).unwrap(),
            "/v1/orgs/a/projects/b/images/d"
        );
        assert!(IMAGE.collection_path(None).is_err());
        assert_eq!(
            PLATFORM_IMAGE.collection_path(None).unwrap(),
            "/v1/platform/images"
        );
        assert_eq!(
            HOST_NETWORK.item_path(None, &n("h")).unwrap(),
            "/v1/platform/hostNetworks/h"
        );
        assert_eq!(
            PROVIDER_NETWORK.collection_path(None).unwrap(),
            "/v1/platform/providerNetworks"
        );
        assert_eq!(
            NETWORK.collection_path(Some("a/b")).unwrap(),
            "/v1/orgs/a/projects/b/networks"
        );
        assert!(NETWORK.collection_path(None).is_err());
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
        assert_eq!(encode("abc-1._~"), "abc-1._~");
    }
}
