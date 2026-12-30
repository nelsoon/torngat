//! The file that an administrator hands to people so that they can sign in (`torngat provider
//! login-file`, `torngat login --file`): where the API is, the cluster CA's fingerprint, the
//! organization and its identity provider. It holds no secret.
//!
//! To who reads it, it is somebody else's word: a forged one could send the sign-in to another
//! cluster or provider. So the person sees what it names and says yes before anything is contacted,
//! unless they signed in with the same before, or repeat the fingerprint, the issuer and the
//! organization themselves. The organization counts as much as the others: another customer of the
//! same cluster can record this person's provider and client in an organization of their own.
//! The cluster's CA certificate goes into the session alone; the file that `torngat ca download` keeps for
//! the whole computer is neither read nor written.

use std::io::{IsTerminal as _, Read as _};
use std::path::Path;

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_pki::CaHash;

use crate::Cli;
use crate::admin::parse_fingerprint;
use crate::common::{ca_file, config_file};
use crate::http::{ClusterCa, address, fetch_ca};
use crate::issuer::https;
use crate::login::{LoginArgs, RedirectHost, refuse_the_platform_s};
use crate::output::{FileArg, sanitize};
use crate::session::{Place, Session};

const VERSION: u32 = 1;
/// Largest file.
const MAX_FILE: u64 = 64 << 10;
/// The longest text in it, and the most values in a list: what is shown fits a screen.
const MAX_TEXT: usize = 255;
const MAX_LIST: usize = 16;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginFile {
    version: u32,
    /// The API's addresses.
    pub apis: Vec<String>,
    pub ca_fingerprint: String,
    pub organization: Name,
    pub issuer: String,
    pub client_id: String,
    /// Besides `openid`.
    pub scopes: Vec<String>,
    pub redirect_host: RedirectHost,
    /// Empty: any free one.
    pub redirect_ports: Vec<u16>,
}

impl LoginFile {
    /// For the API at `apis`, of `cluster`.
    pub fn new(
        (apis, cluster): (Vec<String>, &CaHash),
        organization: Name,
        (issuer, client_id, scopes): (String, String, Vec<String>),
        (redirect_host, redirect_ports): (RedirectHost, Vec<u16>),
    ) -> Result<Self, String> {
        let mut file = Self {
            version: VERSION,
            apis,
            ca_fingerprint: cluster.to_string(),
            organization,
            issuer,
            client_id,
            scopes,
            redirect_host,
            redirect_ports,
        };
        let checked = file.check();
        checked.map_err(|what| format!("{what} cannot be in a login file"))?;
        Ok(file)
    }

    /// Reads `file`. An error shows nothing of it.
    fn read(file: &FileArg) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Format {
            version: u32,
        }
        let failed = |e| format!("cannot read {file}: {e}");
        let open = std::fs::File::open(file.path()).map_err(failed)?;
        let mut bytes = Vec::new();
        open.take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(format!("{file} is too large for a login file"));
        }
        let bad = |_| format!("{file}: not a login file of `torngat provider login-file`");
        let Format { version } = serde_json::from_slice(&bytes).map_err(bad)?;
        if version != VERSION {
            return Err(format!(
                "{file}: a login file of format {version}, and this torngat reads {VERSION}"
            ));
        }
        let mut read: Self = serde_json::from_slice(&bytes).map_err(bad)?;
        let checked = read.check();
        checked.map_err(|what| format!("{file}: {what} cannot be used"))?;
        Ok(read)
    }

    /// Names what cannot be used, and writes the API's addresses in their one way. Each text is of
    /// visible ASCII without a space, so that none can look like another line or hide its end.
    fn check(&mut self) -> Result<(), &'static str> {
        let text =
            |t: &str| (1..=MAX_TEXT).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic());
        let few = |many: usize| many <= MAX_LIST;
        let apis = self.apis.iter().filter(|a| text(a));
        let apis: Vec<_> = apis.filter_map(|a| address(a).ok()).collect();
        let all = apis.len() == self.apis.len();
        self.apis = apis;
        for (good, what) in [
            (
                all && few(self.apis.len()) && !self.apis.is_empty(),
                "an address of the API",
            ),
            (
                parse_fingerprint(&self.ca_fingerprint).is_some(),
                "the fingerprint of the cluster's CA",
            ),
            (
                text(&self.issuer) && https(&self.issuer).is_ok(),
                "the issuer",
            ),
            (text(&self.client_id), "the client id"),
            (
                few(self.scopes.len()) && self.scopes.iter().all(|s| text(s)),
                "a scope",
            ),
            (
                few(self.redirect_ports.len()) && self.redirect_ports.iter().all(|p| *p >= 1024),
                "a redirect port",
            ),
        ] {
            if !good {
                return Err(what);
            }
        }
        Ok(())
    }

    /// Refuses an option that says something else than the file.
    fn agrees_with(&self, cli: &Cli, a: &LoginArgs) -> Result<(), String> {
        let same =
            |given: &Option<String>, named: &str| given.as_deref().is_none_or(|g| g == named);
        let apis = cli.api.iter().map(|a| address(a));
        let apis = apis.collect::<Result<Vec<_>, _>>()?;
        if cli.api_given && apis != self.apis {
            return Err(
                "the API's address given is not what the login file says: nothing was contacted. \
                 Leave --api out, and unset TORNGAT_API if it is set"
                    .into(),
            );
        }
        for (option, same) in [
            (
                "--organization",
                a.organization
                    .as_ref()
                    .is_none_or(|o| *o == self.organization),
            ),
            ("--issuer", same(&a.issuer, &self.issuer)),
            ("--client-id", same(&a.client_id, &self.client_id)),
            (
                "--ca-fingerprint",
                same(&a.ca_fingerprint, &self.ca_fingerprint),
            ),
        ] {
            if !same {
                return Err(format!(
                    "{option} is not what the login file says: nothing was contacted"
                ));
            }
        }
        Ok(())
    }

    fn show(&self) {
        eprintln!(
            "The login file signs you in with:\n  \
             API address     {}\n  \
             cluster CA      {}\n  \
             organization    {}\n  \
             issuer          {}\n  \
             client id       {}",
            self.apis.join(", "),
            self.ca_fingerprint,
            self.organization,
            self.issuer,
            self.client_id
        );
    }
}

/// The login file `path`, after the person agreed to what it names; its cluster's CA; and the
/// cluster of the session kept, if it is another one and they agreed to replace that session.
pub(crate) async fn confirmed(
    cli: &Cli,
    a: &LoginArgs,
    path: &Path,
) -> Result<(LoginFile, ClusterCa, Option<String>), String> {
    let from = FileArg::given(path.to_owned(), "--file");
    let file = LoginFile::read(&from)?;
    file.agrees_with(cli, a)?;
    refuse_the_platform_s(&file.organization)?;
    file.show();

    let want = parse_fingerprint(&file.ca_fingerprint).ok_or("the login file cannot be used")?;
    let given = match &cli.ca_file {
        Some(_) => Some(ClusterCa::read(&ca_file(cli))?),
        None => None,
    };
    if given.as_ref().is_some_and(|ca| *ca.cluster() != want) {
        return Err(
            "the CA certificate given is not the one that the login file names: nothing was \
             contacted. Leave --ca-file out, and unset TORNGAT_CA_FILE if it is set"
                .into(),
        );
    }

    let name = cli.session.as_ref().unwrap_or(&file.organization);
    let kept = Place::new(config_file("sessions")?, name.clone()).kept_for(&file);
    let kept = kept.map_err(|e| format!("{e}. Nothing was contacted"))?;
    let known = kept.as_ref().is_some_and(|s| s.was_made_with(&file));
    let repeated = a.ca_fingerprint.is_some() && a.issuer.is_some() && a.organization.is_some();
    let replaced = if known || repeated {
        None
    } else {
        let replaced = kept.filter(|s| s.cluster != file.ca_fingerprint);
        ask(name, &file, replaced.as_ref())?;
        replaced.map(|s| s.cluster)
    };
    let ca = match given {
        Some(ca) => ca,
        None => {
            let ca = fetch_ca(&file.apis, &want).await?;
            ClusterCa::of(torngat_pki::cert_pem(&ca).as_bytes(), from)?
        }
    };
    Ok((file, ca, replaced))
}

/// The person's yes to `file`, at a terminal; also to put it in the place of the session `name`,
/// `replaced`, of another cluster.
fn ask(name: &Name, file: &LoginFile, replaced: Option<&Session>) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(
            "nobody can be asked without a terminal: repeat what your operator told you with \
             --ca-fingerprint, --issuer and --organization. Nothing was contacted"
                .into(),
        );
    }
    if let Some(old) = replaced {
        let mut text = format!(
            "This sign-in takes the place of the session {name}, whose cluster CA is another one:\n  \
             {}\n",
            old.cluster
        );
        if old.apis != file.apis {
            text += &format!("and whose API address is:\n  {}\n", old.apis.join(", "));
        }
        text += "That is right if your operator told you of a new CA certificate. If only the \
                 message with this file told you, stop and ask your operator. If these are two \
                 clusters, stop, and give this one another name with --session.\n";
        eprint!("{}", sanitize(text.as_bytes()));
    }
    eprint!(
        "A forged file would hand your sign-in to somebody else. Before you go on:\n\
         - compare the cluster CA with the one your operator gave you another way: on paper, by \
         phone, on a page you know. Not in the message that this file came with;\n\
         - the organization must be your own: with another one, you would work in somebody else's;\n\
         - the issuer must be the address where you always sign in.\n\
         Type yes to go on: "
    );
    let mut answer = String::new();
    let read = std::io::stdin().read_line(&mut answer);
    read.map_err(|e| format!("cannot read the answer: {e}"))?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err("not confirmed: nothing was contacted".into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// The format, pinned, and what no login file may hold.
    #[test]
    fn a_login_file_is_read_whole_or_refused() {
        let good = json!({
            "version": 1, "apis": ["https://192.0.2.1:8443", "https://api.example:443"],
            "ca_fingerprint": format!("sha256:{}", "0a".repeat(32)), "organization": "acme",
            "issuer": "https://idp.example/realms/acme", "client_id": "torngat",
            "scopes": ["profile"], "redirect_host": "localhost", "redirect_ports": [8250],
        });
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("login.json");
        let read = |file: &Value| {
            std::fs::write(&path, file.to_string()).unwrap();
            LoginFile::read(&FileArg::given(path.clone(), "--file"))
        };
        assert_eq!(serde_json::to_value(read(&good).unwrap()).unwrap(), good);
        for (size, fits) in [(MAX_FILE, true), (MAX_FILE + 1, false)] {
            let size = usize::try_from(size).unwrap();
            let mut text = good.to_string().into_bytes();
            text.resize(size, b' ');
            std::fs::write(&path, text).unwrap();
            let read = LoginFile::read(&FileArg::given(path.clone(), "--file"));
            assert_eq!(read.is_ok(), fits, "{size}");
            assert!(fits || read.unwrap_err().contains("too large"));
        }
        let api = "an address of the API";
        for (field, value, why) in [
            ("version", json!(2), "format 2"),
            ("later", json!(1), "not a login file"),
            ("apis", json!([]), api),
            ("apis", json!(["http://a.example"]), api),
            (
                "apis",
                json!(["https://a.example", "https://b.example/x"]),
                api,
            ),
            ("apis", json!(vec!["https://a.example"; 17]), api),
            ("ca_fingerprint", json!("sha256:0a"), "the fingerprint"),
            ("organization", json!("a\nb"), "not a login file"),
            ("issuer", json!("http://idp.example"), "the issuer"),
            (
                "issuer",
                json!("https://idp.example@b.example"),
                "the issuer",
            ),
            (
                "issuer",
                json!(format!("https://idp.example/{}", "a".repeat(255))),
                "the issuer",
            ),
            (
                "client_id",
                json!("a\n  issuer          b"),
                "the client id",
            ),
            ("client_id", json!("a\u{202e}b"), "the client id"),
            ("client_id", json!(""), "the client id"),
            ("scopes", json!(["a b"]), "a scope"),
            ("redirect_host", json!("b.example"), "not a login file"),
            ("redirect_ports", json!([80]), "a redirect port"),
        ] {
            let mut file = good.clone();
            file[field] = value;
            let refused = read(&file).unwrap_err();
            assert!(refused.contains(why), "{field}: {refused}");
            assert!(!refused.contains(".example"), "{refused}");
        }
    }
}
