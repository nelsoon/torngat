//! `torngat provider`: the identity providers of an organization, or of the platform.

use std::cell::Cell;
use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use torngat_api::identity::SetWebClientSecret;
use zeroize::Zeroizing;

use crate::Cli;
use crate::access::warn_of_few;
use crate::common::{
    answer, org_and_project, parse, parse_name, patch_read, print_json, show_list,
};
use crate::http::{ApiError, Client};
use crate::input::{holds_private_key, path_arg};
use crate::login::RedirectHost;
use crate::login_file::LoginFile;
use crate::output;

/// `ORG/PROVIDER`.
#[derive(Debug, Clone)]
pub(crate) struct ProviderName {
    org: Name,
    provider: Name,
}

fn parse_provider(s: &str) -> Result<ProviderName, &'static str> {
    // Two names, as ORG/PROJECT is.
    let (org, provider) = org_and_project(s).ok_or("ORG/PROVIDER, with valid names")?;
    Ok(ProviderName { org, provider })
}

/// Which provider: an organization's, or the platform's.
#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/PROVIDER
    #[arg(value_parser = parse_provider, required_unless_present = "platform")]
    name: Option<ProviderName>,
    /// The platform's provider of this name, not an organization's: for operators
    #[arg(long, value_name = "PROVIDER", value_parser = parse_name, conflicts_with = "name")]
    platform: Option<Name>,
}

impl One {
    /// The path of the providers it is among, and its name there.
    fn place(&self) -> Result<(String, &Name), String> {
        match (&self.name, &self.platform) {
            (_, Some(provider)) => Ok((PLATFORM.into(), provider)),
            (Some(p), None) => Ok((collection(&p.org), &p.provider)),
            // The command line refuses it.
            (None, None) => Err("give ORG/PROVIDER or --platform PROVIDER".into()),
        }
    }

    fn path(&self) -> Result<String, String> {
        let (among, provider) = self.place()?;
        Ok(format!("{among}/{provider}"))
    }

    /// As a message calls it.
    fn said(&self) -> String {
        match (&self.name, &self.platform) {
            (Some(ProviderName { org, provider }), _) => format!("{org}/{provider}"),
            (None, Some(provider)) => format!("the platform's {provider}"),
            (None, None) => String::new(),
        }
    }
}

/// Asks for the custom method `name` of the provider at `path`.
async fn action(c: &Client, path: &str, name: &str, body: &Value) -> Result<Vec<u8>, ApiError> {
    let body = body.to_string().into_bytes();
    c.request("POST", &format!("{path}:{name}"), Some(body))
        .await
}

/// An RFC 3339 time. Refused here: the API does not say what of a body it cannot read.
fn parse_time(s: &str) -> Result<String, &'static str> {
    let read = OffsetDateTime::parse(s, &Rfc3339);
    read.map(|_| s.into())
        .map_err(|_| "not a time as 2026-12-22T10:00:00Z")
}

/// The longest etag taken. The API's have 34 characters; a line of a private key has 64, and what is
/// taken here goes into an address.
const MAX_ETAG: usize = 48;

/// An etag, with or without its quotes: without them.
fn parse_etag(s: &str) -> Result<String, &'static str> {
    let token = s.trim_matches('"');
    let of_token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    if token.is_empty() || token.len() > MAX_ETAG || !token.bytes().all(of_token) {
        return Err("not an etag");
    }
    Ok(token.into())
}

/// The platform's providers.
const PLATFORM: &str = "/v1/platform/identityProviders";

pub(crate) fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/identityProviders")
}

/// What can change. The API checks the values.
#[derive(Args, Debug)]
pub(crate) struct Settings {
    /// A client id accepted, made at the provider for signing in to Torngat and used for nothing
    /// else. Several (at most 4): the option again
    #[arg(long = "client-id")]
    client_ids: Vec<String>,
    /// The client id that the web interface signs people in with, registered at the provider without a
    /// secret, or with one that is given by `torngat provider web-secret set`. It is accepted beside those of --client-id. Without it nobody signs in in a browser with
    /// this provider
    #[arg(long, value_name = "ID")]
    web_client_id: Option<String>,
    /// A signature algorithm accepted. Several: the option again. A new provider accepts ES256 when
    /// none is given
    #[arg(long = "algorithm", value_parser = ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])]
    algorithms: Vec<String>,
    /// The claim of a token that lists the person's groups ("groups" when none is given); empty: no
    /// groups are read
    #[arg(long)]
    groups_claim: Option<String>,
    /// Whether the provider names groups by a name that another group can have later, not by an id
    #[arg(long, value_name = "BOOL")]
    groups_are_names: Option<bool>,
    /// A file with one certificate (PEM), the only authority trusted when the provider's keys are
    /// fetched. A change throws away the keys held
    #[arg(long, value_parser = path_arg())]
    provider_ca: Option<PathBuf>,
    /// The longest time after its issue that a token is accepted, in seconds: 300 to 86400 (3600
    /// when none is given)
    #[arg(long, value_name = "SECONDS")]
    max_token_age: Option<u32>,
    /// Another scope that clients ask for besides `openid`. Several (at most 8): the option again
    #[arg(long = "scope")]
    scopes: Vec<String>,
}

impl Settings {
    /// The fields of the spec that were given.
    fn fields(&self) -> Result<Vec<(&'static str, Value)>, String> {
        let ca = self.provider_ca.as_deref();
        let ca = ca.map(|f| read_ca(f, "--provider-ca")).transpose()?;
        let list = |l: &Vec<String>| (!l.is_empty()).then(|| json!(l));
        let fields = [
            ("audiences", list(&self.client_ids)),
            (
                "web_client_id",
                self.web_client_id.as_ref().map(|c| json!(c)),
            ),
            ("algorithms", list(&self.algorithms)),
            ("groups_claim", self.groups_claim.as_ref().map(|c| json!(c))),
            ("groups_are_names", self.groups_are_names.map(Value::from)),
            ("ca", ca.map(Value::from)),
            ("max_token_age_seconds", self.max_token_age.map(Value::from)),
            ("scopes", list(&self.scopes)),
        ];
        let given = fields.into_iter().filter_map(|(k, v)| Some((k, v?)));
        Ok(given.collect())
    }

    /// Puts the client of the web interface, if one is given, among the client ids of `spec`, or of
    /// `stored` where `spec` gives none.
    fn accept_web_client(&self, spec: &mut Value, stored: &Value) {
        let Some(id) = &self.web_client_id else {
            return;
        };
        let all = spec.get("audiences").or(stored.get("audiences"));
        let mut all = all.and_then(Value::as_array).cloned().unwrap_or_default();
        if !all.contains(&json!(id)) {
            all.push(json!(id));
        }
        spec["audiences"] = json!(all);
    }

    /// The spec of a new provider with these.
    fn of_new(&self, issuer: &str, subject_claim: Option<&str>) -> Result<Value, String> {
        let mut spec = json!({"issuer": issuer});
        if let Some(claim) = subject_claim {
            spec["subject_claim"] = json!(claim);
        }
        for (field, value) in self.fields()? {
            spec[field] = value;
        }
        self.accept_web_client(&mut spec, &Value::Null);
        if spec.get("audiences").is_none() {
            return Err("give --client-id".into());
        }
        if is_one_for_each_client(&spec) {
            eprintln!("{ONE_FOR_EACH_CLIENT}");
        }
        if subject_claim == Some("oid") && !self.scopes.iter().any(|s| s == "profile") {
            eprintln!(
                "note: Microsoft Entra ID puts `oid` in a token only for the scope `profile`, and \
                 without it nobody signs in: add --scope profile (also with `torngat provider update`)"
            );
        }
        Ok(spec)
    }
}

const ONE_FOR_EACH_CLIENT: &str = "note: in `sub` Microsoft Entra ID names a person differently to \
    each client id: who signs in with two of them is two persons here, and the roles and deny rules \
    of one do not count for the other. With --subject-claim oid they are one. It can only be given when a \
    provider is recorded: to change it, delete the provider and record it again under another name";

/// Whether the provider of `spec` names a person by something that is another for each client.
fn is_one_for_each_client(spec: &Value) -> bool {
    let issuer = spec["issuer"].as_str().unwrap_or_default();
    let host = issuer.strip_prefix("https://").unwrap_or_default();
    let host = host.split('/').next().unwrap_or_default();
    let of_microsoft = host == "sts.windows.net"
        || [
            ".microsoftonline.com",
            ".microsoftonline.us",
            ".microsoftonline.cn",
        ]
        .iter()
        .any(|domain| host.ends_with(domain));
    of_microsoft && spec["subject_claim"].as_str() != Some("oid")
}

/// A provider to record.
#[derive(Args, Debug)]
pub(crate) struct NewProvider {
    /// The provider's address as its tokens give it in `iss`, to the byte: https, port 443
    #[arg(long)]
    issuer: String,
    /// The claim that names a person: oid for Microsoft Entra ID, else sub, as when none is
    /// given. It never changes
    #[arg(long, value_parser = ["sub", "oid"])]
    subject_claim: Option<String>,
    #[command(flatten)]
    settings: Settings,
}

impl NewProvider {
    pub(crate) fn spec(&self) -> Result<Value, String> {
        let claim = self.subject_claim.as_deref();
        self.settings.of_new(&self.issuer, claim)
    }
}

/// A provider to record if it is not there.
#[derive(Args, Debug)]
pub(crate) struct MayBeNew {
    /// To record the provider: its address, as for `torngat provider create`
    #[arg(long)]
    issuer: Option<String>,
    /// The claim that names a person: oid for Microsoft Entra ID, else sub, as when none is given
    #[arg(long, value_parser = ["sub", "oid"], requires = "issuer")]
    subject_claim: Option<String>,
    #[command(flatten)]
    settings: Settings,
}

impl MayBeNew {
    pub(crate) fn spec(&self) -> Result<Option<Value>, String> {
        if let Some(issuer) = &self.issuer {
            let claim = self.subject_claim.as_deref();
            return self.settings.of_new(issuer, claim).map(Some);
        }
        if self.settings.fields()?.is_empty() {
            Ok(None)
        } else {
            Err("what a new provider is like was given without its --issuer".into())
        }
    }
}

/// The certificate in `file`, given to `option`. One with a private key is not sent, and not shown.
pub(crate) fn read_ca(file: &Path, option: &str) -> Result<String, String> {
    let text = std::fs::read(file)
        .map(zeroize::Zeroizing::new)
        .map_err(|e| format!("cannot read the file given to {option}: {e}"))?;
    if holds_private_key(&text) {
        return Err(format!(
            "the file given to {option} holds a private key: it is not shown, and nothing was \
             sent. Give the certificate alone"
        ));
    }
    let text = std::str::from_utf8(&text);
    text.map(str::to_owned)
        .map_err(|_| format!("the file given to {option} is not text (PEM)"))
}

#[derive(Subcommand, Debug)]
pub(crate) enum ProviderCmd {
    /// The identity providers of an organization, or of the platform
    List {
        #[arg(long, value_parser = parse_name, required_unless_present = "platform")]
        org: Option<Name>,
        /// The platform's, not an organization's: for operators
        #[arg(long, conflicts_with = "org")]
        platform: bool,
    },
    #[command(visible_alias = "show")]
    Get(One),
    /// Record a provider for an organization, or for the platform: at most 4 each, and one a minute.
    /// Its name and its issuer never change
    Create {
        #[command(flatten)]
        one: One,
        #[command(flatten)]
        provider: NewProvider,
    },
    /// Change a provider: what is given replaces what is there
    Update {
        #[command(flatten)]
        one: One,
        #[command(flatten)]
        settings: Settings,
        /// Trust the system's certificate authorities again. Throws away the keys held
        #[arg(long, conflicts_with = "provider_ca")]
        no_provider_ca: bool,
        /// Let nobody sign in in a browser with this provider. The client id stays among those accepted
        #[arg(long, conflicts_with = "web_client_id")]
        no_web_client_id: bool,
        /// Refuse every token issued before this time (RFC 3339), so that everybody signs in
        /// again. Give a time 60 seconds ahead: the provider's clock can be a minute ahead of yours
        #[arg(long, value_name = "TIME", value_parser = parse_time)]
        tokens_not_before: Option<String>,
        /// Ask for no other scope than `openid` again
        #[arg(long, conflicts_with = "scopes")]
        no_scopes: bool,
        /// Throw away the provider's keys held and fetch them again, once a minute at most
        #[arg(long)]
        new_keys: bool,
    },
    /// Write, on standard output, the file that people sign in with (`torngat login --file`): the
    /// API's addresses (those given to --api: give the ones that people reach), the cluster CA's
    /// fingerprint, the organization and the provider. It holds no secret
    LoginFile {
        /// ORG/PROVIDER: the platform's own have no login file, as nobody signs in to it yet
        #[arg(value_parser = parse_provider)]
        name: ProviderName,
        /// The client id to sign in with, when the provider has several
        #[arg(long)]
        client_id: Option<String>,
        /// The name of a person's machine in the redirect address registered at the provider
        #[arg(long, value_enum, default_value = "127.0.0.1")]
        redirect_host: RedirectHost,
        /// The port of the redirect address, for a provider that wants it registered; again for more
        #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
        redirect_port: Vec<u16>,
    },
    /// Refuse every token of a provider from now on, whatever its age: the emergency stop, for a
    /// provider whose signing key is stolen
    Disable {
        #[command(flatten)]
        one: One,
        /// Disable it even if you signed in with it: that locks you out
        #[arg(long)]
        acknowledge_lock_out: bool,
    },
    /// Accept the tokens of a disabled provider again, with keys fetched again: a minute after the
    /// last change of its keys at the earliest
    Enable(One),
    /// The secret of the client that --web-client-id names, for a provider that signs nobody in in a
    /// browser without it
    #[command(subcommand)]
    WebSecret(WebSecretCmd),
    /// Delete a provider that is disabled and whose users and groups have no role any more (`torngat
    /// access list`). Its name cannot be used again there
    Delete {
        #[command(flatten)]
        one: One,
        /// Delete it only as this etag names it. Needed for a provider whose record cannot be read:
        /// the refusal of a delete without one gives it
        #[arg(long, value_parser = parse_etag)]
        etag: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum WebSecretCmd {
    /// Give it, on standard input or in a file, never as an argument: 1 to 255 printable ASCII
    /// characters, spaces among them, on one line. It takes the place of the one given before. After a
    /// change of the provider's certificate authority or of its --web-client-id it is given again
    Set {
        /// ORG/PROVIDER
        #[arg(value_parser = parse_provider)]
        name: ProviderName,
        /// A file with the secret, in place of standard input
        #[arg(long, value_parser = path_arg())]
        secret_file: Option<PathBuf>,
        /// Only if the provider is still as this etag names it: nobody changed since where the secret
        /// is sent
        #[arg(long, value_parser = parse_etag)]
        etag: Option<String>,
    },
    /// Take it away
    Remove {
        /// ORG/PROVIDER
        #[arg(value_parser = parse_provider)]
        name: ProviderName,
    },
}

/// The secret in `file`, or on standard input, without the end of its line: what the API takes for one.
/// An error never shows it.
fn web_secret_in(file: Option<&Path>) -> Result<Zeroizing<String>, String> {
    // Room for all that is read, so that its growth leaves no copy behind: a secret, the end of its
    // line, and one byte that is too many.
    let most = SetWebClientSecret::MAX_LEN + 3;
    let mut text = Zeroizing::new(String::with_capacity(most));
    let (from, read) = if let Some(file) = file {
        let read =
            std::fs::File::open(file).and_then(|f| f.take(most as u64).read_to_string(&mut text));
        ("the file given to --secret-file", read)
    } else {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Err(
                "give the secret on standard input from a file or a program, or with --secret-file: \
                 typed here it would be shown"
                    .into(),
            );
        }
        let read = stdin.lock().take(most as u64).read_to_string(&mut text);
        ("standard input", read)
    };
    let bad = || {
        format!(
            "{from} does not hold a client secret alone, on one line: {}",
            SetWebClientSecret::WHAT
        )
    };
    match read {
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Err(bad()),
        Err(e) => return Err(format!("{from} cannot be read: {e}")),
        Ok(_) => {}
    }
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let secret = line.strip_suffix('\r').unwrap_or(line);
    if !SetWebClientSecret::takes(secret) {
        return Err(bad());
    }
    Ok(Zeroizing::new(secret.to_owned()))
}

/// `torngat provider web-secret`.
async fn web_secret(c: &Client, cmd: &WebSecretCmd) -> Result<(), String> {
    let (ProviderName { org, provider }, method, body) = match cmd {
        WebSecretCmd::Set {
            name,
            secret_file,
            etag,
        } => {
            let secret = web_secret_in(secret_file.as_deref())?;
            let mut body = json!({"client_secret": secret.as_str()});
            if let Some(etag) = etag {
                body["etag"] = json!(format!("\"{etag}\""));
            }
            (name, "setWebClientSecret", body)
        }
        WebSecretCmd::Remove { name } => (name, "removeWebClientSecret", json!({})),
    };
    let path = format!("{}/{provider}", collection(org));
    answer(&action(c, &path, method, &body).await?);
    Ok(())
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &ProviderCmd) -> Result<(), String> {
    match cmd {
        ProviderCmd::List { org, platform: _ } => {
            // Without one the command line asks for the other.
            let among = org.as_ref().map_or_else(|| PLATFORM.into(), collection);
            show_list(c, cli, &among, &output::IDENTITY_PROVIDERS).await
        }
        ProviderCmd::Get(one) => {
            print_json(&parse(&c.request("GET", &one.path()?, None).await?)?);
            Ok(())
        }
        ProviderCmd::Create { one, provider: new } => {
            let body = json!({"spec": new.spec()?}).to_string().into_bytes();
            let (among, provider) = one.place()?;
            let path = format!("{among}?identity_provider_id={provider}");
            answer(&c.request("POST", &path, Some(body)).await?);
            Ok(())
        }
        ProviderCmd::Update {
            one,
            settings,
            no_provider_ca,
            no_scopes,
            no_web_client_id,
            tokens_not_before,
            new_keys,
        } => {
            let mut fields = settings.fields()?;
            if *no_provider_ca {
                fields.push(("ca", Value::Null));
            }
            if *no_scopes {
                fields.push(("scopes", json!([])));
            }
            if *no_web_client_id {
                fields.push(("web_client_id", Value::Null));
            }
            if let Some(time) = tokens_not_before {
                fields.push(("tokens_not_before", json!(time)));
            }
            if fields.is_empty() && !new_keys {
                return Err("nothing to change: give at least one option".into());
            }
            let given: serde_json::Map<_, _> =
                fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
            // Of the last try: the one made.
            let (taken_back, two) = (Cell::new(false), Cell::new(false));
            patch_read(c, &one.path()?, |read| {
                let stored = &read["spec"];
                let time = stored["tokens_not_before"].as_str();
                taken_back.set(is_earlier(tokens_not_before.as_deref(), time));
                let mut spec = given.clone();
                if *new_keys {
                    let now = stored["keys_generation"].as_u64().unwrap_or(0);
                    spec.insert("keys_generation".into(), json!(now.wrapping_add(1)));
                }
                let mut spec = Value::Object(spec);
                settings.accept_web_client(&mut spec, stored);
                let several = spec["audiences"]
                    .as_array()
                    .is_some_and(|all| all.len() > 1);
                let web = settings.web_client_id.is_some();
                two.set(web && several && is_one_for_each_client(stored));
                json!({"spec": spec})
            })
            .await?;
            if two.get() {
                eprintln!("{ONE_FOR_EACH_CLIENT}");
            }
            if taken_back.get() {
                eprintln!(
                    "note: this takes a sign-out back: --tokens-not-before is earlier than the \
                     time it replaces, and tokens issued between the two can be accepted again"
                );
            }
            Ok(())
        }
        ProviderCmd::Disable {
            one,
            acknowledge_lock_out,
        } => disable(c, one, *acknowledge_lock_out).await,
        ProviderCmd::LoginFile {
            name: ProviderName { org, provider },
            client_id,
            redirect_host,
            redirect_port,
        } => {
            let path = format!("{}/{provider}", collection(org));
            let read = parse(&c.request("GET", &path, None).await?)?;
            let redirect = (*redirect_host, redirect_port.clone());
            login_file(c, org, client_id.as_deref(), redirect, &read["spec"])
        }
        ProviderCmd::Enable(one) => enable(c, one).await,
        ProviderCmd::WebSecret(cmd) => web_secret(c, cmd).await,
        ProviderCmd::Delete { one, etag } => {
            let named = etag.as_ref().map(|e| format!("?etag=%22{e}%22"));
            let path = one.path()? + &named.unwrap_or_default();
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
    }
}

/// Prints the login file of the provider of `org` whose `spec` was read.
fn login_file(
    c: &Client,
    org: &Name,
    client_id: Option<&str>,
    redirect: (RedirectHost, Vec<u16>),
    spec: &Value,
) -> Result<(), String> {
    let texts = |field: &str| -> Vec<String> {
        let list = spec[field].as_array().into_iter().flatten();
        list.filter_map(|t| t.as_str().map(str::to_owned)).collect()
    };
    let clients = texts("audiences");
    let of_the_web = |id: &&String| spec["web_client_id"].as_str() == Some(id);
    let others: Vec<_> = clients.iter().filter(|id| !of_the_web(id)).collect();
    let client = match (client_id, &clients[..]) {
        (None, [one]) => one.clone(),
        (None, _) if let [one] = others[..] => {
            eprintln!(
                "note: the client id in the file is {one}, not the web interface's. If people sign in \
                 with that one on their machines too, give --client-id"
            );
            one.clone()
        }
        (None, _) => return Err("the provider has several client ids: give --client-id".into()),
        (Some(id), all) if all.iter().any(|a| a == id) => id.to_owned(),
        (Some(_), _) => return Err("--client-id is none of the provider's client ids".into()),
    };
    let issuer = spec["issuer"].as_str().unwrap_or_default().to_owned();
    let provider = (issuer, client, texts("scopes"));
    let file = LoginFile::new(
        (c.addresses(), c.ca().cluster()),
        org.clone(),
        provider,
        redirect,
    )?;
    let here = |url: &String| url.starts_with("https://127.") || url.contains("//localhost:");
    if file.apis.iter().any(here) {
        eprintln!(
            "note: the file has an API address of this machine alone: give --api with those that \
             people reach"
        );
    }
    if !spec["ca"].is_null() {
        eprintln!(
            "note: this provider has an authority of its own: people also need its certificate, \
             for --issuer-ca-file"
        );
    }
    eprintln!(
        "note: tell people the cluster CA's fingerprint another way, not with the file: {}",
        file.ca_fingerprint
    );
    print_json(&json!(file));
    Ok(())
}

/// Whether the time `new` is before `old`; no if either is not there or is no time.
fn is_earlier(new: Option<&str>, old: Option<&str>) -> bool {
    let time = |t: Option<&str>| OffsetDateTime::parse(t?, &Rfc3339).ok();
    matches!((time(new), time(old)), (Some(new), Some(old)) if new < old)
}

/// Enables the provider as it was read. Not tried again when it changed meanwhile: the change can
/// be one that must be seen first, as another stop.
async fn enable(c: &Client, one: &One) -> Result<(), String> {
    let path = one.path()?;
    let read = parse(&c.request("GET", &path, None).await?)?;
    let body = json!({"etag": read["metadata"]["etag"]});
    let done = action(c, &path, "enable", &body).await;
    let done = done.map_err(|e| {
        if e.status != 409 {
            return e.text;
        }
        format!(
            "{} was not enabled. It changed: look at it, then run this again ({})",
            one.said(),
            e.text
        )
    })?;
    answer(&done);
    Ok(())
}

/// The emergency stop. Nothing is read first: the API changes `disabled` alone, whatever the
/// provider is by then, and itself tries again when another change is made at the same moment. A
/// failure says whether the provider is stopped.
async fn disable(c: &Client, one: &One, acknowledge_lock_out: bool) -> Result<(), String> {
    let body = json!({"acknowledge_lock_out": acknowledge_lock_out});
    let done = action(c, &one.path()?, "disable", &body).await;
    let done = done.map_err(|e| {
        let stopped = if e.status < 500 && !e.is_unknown() {
            "NOT stopped"
        } else {
            // It may have been made.
            "not known to be stopped: look at it, or run this again"
        };
        format!("{}. {} is {stopped}", e.text, one.said())
    })?;
    answer(&done);
    if let Some(ProviderName { org, .. }) = &one.name {
        warn_of_few(c, org).await;
    }
    Ok(())
}
