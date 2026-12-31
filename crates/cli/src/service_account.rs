//! `torngat service-account`: an organization's identities for programs, and their keys.
//!
//! A key is made on this machine, in a new file, or where it is used; the API gets its fingerprint.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use torngat_api::external::{AllowExternalRequest, ExternalId, NotExternalId, TrustAccountRequest};
use torngat_api::iam::{
    CreateServiceAccountKeyRequest, ServiceAccount, ServiceAccountKey, ServiceAccountSpec,
    UsableFrom,
};
use torngat_api::network::IpRange;
use torngat_pki::admin::AdminFingerprint;

use crate::Cli;
use crate::common::{
    RMW_TRIES, answer, encode, org_and_project, parse, parse_name, print_json, show_list,
    write_new_private,
};
use crate::http::{ApiError, Client, KeyFile};
use crate::input::path_arg;
use crate::members::confirm;
use crate::output::{self, FileArg};
use crate::session::{ImpersonateArgs, impersonate};

/// `ORG/ACCOUNT`.
#[derive(Debug, Clone)]
pub(crate) struct AccountName {
    pub(crate) org: Name,
    pub(crate) account: Name,
}

impl std::fmt::Display for AccountName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.org, self.account)
    }
}

pub(crate) fn parse_account(s: &str) -> Result<AccountName, &'static str> {
    // Two names, as ORG/PROJECT is.
    let (org, account) = org_and_project(s).ok_or("ORG/ACCOUNT, with valid names")?;
    Ok(AccountName { org, account })
}

#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/ACCOUNT
    #[arg(value_parser = parse_account)]
    name: AccountName,
}

pub(crate) fn parse_external_id(s: &str) -> Result<ExternalId, NotExternalId> {
    ExternalId::new(s)
}

fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/serviceAccounts")
}

impl One {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.name.org), self.name.account)
    }

    fn external(&self) -> String {
        format!("{}/externalOrganizations", self.path())
    }

    async fn read(&self, c: &Client) -> Result<ServiceAccount, String> {
        let body = c.request("GET", &self.path(), None).await?;
        serde_json::from_slice(&body).map_err(|_| "the answer is not a service account".into())
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum ServiceAccountCmd {
    /// The service accounts of an organization
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get(One),
    /// Make a service account: an identity for a program. It has no key and no role at first
    Create {
        #[command(flatten)]
        one: One,
        /// None of its keys works until it is enabled
        #[arg(long)]
        disabled: bool,
        /// Its keys, and a service of another organization that acts as it, work only from these
        /// addresses: `203.0.113.0/24`, `2001:db8:12::/48`. Give it once for each range, at most 16 times
        #[arg(long, value_name = "RANGE", value_parser = IpRange::parse)]
        usable_from: Vec<IpRange>,
    },
    /// Set the addresses that the keys of a service account work from, in place of those set before.
    /// From any other they are refused, without a reason. So is a service of another organization that
    /// acts as the account: add its addresses
    UsableFrom {
        #[command(flatten)]
        one: One,
        /// Each `203.0.113.0/24` or `2001:db8:12::/48`, at most 16
        #[arg(
            value_name = "RANGE",
            value_parser = IpRange::parse,
            required_unless_present = "anywhere",
            conflicts_with = "anywhere"
        )]
        ranges: Vec<IpRange>,
        /// From every address again
        #[arg(long)]
        anywhere: bool,
    },
    /// Stop every key of a service account from now on
    Disable(One),
    /// Let the keys of a disabled service account work again
    Enable(One),
    /// Delete a service account, its keys and where it may act in other organizations. One made later under its name is another one, and gets
    /// none of its roles. Asks you to type the account's name
    Delete {
        #[command(flatten)]
        one: One,
        /// Confirm without a terminal: the account's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
    },
    /// The keys of a service account: at most 2, ended ones among them, so that a new one can take
    /// the place of an old one
    #[command(subcommand)]
    Key(KeyCmd),
    /// The other organizations that a service account may act in, each with an external ID for the
    /// administrator there, who then trusts it
    #[command(subcommand)]
    ExternalOrg(ExternalCmd),
    /// Get a session as a service account of another organization, with the key of one of yours
    /// (--key-file): both organizations must have agreed, yours must allow it there, and that account
    /// must trust it
    Impersonate(ImpersonateArgs),
    /// The service accounts of other organizations that may come to act as this one; `get` shows them
    #[command(subcommand)]
    Trust(TrustCmd),
}

/// `ORG/ACCOUNT OTHER/ACCOUNT`.
#[derive(Args, Debug)]
pub(crate) struct Trusted {
    #[command(flatten)]
    one: One,
    /// The other organization's service account, OTHER/ACCOUNT
    #[arg(value_parser = parse_account)]
    trusted: AccountName,
}

impl Trusted {
    fn path(&self) -> String {
        let AccountName { org, account } = &self.trusted;
        format!("{}/trusts/{org}/{account}", self.one.path())
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum TrustCmd {
    /// Trust it. Both organizations must have agreed (`torngat external-org`), and the other one must have
    /// allowed its account into yours. With another external ID than before, that one takes its place
    Add {
        #[command(flatten)]
        of: Trusted,
        /// The external ID that the other organization's administrator gave you, for your organization
        /// alone
        #[arg(long, value_parser = parse_external_id)]
        external_id: ExternalId,
    },
    /// Trust it no longer. Works while ORG is suspended too
    Delete(Trusted),
}

/// `ORG/ACCOUNT OTHER`.
#[derive(Args, Debug)]
pub(crate) struct In {
    #[command(flatten)]
    one: One,
    /// The other organization
    #[arg(value_parser = parse_name)]
    other: Name,
}

impl In {
    fn path(&self) -> String {
        format!("{}/{}", self.one.external(), self.other)
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum ExternalCmd {
    /// Where it may act, with the external ID for each
    List(One),
    #[command(visible_alias = "show")]
    Get(In),
    /// Allow it into OTHER, and print the external ID that the administrator there needs. Allowed
    /// already, it keeps the external ID it has
    Allow(In),
    /// Make a new external ID: the one before is over, and the administrator there needs the new one
    NewExternalId(In),
    /// Take it back. Works while ORG is suspended too
    Delete(In),
}

#[derive(Args, Debug)]
pub(crate) struct NewKey {
    #[command(flatten)]
    one: One,
    /// The key's name, unique among the account's
    #[arg(value_parser = parse_name)]
    key: Name,
    /// Make the key on this machine and write it to this new file, which only you can read (never
    /// over a file there). It is the only copy
    #[arg(
        long,
        value_name = "FILE",
        value_parser = path_arg(),
        required_unless_present = "fingerprint",
        conflicts_with = "fingerprint"
    )]
    out: Option<PathBuf>,
    /// Record a key made elsewhere: `torngatk1-sha256:<64 hex>`, as `torngat admin-key new` prints
    /// it on the machine that will use the key
    // A value that starts with `-` (a key pasted by mistake) is taken as the value, and refused
    // without echoing it.
    #[arg(long, allow_hyphen_values = true)]
    fingerprint: Option<String>,
    /// After how many days the key ends, at most 366 (the API's 90 when left out)
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=366))]
    days: Option<u16>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum KeyCmd {
    /// Add a key to a service account. The API gets its fingerprint, never the key
    Create(NewKey),
    /// Remove a key: it stops working at once
    Delete {
        #[command(flatten)]
        one: One,
        #[arg(value_parser = parse_name)]
        key: Name,
    },
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &ServiceAccountCmd) -> Result<(), String> {
    match cmd {
        ServiceAccountCmd::List { org } => {
            show_list(c, cli, &collection(org), &output::SERVICE_ACCOUNTS).await
        }
        ServiceAccountCmd::Get(one) => {
            print_json(&parse(&c.request("GET", &one.path(), None).await?)?);
            Ok(())
        }
        ServiceAccountCmd::Create {
            one,
            disabled,
            usable_from,
        } => {
            let AccountName { org, account } = &one.name;
            let path = format!("{}?service_account_id={account}", collection(org));
            let spec = ServiceAccountSpec {
                disabled: *disabled,
                usable_from: only_from(usable_from),
            };
            send(c, "POST", &path, &json!({"spec": spec})).await
        }
        // `null`, for everywhere, is not what is left out.
        ServiceAccountCmd::UsableFrom { one, ranges, .. } => {
            let etag = one.read(c).await?.metadata.etag;
            let body = json!({"etag": etag, "spec": {"usable_from": only_from(ranges)}});
            send(c, "PATCH", &one.path(), &body).await?;
            if !ranges.is_empty() {
                eprintln!(
                    "From any other address the keys of {} are refused with 401, without a reason. So is a \
                     service of another organization that acts as it.",
                    one.name
                );
            }
            Ok(())
        }
        // Without an etag, so that no other change is in its way.
        ServiceAccountCmd::Disable(one) => {
            send(
                c,
                "PATCH",
                &one.path(),
                &json!({"spec": {"disabled": true}}),
            )
            .await
        }
        ServiceAccountCmd::Enable(one) => {
            let etag = one.read(c).await?.metadata.etag;
            let body = json!({"etag": etag, "spec": {"disabled": false}});
            send(c, "PATCH", &one.path(), &body).await
        }
        ServiceAccountCmd::Delete {
            one,
            confirm: confirmed,
        } => {
            // Its etag, so that one made again under the name meanwhile stays.
            let etag = encode(&one.read(c).await?.metadata.etag.0);
            eprintln!(
                "Deleting the service account {} stops every key it has, and cannot be undone.",
                one.name
            );
            confirm(("service account", &one.name.account), confirmed.as_ref())?;
            let path = format!("{}?etag={etag}", one.path());
            answer(&c.request("DELETE", &path, None).await?);
            Ok(())
        }
        ServiceAccountCmd::Key(KeyCmd::Create(new)) => create_key(c, new).await,
        ServiceAccountCmd::Key(KeyCmd::Delete { one, key }) => delete_key(c, one, key).await,
        ServiceAccountCmd::ExternalOrg(cmd) => external(c, cli, cmd).await,
        ServiceAccountCmd::Impersonate(a) => impersonate(c, cli, a).await,
        ServiceAccountCmd::Trust(cmd) => trust(c, cmd).await,
    }
}

async fn trust(c: &Client, cmd: &TrustCmd) -> Result<(), String> {
    match cmd {
        TrustCmd::Add { of, external_id } => {
            let (org, other) = (&of.one.name.org, &of.trusted.org);
            TrustAccountRequest::validate_between(org, other).map_err(|e| e.to_string())?;
            // Its etag, so that this, arriving late, brings back no trust that was ended meanwhile.
            let etag = of.one.read(c).await?.metadata.etag;
            let body = json!({"external_id": external_id, "etag": etag});
            send(c, "PUT", &of.path(), &body).await
        }
        TrustCmd::Delete(of) => {
            answer(&c.request("DELETE", &of.path(), None).await?);
            Ok(())
        }
    }
}

async fn external(c: &Client, cli: &Cli, cmd: &ExternalCmd) -> Result<(), String> {
    match cmd {
        ExternalCmd::List(one) => {
            show_list(c, cli, &one.external(), &output::ALLOWED_EXTERNAL).await
        }
        ExternalCmd::Get(of) => {
            print_json(&parse(&c.request("GET", &of.path(), None).await?)?);
            Ok(())
        }
        ExternalCmd::Allow(of) => {
            let AccountName { org, .. } = &of.one.name;
            AllowExternalRequest::validate_between(org, &of.other).map_err(|e| e.to_string())?;
            send(c, "PUT", &of.path(), &json!({})).await
        }
        ExternalCmd::NewExternalId(of) => {
            let path = format!("{}:newExternalId", of.path());
            send(c, "POST", &path, &json!({})).await
        }
        ExternalCmd::Delete(of) => {
            answer(&c.request("DELETE", &of.path(), None).await?);
            Ok(())
        }
    }
}

/// `ranges` alone; everywhere when there is none.
fn only_from(ranges: &[IpRange]) -> Option<UsableFrom> {
    let addresses = ranges.to_vec();
    (!addresses.is_empty()).then_some(UsableFrom { addresses })
}

async fn send(c: &Client, method: &str, path: &str, body: &Value) -> Result<(), String> {
    let body = body.to_string().into_bytes();
    answer(&c.request(method, path, Some(body)).await?);
    Ok(())
}

impl NewKey {
    /// The command that records `fingerprint` as this key: it can be run again.
    fn finishing(&self, fingerprint: &AdminFingerprint) -> String {
        let Self { one, key, days, .. } = self;
        let days = days.map(|d| format!(" --days {d}")).unwrap_or_default();
        let name = &one.name;
        format!("torngat service-account key create {name} {key} --fingerprint {fingerprint}{days}")
    }

    /// Makes the key, in the new `file`.
    fn write(&self, file: &FileArg) -> Result<AdminFingerprint, String> {
        let made = torngat_pki::admin::new_admin_key("torngat service account");
        let (text, fingerprint) = made.map_err(|e| e.to_string())?;
        // A regular file: the read of another (a pipe) may never end.
        let there = std::fs::metadata(file.path()).is_ok_and(|m| m.is_file());
        write_new_private(file, text.as_bytes()).map_err(|e| {
            let earlier = there.then(|| KeyFile::read(file).and_then(|key| key.fingerprint()));
            match earlier {
                Some(Ok(earlier)) => format!(
                    "{e}. It holds a key, which may not be yours: whoever has it would be the account. \
                     Only if you made this file, by an earlier run of this command, finish with: {}",
                    self.finishing(&earlier)
                ),
                _ => e,
            }
        })?;
        Ok(fingerprint)
    }

    /// The key as the API has it, if it is recorded with `fingerprint`; an error when that cannot be
    /// told.
    async fn recorded(
        &self,
        c: &Client,
        fingerprint: &str,
    ) -> Result<Option<ServiceAccountKey>, String> {
        let status = self.one.read(c).await?.status;
        if status.unreadable {
            return Err("what is stored of the account cannot be read".into());
        }
        let mut keys = status.keys.into_iter();
        Ok(keys.find(|k| k.name == self.key && k.fingerprint == fingerprint))
    }

    /// What to tell when the API did not take the key, for the reason `e`, and the account does not
    /// show it, or cannot be read (`unread`). A file made for a key that was surely refused is
    /// removed; else the key may be recorded, or be so in a moment. A `409` may be about this key.
    fn refused(
        &self,
        e: &ApiError,
        unread: Option<&str>,
        file: Option<&FileArg>,
        key: &AdminFingerprint,
    ) -> String {
        let Some(file) = file else {
            return e.to_string();
        };
        if (400..500).contains(&e.status) && (e.status != 409 || unread.is_none()) {
            return match std::fs::remove_file(file.path()) {
                Ok(()) => format!("{e}. The key was not recorded, and {file} is removed"),
                Err(gone) => format!("{e}. The key was not recorded: remove {file} ({gone})"),
            };
        }
        let unread = unread.map(|u| format!("; then {u}")).unwrap_or_default();
        format!(
            "{e}{unread}. The key is in {file}, and is not known to be recorded. To finish, run: {}",
            self.finishing(key)
        )
    }
}

/// The file is written first: a key that is recorded and that nobody has would only take a place.
async fn create_key(c: &Client, new: &NewKey) -> Result<(), String> {
    let file = new.out.clone().map(|out| FileArg::given(out, "--out"));
    let fingerprint = match (&file, &new.fingerprint) {
        (Some(file), _) => new.write(file)?,
        (None, Some(given)) => AdminFingerprint::parse(given)?,
        (None, None) => return Err("give --out or --fingerprint".into()),
    };
    let days = new.days.map(|d| time::Duration::days(d.into()));
    let asked = CreateServiceAccountKeyRequest {
        name: new.key.clone(),
        fingerprint: fingerprint.to_string(),
        expire_time: days.map(|days| OffsetDateTime::now_utc() + days),
    };
    let body = serde_json::to_vec(&asked).map_err(|e| e.to_string())?;
    let path = format!("{}/keys", new.one.path());
    let added = match c.request("POST", &path, Some(body)).await {
        Ok(added) => serde_json::from_slice(&added).ok(),
        // Its answer may be lost, now or in an earlier run.
        Err(e) => {
            let (there, unread) = match new.recorded(c, &asked.fingerprint).await {
                Ok(there) => (there, None),
                Err(unread) => (None, Some(unread)),
            };
            let refused = || new.refused(&e, unread.as_deref(), file.as_ref(), &fingerprint);
            Some(there.ok_or_else(refused)?)
        }
    };
    let Some(added): Option<ServiceAccountKey> = added else {
        let look = format!(
            "look at it with `torngat service-account get {}`",
            new.one.name
        );
        return Err(format!(
            "the key is recorded, but the answer is not a key's: {look}"
        ));
    };
    print_json(&json!(added));
    let end = added.expire_time.format(&Rfc3339);
    let end = end.map_err(|e| e.to_string())?;
    let copy = file.map(|file| {
        format!(
            " It is in {file}, the only copy: nobody can make it again, and whoever reads it is the \
             service account."
        )
    });
    let copy = copy.unwrap_or_default();
    eprintln!(
        "The key {} of {} ends at {end}.{copy}",
        new.key, new.one.name
    );
    Ok(())
}

/// Removes the key that has the name now, and no other: sent with the etag of the account it was seen
/// in, and looked for again when the answer does not say that it is gone.
async fn delete_key(c: &Client, one: &One, key: &Name) -> Result<(), String> {
    let mut last: Option<(String, String)> = None;
    let mut unanswered = false;
    for _ in 0..RMW_TRIES {
        let account = one.read(c).await.map_err(|e| match &last {
            None => e,
            Some((_, why)) => format!("{why}; then {e}. The key is not known to be removed"),
        })?;
        if account.status.unreadable {
            let name = &one.name;
            return Err(format!(
                "what is stored of {name} cannot be read: none of its keys works. Delete it with \
                 `torngat service-account delete {name}` and make it again"
            ));
        }
        let there = account.status.keys.into_iter().find(|k| k.name == *key);
        let seen = match (there, &last) {
            (Some(there), None) => there.fingerprint,
            (Some(there), Some((seen, _))) if there.fingerprint == *seen => there.fingerprint,
            (None, None) => return Err(format!("{} has no key {key}", one.name)),
            // The one that was there is gone.
            (_, Some(_)) => return Ok(()),
        };
        let etag = encode(&account.metadata.etag.0);
        let path = format!("{}/keys/{key}?etag={etag}", one.path());
        match c.request("DELETE", &path, None).await {
            Ok(done) => {
                answer(&done);
                return Ok(());
            }
            Err(e) if matches!(e.status, 0 | 404 | 409 | 500..) => {
                unanswered |= e.status != 409;
                last = Some((seen, e.text));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let why = last.map(|(_, why)| why).unwrap_or_default();
    let known = if unanswered { "known to be " } else { "" };
    Err(format!("{why}. The key is not {known}removed"))
}
