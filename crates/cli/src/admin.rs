use crate::Cli;
use crate::common::{ca_file, config_file, key_file, parse_name, write_new_private};
use crate::http::{self, Client};
use crate::input::{label_arg, path_arg};
use crate::output::{self, FileArg};
use clap::Subcommand;
use std::path::PathBuf;
use torngat_api::Name;
use torngat_api::admin::{AdminKeyEntry, AdminKeyList};

#[derive(Subcommand, Debug)]
pub(crate) enum AdminKeyCmd {
    /// Make a new administrator key (ECDSA P-256) and a self-signed certificate for it on this
    /// machine, in a new file only you can read (--key-file, default ~/.config/torngat/admin.pem),
    /// and print its fingerprint, for `torngatd init --admin-key` or `torngat admin-key add`.
    /// Nothing is sent anywhere
    New {
        /// A label written in the certificate, for you (at most 64 characters). The certificate is
        /// presented to the API in every connection
        #[arg(long, default_value = "torngat administrator", value_parser = label_arg)]
        label: String,
    },
    /// Print the fingerprint of the key in --key-file
    Fingerprint,
    /// List the keys the cluster takes as the administrator's
    List,
    /// Add a key the cluster takes as the administrator's (at most 4)
    Add {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// `torngatk1-sha256:<64 hex>`, as `torngat admin-key new` printed it
        #[arg(allow_hyphen_values = true)]
        fingerprint: String,
    },
    /// Remove a key: refused for the last one and for the key of --key-file (remove it with
    /// another key)
    Remove {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Remove it only if it is this key (`torngatk1-sha256:<64 hex>`): another key put under
        /// that name meanwhile stays
        #[arg(long, allow_hyphen_values = true)]
        fingerprint: Option<String>,
    },
    /// Replace the key of --key-file by the key of --new-key-file: adds the new key, makes one
    /// call with it, then removes the old one. Stops before the removal if the call fails. Run it
    /// again after a cut: it goes on from what the cluster holds
    Replace {
        /// The new key's file (`torngat admin-key new --key-file <file>`)
        #[arg(long, value_parser = path_arg())]
        new_key_file: PathBuf,
        /// The new key's name in the cluster
        #[arg(long, value_parser = parse_name)]
        name: Name,
    },
}

/// `admin-key new`: the key never leaves this machine; only its fingerprint is printed.
pub(crate) fn new_admin_key(cli: &Cli, label: &str) -> Result<(), String> {
    let path = key_file(cli)?;
    let (file, fp) = torngat_pki::admin::new_admin_key(label).map_err(|e| e.to_string())?;
    write_new_private(&path, file.as_bytes())?;
    println!("{fp}");
    eprintln!(
        "Administrator key written to {path} (only you can read it; keep a copy safe). Its \
         fingerprint above is what the cluster keeps: torngatd init --admin-key <it>, or torngat \
         admin-key add <name> <it>."
    );
    Ok(())
}

/// The keys the cluster holds, as the API lists them.
pub(crate) async fn admin_keys(c: &Client) -> Result<Vec<AdminKeyEntry>, http::ApiError> {
    let body = c.request("GET", ADMIN_KEYS, None).await?;
    serde_json::from_slice::<AdminKeyList>(&body)
        .map(|l| l.keys)
        .map_err(|e| http::ApiError {
            status: 0,
            text: format!("the answer is not a key list: {e}"),
        })
}

pub(crate) const ADMIN_KEYS: &str = "/v1/platform/adminKeys";

/// How long `admin-key replace` waits before it tries a refused new key again: the API refuses a
/// key not in a list read at most `torngat_apiserver::admin_keys::CACHE_MAX_AGE` (1 s) ago, so a
/// controller other than the one that added the key may refuse it for that long. Keep it above
/// that value.
const NEW_KEY_WAIT: std::time::Duration = std::time::Duration::from_millis(1500);

/// `DELETE` of the key `name`, only if it is the key `fingerprint`.
pub(crate) fn remove_key_path(name: &str, fingerprint: &str) -> String {
    format!("{ADMIN_KEYS}/{name}?fingerprint={fingerprint}")
}

/// `admin-key replace`: each step reads the list again, so that a run cut part-way (or a change
/// of leader) is finished by running it again; the old key is removed only once the new one has
/// made a call, and only if it is still that key. The cluster never holds no key: the API refuses
/// to remove the last one, and the key a request is made with.
pub(crate) async fn replace_admin_key(
    cli: &Cli,
    new_key_file: &FileArg,
    name: &Name,
) -> Result<(), String> {
    use http::KeyFile;
    let old_key = KeyFile::read(&key_file(cli)?)?;
    let new_key = KeyFile::read(new_key_file)?;
    let old = old_key.fingerprint()?.to_string();
    let new = new_key.fingerprint()?.to_string();
    if old == new {
        return Err("the new key file holds the same key as --key-file".into());
    }
    let ca_file = ca_file(cli);
    // 1. Added, with the old key, unless an earlier run did it. Known afterwards: whether the
    // new key is listed, and under which name (`None`: the old key is refused, not known).
    let c = Client::with_key(&cli.api, old_key, &ca_file)?;
    let listed_as = match admin_keys(&c).await {
        Ok(keys) => {
            match keys.into_iter().find(|k| k.fingerprint == new) {
                Some(k) => Some(k.name),
                None => {
                    let body = AdminKeyEntry {
                        name: name.clone(),
                        fingerprint: new.clone(),
                    };
                    let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
                    c.request("POST", ADMIN_KEYS, Some(body))
                    .await
                    .map_err(|e| match e.status {
                        // No answer, or the server could not tell: the write may have been made.
                        0 | 500.. => format!(
                            "the new key may or may not have been added ({e}): run this again"
                        ),
                        _ => format!(
                            "the new key was not added ({e}): nothing changed, the old key is kept"
                        ),
                    })?;
                    eprintln!("Added the new key as {name}.");
                    Some(name.clone())
                }
            }
        }
        // The old key no longer opens the API: an earlier run may have gone past step 3.
        Err(e) if e.status == 401 => {
            eprintln!("The old key is refused: going on with the new one.");
            None
        }
        Err(e) => {
            return Err(format!(
                "the key list could not be read with the old key ({e}): nothing changed"
            ));
        }
    };
    // 2. One call with the new key: the new file works. A controller other than the one that
    // added it may refuse it for up to a second (its list of refused keys is that old at most):
    // once refused, it is tried once more.
    let c = Client::with_key(&cli.api, new_key, &ca_file)?;
    let keys = match admin_keys(&c).await {
        Err(e) if e.status == 401 => {
            tokio::time::sleep(NEW_KEY_WAIT).await;
            admin_keys(&c).await
        }
        r => r,
    };
    let keys = keys.map_err(|e| match &listed_as {
        Some(n) => format!(
            "the call with the new key failed ({e}): the old key is kept, and the new one is \
             listed as {n}; run this again, or remove the new one (torngat admin-key remove {n} \
             --fingerprint {new})"
        ),
        None => format!(
            "the call with the new key failed ({e}), and the old key is refused: neither key opens \
             the API from here (check --api and --ca-file; if both were removed, use another \
             administrator key)"
        ),
    })?;
    // 3. The old key removed, with the new one, if it is still there under that fingerprint.
    if let Some(k) = keys.iter().find(|k| k.fingerprint == old) {
        let old_name = &k.name;
        c.request("DELETE", &remove_key_path(old_name.as_str(), &old), None)
            .await
            .map_err(|e| match e.status {
                // No answer, or the server could not tell: the removal may have been made.
                0 | 500.. => format!(
                    "the old key ({old_name}) may or may not have been removed ({e}): run this \
                     again (it reads the key list and goes on from what it finds)"
                ),
                _ => format!(
                    "the old key ({old_name}) was not removed ({e}): both keys are kept; run this \
                     again"
                ),
            })?;
        eprintln!("Removed the old key {old_name}.");
    }
    println!("The cluster now takes the key in {new_key_file} ({new}); the old one is refused.");
    Ok(())
}

/// The rows of `admin-key list`.
pub(crate) fn admin_keys_rows(keys: &[AdminKeyEntry]) -> Vec<Vec<String>> {
    keys.iter()
        .map(|k| {
            vec![
                k.name.to_string(),
                output::sanitize(k.fingerprint.as_bytes()),
            ]
        })
        .collect()
}

/// `sha256:<64 lowercase hex>`, as [`torngat_pki::CaHash`] is shown.
pub(crate) fn parse_fingerprint(text: &str) -> Option<torngat_pki::CaHash> {
    let hex = text.strip_prefix("sha256:")?;
    torngat_pki::unhex::<32>(hex).map(torngat_pki::CaHash)
}

/// `trust`: the CA certificate of the chain the API at the first of `apis` that presents it
/// presents, written to `out` only if its SHA-256 is `fingerprint`. A file `out` that holds
/// something else (another cluster's CA, or what cannot be read as one certificate) is replaced
/// only with `force`; checked before the API is called, and again before the file is replaced.
pub(crate) async fn trust(
    apis: &[String],
    fingerprint: &str,
    out: &FileArg,
    force: bool,
) -> Result<(), String> {
    // Where the client looks first without --ca-file ([`ca_file`]).
    let default_out = config_file("ca.pem").is_ok_and(|d| d == out.path());
    let want = parse_fingerprint(fingerprint).ok_or(
        "--ca-fingerprint: expected sha256:<64 lowercase hex>, the CA line of torngatd init",
    )?;
    let check = || -> Result<(), String> {
        let Ok(held) = std::fs::read(out.path()) else {
            return Ok(());
        };
        let certs = torngat_pki::pem_certs(&held).unwrap_or_default();
        match certs.as_slice() {
            [one] if want.matches(one) => Ok(()),
            _ if force => Ok(()),
            [one] => Err(format!(
                "{out} holds another CA certificate ({}): give --force to replace it (a cluster \
                 made again has another CA), or --out for another file",
                torngat_pki::CaHash::of(one)
            )),
            _ => Err(format!(
                "{out} exists and is not one CA certificate: give --force to replace it, or --out \
                 for another file"
            )),
        }
    };
    check()?;
    let mut failed = Vec::new();
    let mut found = None;
    for api in apis {
        match http::fetch_ca(api, &want).await {
            Ok(ca) => {
                found = Some(ca);
                break;
            }
            Err(e) => failed.push(e),
        }
    }
    let ca = found.ok_or_else(|| failed.join("; "))?;
    check()?;
    let pem = torngat_pki::cert_pem(&ca);
    let tmp = out.with_path(out.path().with_extension("pem.new"));
    let _ = std::fs::remove_file(tmp.path());
    write_new_private(&tmp, pem.as_bytes())?;
    std::fs::rename(tmp.path(), out.path()).map_err(|e| {
        let _ = std::fs::remove_file(tmp.path());
        format!("cannot write {out}: {e}")
    })?;
    if default_out {
        println!(
            "The cluster CA ({want}) is in {out}: the client uses it by default, no option needed."
        );
    } else {
        println!("The cluster CA ({want}) is in {out}: give it with --ca-file or TORNGAT_CA_FILE.");
    }
    Ok(())
}
