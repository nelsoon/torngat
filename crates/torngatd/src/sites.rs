//! What the operator puts on a controller for the browsers of their people (#558): the names under
//! which our programs answer browsers, and a certificate for each program that browsers trust.
//!
//! ```text
//! /etc/torngat/names                    SIGN_IN=, APPLICATION= and API=, each an origin
//! /etc/torngat/tls/api/{cert,key}.pem   for the API's name; the key root:torngat-tenant 0640
//! /etc/torngat/tls/pages/{cert,key}.pem for the two names of the pages; the key root:torngat-web 0640
//! ```
//!
//! Without the file of names there is no web interface. Each program has a certificate of its own, and
//! takes none that is good for a name of another's: who takes one program over cannot answer in the
//! place of the other. A certificate is read again every minute ([`Certificate`]), so a new one needs
//! no restart.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::verify_server_name;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::server::ParsedCertificate;
use time::OffsetDateTime;
use torngat_apiserver::web::Origin;
use torngat_controller::CertSlot;
use zeroize::Zeroizing;

use crate::Res;

/// Where it is on a controller.
pub(crate) const DIR: &str = "/etc/torngat";

/// How often a certificate is read again.
const READ_AGAIN: Duration = Duration::from_secs(60);

/// From how long before its end a certificate is warned of, and how often.
const ENDS_SOON: time::Duration = time::Duration::days(14);
const WARN_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// More than a chain of certificates or a key takes.
const MAX_FILE: u64 = 256 << 10;

/// The names of the web interface, three different ones.
#[derive(Debug, Clone)]
pub(crate) struct Names {
    /// Of the pages of the sign-in. Passkeys are bound to it for ever.
    pub sign_in: Origin,
    /// Of the application's pages.
    pub application: Origin,
    /// Of the API, as those pages call it.
    pub api: Origin,
}

impl Names {
    /// Those in the file `names` of `dir`; `None`: there is no such file.
    pub(crate) fn read(dir: &Path) -> Res<Option<Self>> {
        let file = dir.join("names");
        match std::fs::read_to_string(&file) {
            Ok(text) => {
                let names = Self::parse(&text);
                Ok(Some(names.map_err(|e| format!("{}: {e}", file.display()))?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", file.display()).into()),
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        let [mut sign_in, mut application, mut api] = [None, None, None];
        for (n, line) in (1..).zip(text.lines().map(str::trim)) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line.split_once('=').unwrap_or((line, ""));
            let at = match name {
                "SIGN_IN" => &mut sign_in,
                "APPLICATION" => &mut application,
                "API" => &mut api,
                _ => {
                    return Err(format!(
                        "line {n}: SIGN_IN=, APPLICATION= or API= is expected"
                    ));
                }
            };
            let origin: Origin = value
                .parse()
                .map_err(|e| format!("line {n}: {name}: {e}"))?;
            if at.replace(origin).is_some() {
                return Err(format!("line {n}: {name} is there twice"));
            }
        }
        let (Some(sign_in), Some(application), Some(api)) = (sign_in, application, api) else {
            return Err("SIGN_IN=, APPLICATION= and API= are needed, all three".into());
        };
        let [a, b, c] = [&sign_in, &application, &api].map(Origin::host_name);
        if a == b || b == c || a == c {
            return Err("three different names are needed: a port does not make one".into());
        }
        Ok(Self {
            sign_in,
            application,
            api,
        })
    }
}

/// A certificate of the operator's, and the one of its files that is presented now.
pub(crate) struct Certificate {
    dir: PathBuf,
    /// The names that it must be good for.
    of: Vec<String>,
    /// Those of another program, that it must not be good for.
    not_of: Vec<String>,
    presented: Option<(Pair, Arc<CertSlot>)>,
    read: Option<Instant>,
    read_every: Duration,
    /// Why the files were not taken when they were last read, said once.
    refused: Option<String>,
    warned: Option<Instant>,
}

/// A chain and its key, PEM.
type Pair = (Vec<u8>, Zeroizing<Vec<u8>>);

impl Certificate {
    /// The one that the customers' program shows to browsers.
    pub(crate) fn of_the_api(dir: &Path, names: &Names) -> Self {
        let pages = [&names.sign_in, &names.application];
        Self::new(dir.join("tls/api"), &[&names.api], &pages)
    }

    /// The one of the program of the pages ([`crate::web`]).
    pub(crate) fn of_the_pages(dir: &Path, names: &Names) -> Self {
        let pages = [&names.sign_in, &names.application];
        Self::new(dir.join("tls/pages"), &pages, &[&names.api])
    }

    fn new(dir: PathBuf, of: &[&Origin], not_of: &[&Origin]) -> Self {
        let named = |all: &[&Origin]| all.iter().map(|o| o.host_name().to_owned()).collect();
        Self {
            dir,
            of: named(of),
            not_of: named(not_of),
            presented: None,
            read: None,
            read_every: READ_AGAIN,
            refused: None,
            warned: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn read_every(mut self, every: Duration) -> Self {
        self.read_every = every;
        self
    }

    /// What to present, from its files when they were last read a minute ago or longer. Files that
    /// cannot be taken change nothing: what was presented still is. `None`: they never could be.
    pub(crate) fn look(&mut self) -> Option<Arc<CertSlot>> {
        if self.read.is_none_or(|at| at.elapsed() >= self.read_every) {
            self.read = Some(Instant::now());
            self.read_again(OffsetDateTime::now_utc());
        }
        self.presented.as_ref().map(|(_, slot)| slot.clone())
    }

    fn read_again(&mut self, now: OffsetDateTime) {
        let taken = self.take(now);
        let dir = self.dir.display();
        if let Ok(true) = taken {
            tracing::info!(%dir, "the certificate that browsers get is a new one");
        }
        let refused = taken.err().map(|e| e.to_string());
        if let Some(error) = &refused
            && self.refused != refused
        {
            tracing::error!(%dir, %error, before = self.presented.is_some(),
                "the certificate for browsers is not taken: the one before stays, if there was one");
        }
        self.refused = refused;
        self.warn_of_its_end(now);
    }

    /// Reads the files and presents what is in them. `false`: it is what is presented.
    fn take(&mut self, now: OffsetDateTime) -> Res<bool> {
        let pair = self.files()?;
        if self.presented.as_ref().is_some_and(|(was, _)| *was == pair) {
            return Ok(false);
        }
        self.check_names(&pair.0)?;
        let new = CertSlot::from_pem(&pair.0, &pair.1)?;
        let validity = new.validity();
        if !validity.contains(now) {
            let (from, to) = (validity.not_before, validity.not_after);
            return Err(format!("the certificate is not valid now ({from} to {to})").into());
        }
        match &mut self.presented {
            Some((was, slot)) => {
                slot.replace(&pair.0, &pair.1)?;
                *was = pair;
            }
            None => self.presented = Some((pair, Arc::new(new))),
        }
        self.warned = None;
        Ok(true)
    }

    fn files(&self) -> Res<Pair> {
        let (chain, _) = read(&self.dir.join("cert.pem"))?;
        let (key, mode) = read(&self.dir.join("key.pem"))?;
        if mode & 0o007 != 0 {
            return Err("key.pem is open to every user of this machine: give it mode 0640".into());
        }
        Ok((chain.to_vec(), key))
    }

    /// Refuses a chain whose first certificate does not have the names it must, or has another's; a
    /// `*` in it counts for every name that a browser takes it for.
    fn check_names(&self, chain: &[u8]) -> Res<()> {
        let leaf = CertificateDer::from_pem_slice(chain).map_err(|_| "cert.pem is damaged")?;
        let leaf = ParsedCertificate::try_from(&leaf)?;
        let is_of = |name: &String| -> Res<bool> {
            let name = ServerName::try_from(name.as_str())?;
            Ok(verify_server_name(&leaf, &name).is_ok())
        };
        for name in &self.of {
            if !is_of(name)? {
                return Err(format!("the certificate is not for {name}").into());
            }
        }
        for name in &self.not_of {
            if is_of(name)? {
                return Err(format!(
                    "the certificate is for {name} too, which another program answers for: \
                     each needs a certificate of its own"
                )
                .into());
            }
        }
        Ok(())
    }

    fn warn_of_its_end(&mut self, now: OffsetDateTime) {
        let Some((_, slot)) = &self.presented else {
            return;
        };
        let end = slot.validity().not_after;
        let lately = self.warned.is_some_and(|at| at.elapsed() < WARN_EVERY);
        if end - now < ENDS_SOON && !lately {
            self.warned = Some(Instant::now());
            tracing::warn!(dir = %self.dir.display(), %end,
                "the certificate for browsers ends soon, or has ended: put a new one in its place");
        }
    }
}

/// The content of `file` and its mode, both of the same opening.
fn read(file: &Path) -> Res<(Zeroizing<Vec<u8>>, u32)> {
    let named = |e: std::io::Error| format!("{}: {e}", file.display());
    let open = std::fs::File::open(file).map_err(named)?;
    let about = open.metadata().map_err(named)?;
    if about.len() > MAX_FILE {
        return Err(format!("{}: too long", file.display()).into());
    }
    // In one piece: a buffer that grows leaves copies of a key behind.
    let mut content = Zeroizing::new(Vec::with_capacity(MAX_FILE as usize));
    let mut most = open.take(MAX_FILE);
    most.read_to_end(&mut content).map_err(named)?;
    Ok((content, about.permissions().mode()))
}

#[cfg(test)]
mod tests;
