//! The node certificate: waiting for a new one, checking it, writing it and renewing it.

use crate::{AgentConfig, blocking};
use std::time::Duration;
use tonic::transport::Channel;
use torngat_proto::API_VERSION;
use torngat_proto::v1::RenewCertificateRequest;
use torngat_proto::v1::control_client::ControlClient;

/// How often [`wait_for_attempt`] looks at the certificate file's metadata.
const CERT_POLL: Duration = Duration::from_secs(1);

/// Waits `wait` before a connection attempt, then gives `cfg` with the certificate on disk if it
/// is a new one this node can use ([`renewed_cert`]). The wait ends early when the file has
/// changed since `before` (its [`stamp`] before the last attempt) into such a certificate
/// (`torngatd renew`, a renewal token): at once for a change made during that attempt, within
/// [`CERT_POLL`] for one made during the wait. A node whose certificate expired, and whose waits
/// grew meanwhile, so comes back at once.
///
/// The file is only read when its metadata changed since the last look, and a change ends the wait
/// only if the file then holds a usable certificate other than the one in use, which the caller
/// then uses. So each change wakes at most once: the same certificate written again, an older or
/// unusable one, or a file going back and forth (a usable one must expire later than the one in
/// use) let the wait run its course. A file read during the wait is not read again at its end
/// unless it changed again, so it costs at most one warning a change. Writers replace the file by
/// rename ([`replace_certificate`], [`replace_private`]), so it is never seen half-written; one
/// that was would be unusable, and its completion another change.
pub(crate) async fn wait_for_attempt(
    cfg: &AgentConfig,
    wait: Duration,
    before: Option<Stamp>,
) -> Option<AgentConfig> {
    wait_reading(cfg.cert_path.as_deref(), wait, before, || renewed_cert(cfg)).await
}

/// [`wait_for_attempt`], with `read` to read the file at `path` (each read warns at most once
/// when the file cannot be used).
async fn wait_reading<T>(
    path: Option<&std::path::Path>,
    wait: Duration,
    before: Option<Stamp>,
    mut read: impl FnMut() -> Option<T>,
) -> Option<T> {
    let deadline = tokio::time::Instant::now() + wait;
    let Some(path) = path else {
        tokio::time::sleep_until(deadline).await;
        return None;
    };
    let mut seen = before;
    // Whether the file, as `seen`, was read during this wait.
    let mut was_read = false;
    loop {
        let current = stamp(path);
        if current != seen {
            seen = current;
            was_read = true;
            if let Some(next) = read() {
                tracing::info!("new node certificate on disk: connecting now");
                return Some(next);
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep_until(deadline.min(now + CERT_POLL)).await;
    }
    if was_read { None } else { read() }
}

/// What tells that a file changed without reading it: its device and inode (a rename gives a new
/// one), size and modification time.
type Stamp = (u64, u64, u64, i64, i64);

/// The [`Stamp`] of `path`; `None` if it cannot be read.
fn stamp(path: &std::path::Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

/// The [`Stamp`] of `cfg`'s certificate file, if it has one.
pub(crate) fn cert_stamp(cfg: &AgentConfig) -> Option<Stamp> {
    cfg.cert_path.as_deref().and_then(stamp)
}

/// `cfg` with the certificate in `cfg.cert_path`, if that is another one than `cfg.cert_pem` and
/// one this node can use: for its key and its name.
fn renewed_cert(cfg: &AgentConfig) -> Option<AgentConfig> {
    from_disk(cfg, &cfg.cert_pem).map(|pem| AgentConfig {
        cert_pem: pem,
        ..cfg.clone()
    })
}

/// The certificate in `cfg.cert_path`, if it is another one than `current` and one this node can
/// use instead ([`usable`]); why not, when it cannot.
fn on_disk(cfg: &AgentConfig, current: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(path) = cfg.cert_path.as_ref() else {
        return Ok(None);
    };
    let pem = read_bounded(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if pem == current {
        return Ok(None);
    }
    usable(cfg, current, &pem, time::OffsetDateTime::now_utc())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(pem))
}

/// The largest certificate file read: a chain of a few certificates is a few KiB.
const MAX_CERT_FILE: u64 = 64 * 1024;

/// The contents of the certificate file `path`, refused if larger than [`MAX_CERT_FILE`] (read no
/// further than that).
fn read_bounded(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut data = vec![];
    std::fs::File::open(path)?
        .take(MAX_CERT_FILE + 1)
        .read_to_end(&mut data)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_CERT_FILE {
        return Err(std::io::Error::other(format!(
            "larger than {MAX_CERT_FILE} bytes"
        )));
    }
    Ok(data)
}

/// [`on_disk`], with a warning when the file cannot be used.
fn from_disk(cfg: &AgentConfig, current: &[u8]) -> Option<Vec<u8>> {
    on_disk(cfg, current)
        .map_err(|e| {
            tracing::warn!(error = %e,
                "the node certificate on disk is not usable: the current one stays in use");
        })
        .ok()
        .flatten()
}

/// When the certificate this node holds expires: the one on disk if it would be used, otherwise
/// the one in use. Reported to the controller (`held_certificate_expire_time`). Quiet: it runs at
/// each inventory look, and a file that cannot be used is warned about when it is read to be used.
pub(crate) fn held_expiry(cfg: &AgentConfig) -> Option<time::OffsetDateTime> {
    let pem = on_disk(cfg, &cfg.cert_pem)
        .ok()
        .flatten()
        .unwrap_or_else(|| cfg.cert_pem.clone());
    Some(validity_of(&pem)?.not_after)
}

/// The first certificate (DER) in `pem`.
fn first_cert(pem: &[u8]) -> Option<Vec<u8>> {
    torngat_pki::pem_certs(pem).ok()?.into_iter().next()
}

/// The validity of the first certificate in `pem`.
pub(crate) fn validity_of(pem: &[u8]) -> Option<torngat_pki::Validity> {
    torngat_pki::Validity::of(&first_cert(pem)?).ok()
}

/// Whether `pem` holds a certificate (first) this node can use instead of `current`: for `cfg`'s
/// key, with the name of `current`, signed by its CA (`cfg.ca_pem`), valid at `now` and expiring
/// later than `current` (never an older or expired one). For a certificate read from disk and for
/// one the controller renewed alike.
pub(crate) fn usable(
    cfg: &AgentConfig,
    current: &[u8],
    pem: &[u8],
    now: time::OffsetDateTime,
) -> Result<(), String> {
    let first = |pem: &[u8]| first_cert(pem).ok_or("no certificate");
    let new = first(pem)?;
    let current = first(current)?;
    let ca = first(&cfg.ca_pem)?;
    let spki = torngat_pki::spki_sha256(&new).map_err(|e| e.to_string())?;
    if !torngat_pki::digest_eq(&spki, &torngat_pki::hex_sha256(&cfg.key.spki()?)) {
        return Err("it is for another key".into());
    }
    let name = |c: &[u8]| torngat_pki::subject(c).map_err(|e| e.to_string());
    if name(&new)? != name(&current)? {
        return Err("it is for another node".into());
    }
    if !torngat_pki::issued_by(&new, &ca) {
        return Err("it is not signed by the cluster CA".into());
    }
    let validity = |c: &[u8]| torngat_pki::Validity::of(c).map_err(|e| e.to_string());
    let v = validity(&new)?;
    if !v.contains(now) {
        return Err("it is expired or not valid yet".into());
    }
    if v.not_after <= validity(&current)?.not_after {
        return Err("it expires no later than the current one".into());
    }
    Ok(())
}

/// Takes `pem`, a certificate chain the node's controller program had the controller sign for
/// this node (#144 step 1, S1-6: its renewer, through the local socket), into `path` (the node
/// certificate's file): `Ok(false)` when it expires no later than the one held there (a renewal
/// done twice, or one cut short), else only when [`usable`] holds (this node's key, its name,
/// signed by its CA, valid now), then written as [`replace_certificate`] does. `Err`: why it is
/// refused. The agent's own connections read it from the file before each one.
pub fn take_node_certificate(
    cfg: &AgentConfig,
    path: &std::path::Path,
    pem: &[u8],
) -> Result<bool, String> {
    let current = match std::fs::read(path) {
        Ok(held) => held,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => cfg.cert_pem.clone(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let expiry = |p: &[u8]| validity_of(p).map(|v| v.not_after);
    let new = expiry(pem).ok_or("no certificate")?;
    if expiry(&current).is_some_and(|held| new <= held) {
        return Ok(false);
    }
    usable(cfg, &current, pem, time::OffsetDateTime::now_utc())?;
    replace_certificate(path, pem).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes a 0600 file, replacing any previous one atomically (`<name>.tmp`, then a rename) and
/// durably (the directory is synced after the rename).
pub fn replace_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let _writing = writing();
    write_replacing(path, data, &shared_tmp(path)?)
}

/// Held by every [`replace_private`] and [`replace_certificate`] while it writes: two writers of
/// one file in this process (on the controller's machine, the agent and the controller's renewer
/// both write `node.pem`) would otherwise share its temp file, and one could rename the other's
/// half-written file into place. Writes are small: certificates, keys and markers now and then,
/// the list of controllers and the roles when they change, the sync fence at most once a second;
/// those of the session run through [`blocking`], so that a held lock or a slow disk does not
/// hold the other tasks of the runtime's worker.
static WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn writing() -> std::sync::MutexGuard<'static, ()> {
    WRITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Writes `pem` (a certificate chain) to `path` as [`replace_private`] does, unless the file
/// already holds a certificate that expires as late or later: a later writer never puts back an
/// older certificate. Whether it wrote it.
pub fn replace_certificate(path: &std::path::Path, pem: &[u8]) -> std::io::Result<bool> {
    replace_certificate_with(path, pem, &shared_tmp(path)?)
}

/// [`replace_certificate`] through a temp file of this process's own (`<name>.<pid>.tmp`): for a
/// program other than the running `torngatd` (`torngatd renew`), whose writes the in-process lock
/// does not serialize, so that the two never share a temp file. Such temp files left by a process
/// that is gone are removed first.
pub fn replace_certificate_apart(path: &std::path::Path, pem: &[u8]) -> std::io::Result<bool> {
    let name = file_name(path)?;
    remove_stale_tmps(path, &name);
    let tmp = path.with_file_name(format!("{name}.{}.tmp", std::process::id()));
    replace_certificate_with(path, pem, &tmp)
}

fn file_name(path: &std::path::Path) -> std::io::Result<String> {
    Ok(path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?
        .to_string_lossy()
        .into_owned())
}

/// The temp file of the writers of the running process: `<name>.tmp`.
fn shared_tmp(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    Ok(path.with_file_name(format!("{}.tmp", file_name(path)?)))
}

/// Removes `<name>.<pid>.tmp` next to `path` for every process `<pid>` that no longer runs.
fn remove_stale_tmps(path: &std::path::Path, name: &str) {
    let Some(entries) = path.parent().and_then(|d| std::fs::read_dir(d).ok()) else {
        return;
    };
    for e in entries.flatten() {
        let file = e.file_name();
        let Some(pid) = file
            .to_str()
            .and_then(|f| f.strip_prefix(name))
            .and_then(|f| f.strip_prefix('.'))
            .and_then(|f| f.strip_suffix(".tmp"))
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if !std::path::Path::new("/proc").join(pid).exists() {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn replace_certificate_with(
    path: &std::path::Path,
    pem: &[u8],
    tmp: &std::path::Path,
) -> std::io::Result<bool> {
    let _writing = writing();
    let not_after = |pem: &[u8]| validity_of(pem).map(|v| v.not_after);
    let new = not_after(pem).ok_or_else(|| std::io::Error::other("not a certificate"))?;
    let kept = std::fs::read(path)
        .ok()
        .and_then(|old| not_after(&old))
        .is_some_and(|old| old >= new);
    if kept {
        return Ok(false);
    }
    write_replacing(path, pem, tmp)?;
    Ok(true)
}

/// The write of [`replace_private`], under its lock, through `tmp`.
fn write_replacing(
    path: &std::path::Path,
    data: &[u8],
    tmp: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)?;
    // A failed write leaves no temp file behind (key material, in some callers).
    let written = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// First wait after a failed renewal; it doubles up to [`RENEW_RETRY_MAX`].
pub const RENEW_RETRY_MIN: Duration = Duration::from_secs(60);
pub const RENEW_RETRY_MAX: Duration = Duration::from_secs(3600);

/// The wait after a failed renewal that follows `retry`.
fn next_retry(retry: Duration) -> Duration {
    (retry * 2).min(RENEW_RETRY_MAX)
}

/// How long from `now` until a certificate valid for `v` is due for renewal (zero once due), at
/// most an hour, so that a clock that jumps is noticed.
fn renewal_wait(v: &torngat_pki::Validity, now: time::OffsetDateTime) -> Duration {
    Duration::try_from(v.renew_time() - now)
        .unwrap_or(Duration::ZERO)
        .min(Duration::from_secs(3600))
}

/// Asks the controller for a new certificate over `client` and keeps it in `path` once it is
/// checked. The certificate in use is not touched: the next connection uses the new one. `None`
/// if the file already held a later one (written meanwhile by the controller's renewer).
async fn renew_once(
    client: &mut ControlClient<Channel>,
    cfg: &AgentConfig,
    current: &[u8],
    path: &std::path::Path,
) -> Result<Option<Vec<u8>>, String> {
    // Slow for a TPM key.
    let csr = blocking(|| cfg.key.csr())?;
    let chain = client
        .renew_certificate(RenewCertificateRequest {
            api_version: API_VERSION.into(),
            csr_der: csr,
        })
        .await
        .map_err(|s| format!("refused: {}", s.message()))?
        .into_inner()
        .cert_chain_pem
        .into_bytes();
    usable(cfg, current, &chain, time::OffsetDateTime::now_utc())
        .map_err(|e| format!("unusable answer: {e}"))?;
    let written =
        replace_certificate(path, &chain).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(written.then_some(chain))
}

/// How long to wait after a renewal, the new certificate being valid for `v`: until it is due,
/// and at least [`RENEW_RETRY_MIN`], so that a node whose clock runs ahead of the controller's does
/// not ask again at once.
fn wait_after_renewal(v: &torngat_pki::Validity, now: time::OffsetDateTime) -> Duration {
    renewal_wait(v, now).max(RENEW_RETRY_MIN)
}

/// Renews the node's certificate over `client` once two thirds of its lifetime have passed, for
/// as long as the session lasts. Failures leave the current certificate in use and are tried
/// again after [`RENEW_RETRY_MIN`], doubling up to [`RENEW_RETRY_MAX`]. Nothing to do without a
/// `cert_path` to keep it in.
pub(crate) async fn keep_certificate_renewed(mut client: ControlClient<Channel>, cfg: AgentConfig) {
    let Some(path) = cfg.cert_path.clone() else {
        return;
    };
    let mut current = cfg.cert_pem.clone();
    let mut retry = RENEW_RETRY_MIN;
    loop {
        let Some(validity) = validity_of(&current) else {
            tracing::error!("the node certificate in use cannot be read: not renewed");
            return;
        };
        let wait = renewal_wait(&validity, time::OffsetDateTime::now_utc());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
            continue;
        }
        // Renewed meanwhile by another way (on the controller's machine, at its start or hourly).
        if let Some(pem) = from_disk(&cfg, &current) {
            current = pem;
            continue;
        }
        match renew_once(&mut client, &cfg, &current, &path).await {
            Ok(written) => {
                match written {
                    Some(chain) => {
                        current = chain;
                        tracing::info!(
                            "node certificate renewed: used from the next connection on"
                        );
                    }
                    // A later one is on disk: taken from there.
                    None => {
                        if let Some(pem) = from_disk(&cfg, &current) {
                            current = pem;
                        }
                    }
                }
                retry = RENEW_RETRY_MIN;
                if let Some(v) = validity_of(&current) {
                    tokio::time::sleep(wait_after_renewal(&v, time::OffsetDateTime::now_utc()))
                        .await;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in = ?retry,
                    "cannot renew the node certificate: the current one stays in use");
                tokio::time::sleep(retry).await;
                retry = next_retry(retry);
            }
        }
    }
}

#[cfg(test)]
mod tests;
