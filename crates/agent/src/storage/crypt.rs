//! Encryption of volumes (LUKS2), on top of the devices that drivers give.
//!
//! The key is the controller's, given for the volume while an instance uses it. It opens the
//! volume's only key slot; the data is encrypted with a key that LUKS makes at formatting.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use torngat_api::storage::LUKS_HEADER_BYTES;
use uuid::Uuid;

use super::luks2::{self, Slots};

/// Names of the decrypted mappings: `torngat-vol-<uid>`. The udev rule
/// `59-torngat-volumes.rules` keeps them from being probed: their content is the tenant's.
pub const MAPPING_PREFIX: &str = "torngat-vol-";

/// Whether block device `name` (as in `/sys/block`) holds what a tenant wrote: a decrypted volume
/// (`dm_name`: its device-mapper name) or a zvol. Storage found on such a device is never used.
pub(crate) fn tenant_device(name: &str, dm_name: Option<&str>) -> bool {
    name.starts_with("zd") || dm_name.is_some_and(|n| n.trim().starts_with(MAPPING_PREFIX))
}

pub fn mapping(uid: Uuid) -> String {
    format!("{MAPPING_PREFIX}{uid}")
}

/// The decrypted device of volume `uid`.
pub fn device(uid: Uuid) -> PathBuf {
    PathBuf::from(format!("/dev/mapper/{}", mapping(uid)))
}

/// What is where the encryption header goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// Only zeros: never formatted.
    Blank,
    Luks,
    /// Something else: never formatted over.
    Other,
}

/// Cloned into the task that formats a volume, which a dropped caller does not cancel.
pub trait Crypt: Clone + Send + Sync + 'static {
    /// Reads the device; [`Header::Luks`] comes from `cryptsetup isLuks`, which may rewrite a
    /// damaged header from its other copy: only for a device that is not being formatted again.
    fn header(&self, dev: &Path) -> impl Future<Output = Result<Header, String>> + Send;
    /// What the header area of the device holds, read without writing ([`luks2::slots`]).
    fn key_slots(&self, dev: &Path) -> impl Future<Output = Result<Slots, String>> + Send;
    /// Writes zeros over the first [`LUKS_HEADER_BYTES`] of a device that nothing holds open: what
    /// a format that was cut left there.
    fn wipe(&self, dev: &Path) -> impl Future<Output = Result<(), String>> + Send;
    /// Formats a blank device. The caller checked that it is blank.
    fn format(&self, dev: &Path, key: &[u8]) -> impl Future<Output = Result<(), String>> + Send;
    fn open(
        &self,
        dev: &Path,
        name: &str,
        key: &[u8],
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Follows the device after it grew.
    fn resize(&self, name: &str, key: &[u8]) -> impl Future<Output = Result<(), String>> + Send;
    fn close(&self, name: &str) -> impl Future<Output = Result<(), String>> + Send;
    /// The open mappings named [`MAPPING_PREFIX`]`*`, with their size in bytes.
    fn opened(&self) -> impl Future<Output = Result<BTreeMap<String, u64>, String>> + Send;
    /// Where the open mapping of volume `uid` is read and written.
    fn device_of(&self, uid: Uuid) -> PathBuf {
        device(uid)
    }
}

/// `cryptsetup` on block devices.
#[derive(Debug, Clone, Copy, Default)]
pub struct Cryptsetup;

const SYS_BLOCK: &str = "/sys/block";

/// Refuses anything but a block device: a driver could answer with a path to any file.
async fn block_device(dev: &Path) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    let m = tokio::fs::metadata(dev)
        .await
        .map_err(|e| format!("{}: {e}", dev.display()))?;
    if !m.file_type().is_block_device() {
        return Err(format!("{} is not a block device", dev.display()));
    }
    Ok(())
}

/// Whether the first [`LUKS_HEADER_BYTES`] of `dev` are zeros. A shorter device is not blank.
async fn blank(dev: &Path) -> Result<bool, String> {
    let err = |e: std::io::Error| format!("{}: {e}", dev.display());
    let mut f = tokio::fs::File::open(dev).await.map_err(err)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut left = LUKS_HEADER_BYTES;
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want]).await.map_err(err)?;
        if n == 0 {
            return Ok(false);
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

/// The arguments of the node's `luksFormat`, `offset` the data offset in 512-byte sectors. No
/// `--luks2-metadata-size`: cryptsetup's default (16 KiB) puts the two headers where [`luks2`] looks
/// for what a cut format leaves (`format_keeps_the_header_layout_the_reader_expects`).
fn format_args(offset: &str) -> [&str; 20] {
    // The key is 32 random bytes: no slow key derivation is needed.
    [
        "luksFormat",
        "--batch-mode",
        "--type",
        "luks2",
        "--cipher",
        "aes-xts-plain64",
        "--key-size",
        "512",
        "--hash",
        "sha256",
        "--pbkdf",
        "pbkdf2",
        "--pbkdf-force-iterations",
        "1000",
        "--sector-size",
        "512",
        "--offset",
        offset,
        "--key-file",
        "-",
    ]
}

/// [`luks2::slots`] of the header area of `dev`, off the runtime's workers (it reads 16 MiB).
async fn slots(dev: &Path) -> Result<Slots, String> {
    let head = head(dev).await?;
    tokio::task::spawn_blocking(move || luks2::slots(&head))
        .await
        .map_err(|e| format!("{}: reading the header: {e}", dev.display()))
}

/// The first [`LUKS_HEADER_BYTES`] of `dev`, read only.
async fn head(dev: &Path) -> Result<Vec<u8>, String> {
    let err = |e: std::io::Error| format!("{}: {e}", dev.display());
    let mut f = tokio::fs::File::open(dev).await.map_err(err)?;
    let mut buf = vec![0u8; LUKS_HEADER_BYTES as usize];
    f.read_exact(&mut buf).await.map_err(err)?;
    Ok(buf)
}

/// Runs cryptsetup with `key` (if any) on its standard input.
async fn cryptsetup(args: &[&std::ffi::OsStr], key: Option<&[u8]>) -> Result<(), String> {
    use std::process::Stdio;
    let mut child = tokio::process::Command::new("cryptsetup")
        .args(args)
        .stdin(if key.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cryptsetup: {e}"))?;
    if let (Some(key), Some(mut stdin)) = (key, child.stdin.take()) {
        stdin
            .write_all(key)
            .await
            .map_err(|e| format!("cryptsetup: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("cryptsetup: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cryptsetup {}: {}",
            args.first()
                .map(|a| a.to_string_lossy())
                .unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

impl Crypt for Cryptsetup {
    async fn header(&self, dev: &Path) -> Result<Header, String> {
        block_device(dev).await?;
        if blank(dev).await? {
            return Ok(Header::Blank);
        }
        let luks = cryptsetup(
            &[os("isLuks"), os("--type"), os("luks2"), dev.as_os_str()],
            None,
        )
        .await
        .is_ok();
        Ok(if luks { Header::Luks } else { Header::Other })
    }

    async fn key_slots(&self, dev: &Path) -> Result<Slots, String> {
        block_device(dev).await?;
        slots(dev).await
    }

    async fn wipe(&self, dev: &Path) -> Result<(), String> {
        block_device(dev).await?;
        let err = |e: std::io::Error| format!("{}: {e}", dev.display());
        // Exclusive: refused while something holds the device, such as its decrypted mapping.
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::EXCL.bits() as i32)
            .open(dev)
            .await
            .map_err(err)?;
        super::driver::write_zeros(&mut f, 0, LUKS_HEADER_BYTES)
            .await
            .map_err(err)
    }

    async fn format(&self, dev: &Path, key: &[u8]) -> Result<(), String> {
        block_device(dev).await?;
        let offset = (LUKS_HEADER_BYTES / 512).to_string();
        let mut a: Vec<&std::ffi::OsStr> = format_args(&offset).iter().map(|s| os(s)).collect();
        a.push(dev.as_os_str());
        cryptsetup(&a, Some(key)).await
    }

    async fn open(&self, dev: &Path, name: &str, key: &[u8]) -> Result<(), String> {
        block_device(dev).await?;
        cryptsetup(
            &[
                os("open"),
                os("--type"),
                os("luks2"),
                os("--key-file"),
                os("-"),
                dev.as_os_str(),
                os(name),
            ],
            Some(key),
        )
        .await
    }

    async fn resize(&self, name: &str, key: &[u8]) -> Result<(), String> {
        cryptsetup(
            &[os("resize"), os("--key-file"), os("-"), os(name)],
            Some(key),
        )
        .await
    }

    async fn close(&self, name: &str) -> Result<(), String> {
        cryptsetup(&[os("close"), os(name)], None).await
    }

    async fn opened(&self) -> Result<BTreeMap<String, u64>, String> {
        let err = |e: std::io::Error| format!("{SYS_BLOCK}: {e}");
        let mut out = BTreeMap::new();
        let mut entries = tokio::fs::read_dir(SYS_BLOCK).await.map_err(err)?;
        while let Some(e) = entries.next_entry().await.map_err(err)? {
            if !e.file_name().to_string_lossy().starts_with("dm-") {
                continue;
            }
            // A mapping may go away meanwhile.
            let Ok(name) = tokio::fs::read_to_string(e.path().join("dm/name")).await else {
                continue;
            };
            let name = name.trim();
            if !name.starts_with(MAPPING_PREFIX) {
                continue;
            }
            let Ok(sectors) = tokio::fs::read_to_string(e.path().join("size")).await else {
                continue;
            };
            let sectors: u64 = sectors.trim().parse().map_err(|_| "bad size".to_owned())?;
            out.insert(name.to_owned(), sectors.saturating_mul(512));
        }
        Ok(out)
    }
}

/// In-memory encryption for tests, on devices that are files.
#[derive(Debug, Clone, Default)]
pub struct FakeCrypt(Arc<Mutex<FakeState>>);

#[derive(Debug, Default)]
pub struct FakeState {
    /// Formatted devices and their key.
    pub formatted: BTreeMap<PathBuf, Vec<u8>>,
    /// Open mappings and their device.
    pub open: BTreeMap<String, PathBuf>,
    /// Calls that fail.
    pub fail: bool,
    /// Opens that fail.
    pub fail_open: bool,
    /// Formats started, devices wiped, and opens tried.
    pub formats: usize,
    pub wipes: usize,
    pub opens: usize,
    /// While set, a format waits for a permit before it ends.
    pub hold_formats: Option<Arc<tokio::sync::Semaphore>>,
}

impl FakeCrypt {
    pub fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check(&self) -> Result<(), String> {
        if self.state().fail {
            return Err("simulated failure".into());
        }
        Ok(())
    }
}

async fn file_len(dev: &Path) -> Result<u64, String> {
    tokio::fs::metadata(dev)
        .await
        .map(|m| m.len())
        .map_err(|e| format!("{}: {e}", dev.display()))
}

impl Crypt for FakeCrypt {
    async fn header(&self, dev: &Path) -> Result<Header, String> {
        self.check()?;
        if self.state().formatted.contains_key(dev) {
            return Ok(Header::Luks);
        }
        Ok(if blank(dev).await? {
            Header::Blank
        } else {
            Header::Other
        })
    }

    /// A device the fake formatted has a key slot; any other is read.
    async fn key_slots(&self, dev: &Path) -> Result<Slots, String> {
        self.check()?;
        if self.state().formatted.contains_key(dev) {
            return Ok(Slots::KeySlot);
        }
        slots(dev).await
    }

    async fn wipe(&self, dev: &Path) -> Result<(), String> {
        self.check()?;
        let err = |e: std::io::Error| format!("{}: {e}", dev.display());
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .open(dev)
            .await
            .map_err(err)?;
        super::driver::write_zeros(&mut f, 0, LUKS_HEADER_BYTES)
            .await
            .map_err(err)?;
        let mut s = self.state();
        s.formatted.remove(dev);
        s.wipes += 1;
        Ok(())
    }

    async fn format(&self, dev: &Path, key: &[u8]) -> Result<(), String> {
        self.check()?;
        file_len(dev).await?;
        let hold = {
            let mut s = self.state();
            s.formats += 1;
            s.hold_formats.clone()
        };
        if let Some(hold) = hold {
            hold.acquire().await.map_err(|e| e.to_string())?.forget();
        }
        self.state().formatted.insert(dev.to_owned(), key.to_vec());
        Ok(())
    }

    async fn open(&self, dev: &Path, name: &str, key: &[u8]) -> Result<(), String> {
        self.check()?;
        let mut s = self.state();
        s.opens += 1;
        if s.fail_open {
            return Err("simulated failure".into());
        }
        if s.formatted.get(dev).map(Vec::as_slice) != Some(key) {
            return Err("no key slot matches".into());
        }
        s.open.insert(name.to_owned(), dev.to_owned());
        Ok(())
    }

    async fn resize(&self, name: &str, _key: &[u8]) -> Result<(), String> {
        self.check()?;
        if !self.state().open.contains_key(name) {
            return Err("not open".into());
        }
        Ok(())
    }

    async fn close(&self, name: &str) -> Result<(), String> {
        self.check()?;
        self.state().open.remove(name);
        Ok(())
    }

    fn device_of(&self, uid: Uuid) -> PathBuf {
        self.state()
            .open
            .get(&mapping(uid))
            .cloned()
            .unwrap_or_else(|| device(uid))
    }

    async fn opened(&self) -> Result<BTreeMap<String, u64>, String> {
        self.check()?;
        let open: Vec<_> = self.state().open.clone().into_iter().collect();
        let mut out = BTreeMap::new();
        for (name, dev) in open {
            let len = file_len(&dev).await.unwrap_or(0);
            out.insert(name, len.saturating_sub(LUKS_HEADER_BYTES));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The reader's idea of what a cut format leaves ([`luks2::LAYOUT`]) holds only for the
    /// layout the node's format makes.
    #[test]
    fn format_keeps_the_header_layout_the_reader_expects() {
        let offset = (LUKS_HEADER_BYTES / 512).to_string();
        let a = format_args(&offset);
        // Nothing that moves the headers, the key slot area or the data.
        for o in [
            "--luks2-metadata-size",
            "--luks2-keyslots-size",
            "--header",
            "--align-payload",
        ] {
            assert!(!a.contains(&o), "{o}");
        }
        // The data starts at 16 MiB (in 512-byte sectors): the area the reader reads.
        let at = a.iter().position(|&x| x == "--offset").unwrap();
        assert_eq!(a[at + 1], "32768");
        assert_eq!(LUKS_HEADER_BYTES, 16 << 20);
        // Two headers of cryptsetup's default metadata size (16 KiB), one after the other.
        assert_eq!(luks2::LAYOUT[0].0, 0..0x4000);
        assert_eq!(luks2::LAYOUT[1].0, 0x4000..0x8000);
    }

    /// A driver's answer is used only if it is a block device: a file, a directory, a character
    /// device and a path to nothing are refused by every call that reads or writes a device, and a
    /// file stays as it is.
    #[tokio::test]
    async fn only_a_block_device_is_read_formatted_or_opened() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        let content = b"not a volume".to_vec();
        std::fs::write(&file, &content).unwrap();
        let refused = [
            (file.as_path(), "is not a block device"),
            (dir.path(), "is not a block device"),
            (Path::new("/dev/null"), "is not a block device"),
            (Path::new("/nonexistent/device"), "No such file"),
        ];
        let c = Cryptsetup;
        for (dev, why) in refused {
            let key = [7; 32];
            for (call, e) in [
                ("header", c.header(dev).await.unwrap_err()),
                ("key_slots", c.key_slots(dev).await.unwrap_err()),
                ("wipe", c.wipe(dev).await.unwrap_err()),
                ("format", c.format(dev, &key).await.unwrap_err()),
                ("open", c.open(dev, "torngat-test", &key).await.unwrap_err()),
            ] {
                assert!(e.contains(why), "{call} of {}: {e}", dev.display());
            }
        }
        assert_eq!(std::fs::read(&file).unwrap(), content);
    }

    /// A volume's key goes to `cryptsetup` on its standard input, never in its arguments or its
    /// environment: seen by a program of that name put first on the `PATH` of a child of this
    /// test (the environment is the whole process's). `resize` is the call that needs no device;
    /// the other two are given the same way ([`every_key_is_read_from_standard_input`]).
    #[tokio::test]
    async fn a_key_is_given_on_standard_input_only() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "TORNGAT_TEST_CRYPTSETUP";
        const NAME: &str = "storage::crypt::tests::a_key_is_given_on_standard_input_only";
        const KEY: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
        if std::env::var_os(CHILD).is_some() {
            Cryptsetup.resize("torngat-vol-x", KEY).await.unwrap();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let tool = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {0}/args\n/bin/cat /proc/$$/environ > {0}/env\n\
             /bin/cat > {0}/stdin\n",
            dir.path().display()
        );
        std::fs::write(at("cryptsetup"), tool).unwrap();
        std::fs::set_permissions(at("cryptsetup"), PermissionsExt::from_mode(0o755)).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env("PATH", dir.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let args = std::fs::read_to_string(at("args")).unwrap();
        assert_eq!(args, "resize\n--key-file\n-\ntorngat-vol-x\n");
        assert_eq!(std::fs::read(at("stdin")).unwrap(), KEY);
        // The child's own variable is there: the environment was read.
        let env = std::fs::read(at("env")).unwrap();
        let has = |what: &[u8]| env.windows(what.len()).any(|w| w == what);
        assert!(has(CHILD.as_bytes()));
        assert!(!has(KEY) && !has(torngat_pki::hex(KEY).as_bytes()));
    }

    /// Each call that gives `cryptsetup` a key tells it to read one from its standard input
    /// (`--key-file -`), and there is no other call with a key. A source check: `format` and `open`
    /// take a block device, which no unit test has.
    #[test]
    fn every_key_is_read_from_standard_input() {
        let src = include_str!("crypt.rs");
        let (_, src) = src.split_once("impl Crypt for Cryptsetup {").unwrap();
        let (src, _) = src.split_once("\n}\n").unwrap();
        let mut keyed = Vec::new();
        for f in src.split("async fn ").skip(1) {
            let name = f.split('(').next().unwrap();
            let body: String = f.split_whitespace().collect();
            assert_eq!(
                body.contains("key:&[u8]"),
                body.contains("Some(key)"),
                "{name}"
            );
            if body.contains("Some(key)") {
                let given = body.contains(r#"os("--key-file"),os("-"),"#)
                    || body.contains("format_args(&offset)");
                assert!(given, "{name}");
                keyed.push(name);
            }
        }
        assert_eq!(keyed, ["format", "open", "resize"]);
        let format = format_args("32768");
        assert_eq!(format[format.len() - 2..], ["--key-file", "-"]);
    }
}
