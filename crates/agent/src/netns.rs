//! Work inside a network namespace that `ip netns add` made, without `ip netns exec` (#144,
//! owner's decision Q72 a).
//!
//! `ip netns exec` unshares a mount namespace, makes `/` a slave and mounts a new sysfs: the mount
//! rules it needs would also let the agent replace its read-only `/sys` with a writable one. Here
//! the agent enters the namespace itself: a thread of its own opens `/run/netns/<name>`, joins
//! that network namespace (`setns`, `CLONE_NEWNET`; network only, the mount namespace stays the
//! unit's) and then does one piece of work, a program started from it (a child takes its
//! parent thread's namespaces) or writes under `/proc/sys/net` (they act on the writing thread's
//! namespace). The thread ends with that work: nothing else ever runs on it, and no other thread
//! of the agent changes namespace. The thread is a plain one, not one of the runtime's pools,
//! which reuse their threads.

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

/// Where `ip netns` keeps its namespaces.
const NETNS_DIR: &str = "/run/netns";
/// Where a network namespace's sysctls are, for the thread that is in it.
const PROC_SYS_NET: &str = "/proc/sys/net";

/// The file of the namespace `name` of `ip netns`: a name that cannot leave its directory.
fn path(name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(format!("{name:?}: not a network namespace name"));
    }
    Ok(Path::new(NETNS_DIR).join(name))
}

/// Joins, on the calling thread only, the network namespace whose file is `ns`. Refused unless it
/// is a network namespace.
fn enter(ns: &Path) -> Result<(), String> {
    let file = std::fs::File::open(ns).map_err(|e| format!("{}: {e}", ns.display()))?;
    rustix::thread::move_into_link_name_space(
        file.as_fd(),
        Some(rustix::thread::LinkNameSpaceType::Network),
    )
    .map_err(|e| format!("{}: {e}", ns.display()))
}

/// Runs `work` on a thread of its own, once that thread is in the network namespace whose file
/// is `ns`; `work` does not run if it could not enter it. The thread ends with `work`.
async fn on_thread_in<T: Send + 'static>(
    ns: PathBuf,
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("tg-netns".into())
        .spawn(move || {
            let _ = tx.send(enter(&ns).and_then(|()| work()));
        })
        .map_err(|e| format!("no thread to enter the namespace: {e}"))?;
    rx.await
        .map_err(|_| "the namespace's thread ended without an answer".to_owned())?
}

/// Starts `cmd` in the network namespace `name` of `ip netns`. Only its start is on the
/// namespace's thread; the caller waits for it as for any child.
pub(crate) async fn spawn(
    name: &str,
    mut cmd: tokio::process::Command,
) -> Result<tokio::process::Child, String> {
    // The child is the runtime's to reap, also when started from another thread.
    let runtime = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    on_thread_in(path(name)?, move || {
        let _in_runtime = runtime.enter();
        cmd.spawn().map_err(|e| e.to_string())
    })
    .await
}

/// Writes `settings` (a file under `/proc/sys/net`, as `ipv4/ip_forward`, and its value) in the
/// network namespace `name` of `ip netns`, in order; stops at the first that fails.
pub(crate) async fn sysctl(name: &str, settings: &[(&str, &str)]) -> Result<(), String> {
    let files = settings
        .iter()
        .map(|(key, value)| Ok((sysctl_file(key)?, (*value).to_owned())))
        .collect::<Result<Vec<_>, String>>()?;
    on_thread_in(path(name)?, move || {
        files
            .iter()
            .try_for_each(|(file, value)| write_sysctl(file, value))
    })
    .await
}

/// Writes `value` to the sysctl `file`, as `sysctl(8)` does: never made, never truncated.
fn write_sysctl(file: &Path, value: &str) -> Result<(), String> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .open(file)
        .and_then(|mut f| f.write_all(value.as_bytes()))
        .map_err(|e| format!("{}: {e}", file.display()))
}

/// The file of a network sysctl: one that cannot leave `/proc/sys/net`.
fn sysctl_file(key: &str) -> Result<PathBuf, String> {
    let fine = key.split('/').all(|part| !matches!(part, "" | "." | "..")) && !key.contains('\0');
    fine.then(|| Path::new(PROC_SYS_NET).join(key))
        .ok_or_else(|| format!("{key:?}: not a network sysctl"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_namespace_name_stays_in_its_directory() {
        assert_eq!(
            path("tgr-2d3e4f5a6b").unwrap(),
            Path::new("/run/netns/tgr-2d3e4f5a6b")
        );
        for bad in ["", ".", "..", "../x", "a/b", "/run/netns/x", "a\0b"] {
            assert!(path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_sysctl_stays_under_proc_sys_net() {
        assert_eq!(
            sysctl_file("ipv4/ip_forward").unwrap(),
            Path::new("/proc/sys/net/ipv4/ip_forward")
        );
        for bad in [
            "",
            "/ipv4/ip_forward",
            "ipv4//ip_forward",
            "ipv4/",
            "../kernel/panic",
            "ipv4/../../kernel/panic",
            "./ipv4/ip_forward",
            "ipv4/ip\0forward",
        ] {
            assert!(sysctl_file(bad).is_err(), "{bad:?}");
        }
    }

    /// Nothing runs when the namespace cannot be entered: one that is not there, or a file that
    /// is not a network namespace (refused by the kernel, without `CAP_SYS_ADMIN` or with it).
    #[tokio::test]
    async fn work_does_not_run_outside_its_namespace() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_namespace = dir.path().join("plain");
        std::fs::write(&not_a_namespace, b"").unwrap();
        for ns in [dir.path().join("absent"), not_a_namespace] {
            let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = ran.clone();
            let e = on_thread_in(ns.clone(), move || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await
            .unwrap_err();
            assert!(e.contains(&ns.display().to_string()), "{e}");
            assert!(!ran.load(std::sync::atomic::Ordering::SeqCst), "{e}");
        }
    }

    /// As `sysctl(8)`: a sysctl the kernel does not have is an error, never a file made.
    #[test]
    fn a_sysctl_is_written_only_if_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("absent");
        let e = write_sysctl(&absent, "1").unwrap_err();
        assert!(e.contains(&absent.display().to_string()), "{e}");
        assert!(!absent.exists());
        let there = dir.path().join("there");
        std::fs::write(&there, "10").unwrap();
        write_sysctl(&there, "1").unwrap();
        // Not truncated: a plain file keeps the old value's tail. A sysctl file takes the one
        // write whole, so "1" is what the kernel reads there.
        assert_eq!(std::fs::read_to_string(&there).unwrap(), "10");
    }

    /// A bad name or sysctl is refused before any thread enters anything.
    #[tokio::test]
    async fn bad_names_are_refused() {
        let cmd = tokio::process::Command::new("/bin/true");
        assert!(
            spawn("../x", cmd)
                .await
                .unwrap_err()
                .contains("not a network namespace")
        );
        assert!(
            sysctl("tg-egress", &[("../../kernel/panic", "0")])
                .await
                .unwrap_err()
                .contains("not a network sysctl")
        );
    }
}
