//! The socket systemd passes as standard input, taken by the agent. Its own test program: the
//! test starts processes, and a process started from a test program holds a copy of every
//! descriptor of that program until it executes its own (#139). In `socket.rs`, where tests read
//! on paused time until the agent closes their connection, such a copy holds the end of the
//! connection back past the agent's close; the runtime, idle meanwhile, moves its clock on to
//! the test's next timer, and the test failed with `Elapsed`.

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

type Res = Result<(), Box<dyn std::error::Error>>;

/// A temporary directory of the test's user alone (mode 0700, whatever the umask), as the
/// socket's directory must be.
fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

/// A socket as `torngatd.socket` makes it on a node: bound at the path, given mode `mode`,
/// listening.
fn made_by_systemd(dir: &Path, mode: u32) -> std::io::Result<std::os::unix::net::UnixListener> {
    let path = dir.join("agent.sock");
    let l = std::os::unix::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok(l)
}

/// Q58 b: the socket systemd passes as standard input is taken, and standard input becomes
/// `/dev/null`, so that no program the agent starts inherits it; the descriptor taken is
/// close-on-exec. Standard input that is not a listening socket is left alone. Run in a child
/// process of this test (standard input is the process's).
#[test]
fn the_socket_passed_as_standard_input_is_taken_and_not_inherited() -> Res {
    const CHILD: &str = "TORNGAT_TEST_STDIN_SOCKET";
    const NAME: &str = "the_socket_passed_as_standard_input_is_taken_and_not_inherited";
    if let Some(want) = std::env::var_os(CHILD) {
        let taken = torngat_local::server::take_stdin_socket()?;
        if want == "none" || want == "connected" {
            assert!(taken.is_none());
            // Left as it was: a connected socket (SSH gives one) stays standard input.
            let stdin = rustix::net::sockopt::socket_type(std::io::stdin());
            assert_eq!(stdin.is_ok(), want == "connected");
            return Ok(());
        }
        let taken = taken.ok_or("no socket taken")?;
        let flags = rustix::io::fcntl_getfd(&taken)?;
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        assert!(rustix::net::sockopt::socket_acceptconn(&taken)?);
        let stdin = std::fs::metadata("/proc/self/fd/0")?;
        assert!(
            stdin.file_type().is_char_device()
                && stdin.rdev() == std::fs::metadata("/dev/null")?.rdev(),
            "standard input is not /dev/null"
        );
        return Ok(());
    }
    let dir = private_tempdir()?;
    let l = made_by_systemd(dir.path(), 0o660)?;
    for (stdin, want) in [
        (
            std::process::Stdio::from(std::os::fd::OwnedFd::from(l)),
            "socket",
        ),
        (std::process::Stdio::null(), "none"),
        (
            std::process::Stdio::from(std::os::fd::OwnedFd::from(
                std::os::unix::net::UnixStream::pair()?.0,
            )),
            "connected",
        ),
    ] {
        let out = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, want)
            .stdin(stdin)
            .output()?;
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{want}: {said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(said.contains("1 passed"), "{want}: {said}");
    }
    Ok(())
}
