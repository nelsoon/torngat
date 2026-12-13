//! A line the operator types that must not be shown: the recovery code of `restore` (#349).

use std::io::BufRead;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::termios::{LocalModes, OptionalActions, Termios, isatty, tcgetattr, tcsetattr};
use zeroize::Zeroizing;

use crate::Res;

/// Reads a line from `input`, whose file is `term`. When `term` is a terminal, its echo is off
/// while the line is read (the newline alone is shown) and its settings are put back after, read
/// or not; from a pipe or a file the line is read as is.
///
/// A Ctrl-C while it reads is not caught (owner's decision Q191 a): it ends the process with the
/// echo still off; bash puts its terminal back for a job a signal ended, other shells need
/// `stty echo`. A Ctrl-Z then `fg` gets the shell's settings back, the echo on, for the rest.
pub(crate) fn read_hidden(term: impl AsFd, input: &mut impl BufRead) -> Res<Zeroizing<String>> {
    let term = term.as_fd();
    let _echo_off = if isatty(term) {
        Some(EchoOff::new(term)?)
    } else {
        None
    };
    let mut s = Zeroizing::new(String::with_capacity(256));
    input.read_line(&mut s)?;
    Ok(s)
}

/// A terminal's echo turned off, and its settings as they were before, put back on drop.
struct EchoOff<'a> {
    term: BorrowedFd<'a>,
    before: Termios,
}

impl<'a> EchoOff<'a> {
    fn new(term: BorrowedFd<'a>) -> Res<Self> {
        let before = tcgetattr(term)?;
        let mut quiet = before.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        quiet.local_modes.insert(LocalModes::ECHONL);
        tcsetattr(term, OptionalActions::Now, &quiet)?;
        Ok(Self { term, before })
    }
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        if let Err(e) = tcsetattr(self.term, OptionalActions::Now, &self.before) {
            eprintln!(
                "warning: the terminal's settings could not be put back ({e}): run `stty sane`"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::fs::File;
    use std::io::{BufReader, Read, Write};
    use std::time::{Duration, Instant};

    use rustix::pty::OpenptFlags;
    use rustix::termios::{ControlModes, InputModes, LocalModes, OutputModes, Termios, tcgetattr};

    use super::*;

    /// A pseudo-terminal: its master (the operator's side) and its slave (what `restore` reads).
    fn pty() -> (File, File) {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        let master = rustix::pty::openpt(flags).unwrap();
        rustix::pty::grantpt(&master).unwrap();
        rustix::pty::unlockpt(&master).unwrap();
        let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).unwrap();
        (File::from(master), File::from(slave))
    }

    fn modes(t: &Termios) -> Modes {
        (
            t.input_modes,
            t.output_modes,
            t.control_modes,
            t.local_modes,
        )
    }

    type Modes = (InputModes, OutputModes, ControlModes, LocalModes);

    /// What [`type_on_a_terminal`] saw.
    struct Typed {
        read: Result<Zeroizing<String>, String>,
        /// What the terminal showed, up to the first newline.
        shown: Vec<u8>,
        before: Modes,
        after: Modes,
    }

    /// Waits until `done`, at most 30 s; past that, fails saying `what`.
    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "{what} (30 s)");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Types `typed` on a new terminal while `read_hidden` reads it.
    fn type_on_a_terminal(typed: &[u8]) -> Typed {
        let (mut master, slave) = pty();
        let before = modes(&tcgetattr(&slave).unwrap());
        assert!(before.3.contains(LocalModes::ECHO), "a new terminal echoes");
        let term = slave.try_clone().unwrap();
        let reading = std::thread::spawn(move || {
            let mut input = BufReader::new(&term);
            read_hidden(&term, &mut input).map_err(|e| e.to_string())
        });
        // Typed only once the read has turned the echo off: never before, so that a slow start
        // cannot pass for a code shown.
        until(
            "echo was never turned off: the code would be shown as it is typed",
            || {
                assert!(
                    !reading.is_finished(),
                    "the read ended before the echo was turned off"
                );
                !tcgetattr(&slave)
                    .unwrap()
                    .local_modes
                    .contains(LocalModes::ECHO)
            },
        );
        master.write_all(typed).unwrap();
        until("the read never ended", || reading.is_finished());
        let read = reading.join().unwrap();
        // The newline is shown either way: echoed, or alone.
        rustix::io::ioctl_fionbio(&master, true).unwrap();
        let mut shown = Vec::new();
        let mut buf = [0u8; 256];
        until("the terminal showed no newline", || {
            match master.read(&mut buf) {
                Ok(n) => {
                    assert!(n > 0, "the terminal closed");
                    shown.extend_from_slice(&buf[..n]);
                }
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{e}"),
            }
            shown.contains(&b'\n')
        });
        let after = modes(&tcgetattr(&slave).unwrap());
        Typed {
            read,
            shown,
            before,
            after,
        }
    }

    /// #349: a recovery code typed on a terminal is read, not shown (the newline is), and the
    /// terminal's settings are as they were once it is read.
    #[test]
    fn a_code_typed_on_a_terminal_is_not_echoed_and_the_terminal_is_put_back() {
        let t = type_on_a_terminal(b"secret-code\n");
        assert_eq!(t.read.unwrap().as_str(), "secret-code\n");
        assert!(
            !t.shown.windows(6).any(|w| w == b"secret"),
            "the code was shown: {:?}",
            String::from_utf8_lossy(&t.shown)
        );
        assert_eq!(t.after, t.before, "settings put back");
    }

    /// #349: a read that fails (here, a line that is not UTF-8) puts the terminal back too.
    #[test]
    fn a_failed_read_on_a_terminal_puts_it_back() {
        let t = type_on_a_terminal(b"\xff\xfe\n");
        assert!(t.read.is_err(), "a line that is not UTF-8 is refused");
        assert_eq!(t.after, t.before, "settings put back");
    }

    /// #349: from a pipe the code is read as before, one line, the rest left for what follows
    /// (a terminal's settings asked of a pipe would fail).
    #[test]
    fn a_code_from_a_pipe_is_read_as_is() {
        let (r, mut w) = std::io::pipe().unwrap();
        w.write_all(b"secret-code\nyes\n").unwrap();
        drop(w);
        let mut input = BufReader::new(&r);
        let code = read_hidden(&r, &mut input).unwrap();
        assert_eq!(code.as_str(), "secret-code\n");
        let mut rest = String::new();
        input.read_line(&mut rest).unwrap();
        assert_eq!(rest, "yes\n");
    }
}
