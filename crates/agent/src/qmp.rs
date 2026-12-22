//! A small QMP client (blocking; run it off the async runtime).
//!
//! QEMU runs as the instance's user and may be under its guest's control: everything it answers is
//! untrusted. Lines are bounded, every exchange has a timeout, and the peer must be the process
//! the caller expects.

use std::io::{BufRead, BufReader, IoSlice, Write};
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use serde_json::{Value, json};

/// Longest line read from QEMU.
const MAX_LINE: u64 = 1 << 20;

pub struct Qmp {
    /// Written to through `get_ref`.
    reader: BufReader<UnixStream>,
    io_timeout: Duration,
    deadline: Instant,
}

impl std::fmt::Debug for Qmp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Qmp")
    }
}

fn err(m: impl Into<String>) -> std::io::Error {
    std::io::Error::other(m.into())
}

impl Qmp {
    /// Negotiates on a connected `stream`: each read and write within `io_timeout`, the whole
    /// session within `total`. Nothing is sent unless the other end is process `pid` and not root.
    pub fn new(
        stream: UnixStream,
        pid: i32,
        io_timeout: Duration,
        total: Duration,
    ) -> std::io::Result<Self> {
        stream.set_nonblocking(false)?;
        let peer = rustix::net::sockopt::socket_peercred(&stream)?;
        if pid <= 0 || peer.pid.as_raw_nonzero().get() != pid || peer.uid.is_root() {
            return Err(err("the QMP socket is not the instance's own"));
        }
        let mut qmp = Self {
            reader: BufReader::new(stream),
            io_timeout,
            deadline: Instant::now() + total,
        };
        qmp.line()?; // greeting
        qmp.execute("qmp_capabilities", None)?;
        Ok(qmp)
    }

    /// Bounds the next read and write by the time left: a peer that answers a byte at a time
    /// cannot stretch the session.
    fn timeouts(&self) -> std::io::Result<()> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(err("QMP: timed out"));
        }
        let t = Some(left.min(self.io_timeout));
        let s = self.reader.get_ref();
        s.set_read_timeout(t)?;
        s.set_write_timeout(t)
    }

    fn line(&mut self) -> std::io::Result<Value> {
        let mut buf = Vec::new();
        loop {
            self.timeouts()?;
            let got = self.reader.fill_buf()?;
            if got.is_empty() {
                return Err(err("QMP: connection closed"));
            }
            let (n, end) = match got.iter().position(|&b| b == b'\n') {
                Some(i) => (i + 1, true),
                None => (got.len(), false),
            };
            buf.extend_from_slice(&got[..n]);
            self.reader.consume(n);
            if buf.len() as u64 > MAX_LINE {
                return Err(err("QMP: line too long"));
            }
            if end {
                return serde_json::from_slice(&buf).map_err(|_| err("QMP: not JSON"));
            }
        }
    }

    /// Runs `command` and returns its result; QEMU's error is returned as text.
    pub fn execute(&mut self, command: &str, arguments: Option<Value>) -> std::io::Result<Value> {
        self.send(command, arguments, None)
    }

    /// Like [`execute`](Self::execute), passing `fd` along (SCM_RIGHTS), e.g. for `add-fd`.
    pub fn execute_with_fd(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        fd: BorrowedFd<'_>,
    ) -> std::io::Result<Value> {
        self.send(command, arguments, Some(fd))
    }

    fn send(
        &mut self,
        command: &str,
        arguments: Option<Value>,
        fd: Option<BorrowedFd<'_>>,
    ) -> std::io::Result<Value> {
        let mut msg = match arguments {
            Some(a) => json!({ "execute": command, "arguments": a }),
            None => json!({ "execute": command }),
        }
        .to_string();
        msg.push('\n');
        let mut rest = msg.as_bytes();
        self.timeouts()?;
        if let Some(fd) = fd {
            let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let fds = [fd];
            if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(err("QMP: cannot pass the descriptor"));
            }
            let sent = rustix::net::sendmsg(
                self.reader.get_ref(),
                &[IoSlice::new(rest)],
                &mut control,
                SendFlags::NOSIGNAL,
            )?;
            rest = &rest[sent..];
        }
        while !rest.is_empty() {
            self.timeouts()?;
            match self.reader.get_ref().write(rest) {
                Ok(0) => return Err(err("QMP: connection closed")),
                Ok(n) => rest = &rest[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        loop {
            let reply = self.line()?;
            // Events can come before the answer.
            if reply.get("event").is_some() {
                continue;
            }
            if let Some(r) = reply.get("return") {
                return Ok(r.clone());
            }
            let desc = reply
                .pointer("/error/desc")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(err(format!("qmp {command}: {desc}")));
        }
    }
}
#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::fs::File;
    use std::io::{IoSliceMut, Read};
    use std::os::unix::fs::MetadataExt;
    use std::thread::JoinHandle;

    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

    /// What the agent sent a [`fake`] QEMU: each command, with the file passed along if any.
    pub(crate) type Sent = Vec<(Value, Option<File>)>;

    /// This process, which is both ends of the tests' sockets.
    fn me() -> i32 {
        std::process::id().try_into().unwrap()
    }

    /// As root the peer of a test is root, which is refused.
    pub(crate) fn as_root() -> bool {
        std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
    }

    /// One command from `s`, with the file passed along; `None` at its end.
    fn command(s: &UnixStream) -> Option<(Value, Option<File>)> {
        let (mut line, mut file) = (Vec::new(), None);
        while line.last() != Some(&b'\n') {
            let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let mut buf = [0; 4096];
            let iov = &mut [IoSliceMut::new(&mut buf)];
            let n = rustix::net::recvmsg(s, iov, &mut control, RecvFlags::empty())
                .ok()?
                .bytes;
            if n == 0 {
                return None;
            }
            for m in control.drain() {
                if let RecvAncillaryMessage::ScmRights(mut fds) = m {
                    file = fds.next().map(File::from);
                }
            }
            line.extend_from_slice(&buf[..n]);
        }
        Some((serde_json::from_slice(&line).unwrap(), file))
    }

    /// A session with a QEMU that answers each command with `answer(command)`. The handle gives
    /// what it was sent (but the negotiation), once the session is dropped.
    pub(crate) fn fake(answer: impl Fn(&str) -> Value + Send + 'static) -> (Qmp, JoinHandle<Sent>) {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let qemu = std::thread::spawn(move || {
            theirs.write_all(b"{\"QMP\": {}}\n").unwrap();
            let mut sent = Sent::new();
            while let Some((c, file)) = command(&theirs) {
                let r = json!({ "return": answer(c["execute"].as_str().unwrap()) });
                // The session may be over.
                let _ = theirs.write_all(format!("{r}\n").as_bytes());
                sent.push((c, file));
            }
            assert_eq!(sent.remove(0).0["execute"], "qmp_capabilities");
            sent
        });
        let (io, total) = (Duration::from_secs(5), Duration::from_secs(10));
        (Qmp::new(ours, me(), io, total).unwrap(), qemu)
    }

    /// Nothing is sent to a peer that is not the process expected, or is root.
    #[test]
    fn a_peer_that_is_not_the_unit_s_process_is_sent_nothing() {
        let second = Duration::from_secs(1);
        for (pid, refused) in [(me() + 1, true), (0, true), (-1, true), (me(), as_root())] {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            theirs
                .write_all(b"{\"QMP\": {}}\n{\"return\": {}}\n")
                .unwrap();
            let r = Qmp::new(ours, pid, second, second);
            assert_eq!(r.is_err(), refused, "{pid}");
            if let Err(e) = r {
                assert!(e.to_string().contains("not the instance's own"), "{e}");
                theirs.set_read_timeout(Some(second)).unwrap();
                // Closed, or reset (the greeting was not read), with nothing sent.
                assert!(!matches!(theirs.read(&mut [0; 64]), Ok(n) if n > 0));
            }
        }
    }

    /// A QEMU that takes no more commands does not hold the agent.
    #[test]
    fn a_command_that_qemu_does_not_take_times_out() {
        if as_root() {
            return;
        }
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs
            .write_all(b"{\"QMP\": {}}\n{\"return\": {}}\n")
            .unwrap();
        let (io, total) = (Duration::from_millis(100), Duration::from_secs(60));
        let mut q = Qmp::new(ours, me(), io, total).unwrap();
        let (done, ended) = std::sync::mpsc::channel();
        // More than the socket holds.
        std::thread::spawn(move || {
            let _ = done.send(q.execute("x", Some(json!("x".repeat(16 << 20)))).is_err());
        });
        assert_eq!(ended.recv_timeout(total / 2), Ok(true));
        drop(theirs);
    }

    /// A QEMU taken over by its guest neither fills the agent's memory nor holds it: a line has
    /// a bound, each read a timeout, and the session one that slow answers do not move.
    #[test]
    fn qemu_s_answers_are_bounded_in_size_and_time() {
        if as_root() {
            return;
        }
        let (ms, long) = (Duration::from_millis, Duration::from_secs(60));
        let refused = |io, total, talk: fn(UnixStream)| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            std::thread::spawn(move || talk(theirs));
            let begun = Instant::now();
            let e = Qmp::new(ours, me(), io, total).unwrap_err();
            assert!(begun.elapsed() < long / 2, "{e}: {:?}", begun.elapsed());
            e.to_string()
        };
        // Longer than a line may be, then its end: refused for its size, not for what it says.
        let e = refused(long, long, |mut s| {
            let _ = s.write_all(&vec![b' '; 1 << 20]);
            let _ = s.write_all(b"{}\n");
        });
        assert!(e.contains("line too long"), "{e}");
        // Nothing at all: the timeout of one read.
        refused(ms(100), long, |s| {
            std::thread::sleep(Duration::from_secs(60));
            drop(s);
        });
        // A byte at a time, each well within a read's timeout: the session's.
        refused(long, ms(300), |mut s| {
            while s.write_all(b" ").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
    }
}
