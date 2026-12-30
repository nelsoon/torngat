//! The node key in a process of its own (feature `tpm`).
//!
//! The TPM library opens the TPM device without close-on-exec, so a process that holds it hands
//! it to every program it starts. `torngatd run` starts many (lvm, cryptsetup, systemctl, QEMU
//! units through systemd): it never opens the TPM. It starts `torngatd tpm-helper` instead, a
//! child that alone loads the node key and signs with it, and that starts nothing.
//!
//! They talk over the child's standard input and output, in frames: one byte of kind, four of
//! length (big endian), then the bytes. The first request loads the key blob; each next one signs
//! a message, loads the attestation key's blob, or quotes PCR 7 and PCR 11 with that key over a
//! nonce (boot attestation; the parent reads the boot event log itself). The child ends when its input
//! closes (the parent is gone).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, PoisonError};

use tss_esapi::structures::Public;
use tss_esapi::traits::UnMarshall;

use crate::tpm::{BootQuote, TpmError, TpmKey, point_of};

/// Load a key blob (request); its marshalled public part (answer).
const LOAD: u8 = b'L';
const LOADED: u8 = b'K';
/// Sign a message (request); a DER ECDSA signature (answer).
const SIGN: u8 = b'S';
const SIGNED: u8 = b'G';
/// Load the attestation key's blob (request); done (answer, empty).
const LOAD_AK: u8 = b'A';
const AK_LOADED: u8 = b'a';
/// Quote PCR 7 and PCR 11 over a nonce (request); the quote ([`encode_quote`], answer).
const QUOTE: u8 = b'Q';
const QUOTED: u8 = b'q';
/// Failed (answer): the reason, as text.
const FAILED: u8 = b'E';
/// Largest frame either side accepts: key blobs and TLS messages are far smaller.
const MAX_FRAME: usize = 64 * 1024;

fn io(e: std::io::Error) -> TpmError {
    TpmError::Helper(e.to_string())
}

fn write_frame(w: &mut impl Write, kind: u8, body: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(body.len())
        .ok()
        .filter(|n| *n as usize <= MAX_FRAME)
        .ok_or_else(|| std::io::Error::other("frame too large"))?;
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&head)?;
    w.write_all(body)?;
    w.flush()
}

/// The next frame, or `None` at the end of the input (between frames: one cut short is an error).
fn read_frame(r: &mut impl Read) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    loop {
        match r.read(&mut head[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    r.read_exact(&mut head[1..])?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body)?;
    Ok(Some((head[0], body)))
}

/// A quote in a frame: each part with a 16-bit length (big endian), in [`BootQuote`]'s order.
fn encode_quote(q: &BootQuote) -> Result<Vec<u8>, TpmError> {
    let mut v = Vec::new();
    for part in [
        q.quote.as_slice(),
        &q.signature,
        &q.pcr7,
        &q.pcr11,
        &q.ak_public,
    ] {
        let n =
            u16::try_from(part.len()).map_err(|_| TpmError::Helper("quote too large".into()))?;
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(part);
    }
    Ok(v)
}

fn decode_quote(b: &[u8]) -> Result<BootQuote, TpmError> {
    let bad = || TpmError::Helper("malformed quote".into());
    let mut rest = b;
    let mut take = || -> Result<Vec<u8>, TpmError> {
        let (n, tail) = rest.split_first_chunk::<2>().ok_or_else(bad)?;
        let n = usize::from(u16::from_be_bytes(*n));
        let part = tail.get(..n).ok_or_else(bad)?;
        rest = &tail[n..];
        Ok(part.to_vec())
    };
    let (quote, signature, pcr7, pcr11, ak_public) = (take()?, take()?, take()?, take()?, take()?);
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok(BootQuote {
        quote,
        signature,
        pcr7: pcr7.try_into().map_err(|_| bad())?,
        pcr11: pcr11.try_into().map_err(|_| bad())?,
        ak_public,
    })
}

/// The helper's side: answers requests on `rx` with the TPM at `tcti` until `rx` ends.
pub fn serve(tcti: &str, mut rx: impl Read, mut tx: impl Write) -> Result<(), TpmError> {
    let mut key: Option<TpmKey> = None;
    while let Some((kind, body)) = read_frame(&mut rx).map_err(io)? {
        let answer = match (kind, &key) {
            (LOAD, None) => TpmKey::load(tcti, &body).and_then(|k| {
                let public = k.public_marshalled()?;
                key = Some(k);
                Ok((LOADED, public))
            }),
            (SIGN, Some(k)) => k.sign(&body).map(|s| (SIGNED, s)),
            (LOAD_AK, Some(k)) => k.load_ak(&body).map(|()| (AK_LOADED, Vec::new())),
            (QUOTE, Some(k)) => k
                .quote(&body)
                .and_then(|q| encode_quote(&q))
                .map(|q| (QUOTED, q)),
            _ => Err(TpmError::Other("unexpected request".into())),
        };
        match answer {
            Ok((kind, out)) => write_frame(&mut tx, kind, &out),
            // A damaged blob stays recognizable to the parent.
            Err(TpmError::BadBlob) => write_frame(&mut tx, FAILED, b"bad blob"),
            Err(e) => write_frame(&mut tx, FAILED, e.to_string().as_bytes()),
        }
        .map_err(io)?;
    }
    Ok(())
}

/// One request, one answer.
fn call(
    rx: &mut impl Read,
    tx: &mut impl Write,
    kind: u8,
    body: &[u8],
    want: u8,
) -> Result<Vec<u8>, TpmError> {
    // Not the helper's fault: it stays.
    if body.len() > MAX_FRAME {
        return Err(TpmError::Other("message too large".into()));
    }
    write_frame(tx, kind, body).map_err(io)?;
    match read_frame(rx).map_err(io)? {
        Some((k, out)) if k == want => Ok(out),
        Some((FAILED, why)) if why == b"bad blob" => Err(TpmError::BadBlob),
        Some((FAILED, why)) => Err(TpmError::Other(String::from_utf8_lossy(&why).into_owned())),
        Some(_) => Err(TpmError::Helper("unexpected answer".into())),
        None => Err(TpmError::Helper("gone".into())),
    }
}

struct Conn {
    child: Child,
    tx: ChildStdin,
    rx: ChildStdout,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The node key, held by a helper process. Signing is serialized; a helper that dies is started
/// again on the next signature.
pub struct TpmHelper {
    exe: PathBuf,
    tcti: String,
    blob: Vec<u8>,
    /// The attestation key's blob, once given ([`TpmHelper::load_ak`]): loaded again into a
    /// helper started again.
    ak: Mutex<Option<Vec<u8>>>,
    /// Marshalled `TPMT_PUBLIC`, as the helper first gave it: a restarted helper must agree.
    public: Vec<u8>,
    /// Uncompressed SEC1 point.
    point: Vec<u8>,
    conn: Mutex<Option<Conn>>,
}

impl std::fmt::Debug for TpmHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmHelper")
            .field("tcti", &self.tcti)
            .finish_non_exhaustive()
    }
}

/// Starts `exe tpm-helper --tcti TCTI` and loads `blob` into it.
fn connect(exe: &Path, tcti: &str, blob: &[u8]) -> Result<(Conn, Vec<u8>), TpmError> {
    use std::os::unix::process::CommandExt as _;
    let mut child = Command::new(exe)
        // Seen as `torngatd tpm-helper`, also when started through `/proc/self/exe`.
        .arg0("torngatd")
        .args(["tpm-helper", "--tcti", tcti])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(io)?;
    let (Some(tx), Some(rx)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(TpmError::Helper("no pipes".into()));
    };
    let mut conn = Conn { child, tx, rx };
    let public = call(&mut conn.rx, &mut conn.tx, LOAD, blob, LOADED)?;
    Ok((conn, public))
}

impl TpmHelper {
    /// Starts a helper (this program, `exe`: `/proc/self/exe`, the same program even once updated
    /// on disk) with the TPM at `tcti` and the key blob `blob`.
    pub fn start(exe: &Path, tcti: &str, blob: &[u8]) -> Result<Self, TpmError> {
        let (conn, public) = connect(exe, tcti, blob)?;
        let parsed = Public::unmarshall(&public)?;
        Ok(Self {
            exe: exe.to_owned(),
            tcti: tcti.to_owned(),
            blob: blob.to_vec(),
            ak: Mutex::new(None),
            point: point_of(&parsed)?,
            public,
            conn: Mutex::new(Some(conn)),
        })
    }

    /// The key's public part as the TPM describes it (marshalled `TPMT_PUBLIC`).
    pub fn public_marshalled(&self) -> &[u8] {
        &self.public
    }

    /// Signs SHA-256(`msg`); returns a DER ECDSA signature. A helper that died is started again
    /// (once per signature).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, TpmError> {
        self.request(SIGN, msg, SIGNED)
    }

    /// Loads the attestation key saved at join (its blob) into the helper, and again into any
    /// helper started later.
    pub fn load_ak(&self, blob: &[u8]) -> Result<(), TpmError> {
        let mut g = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = g.as_mut() {
            call(&mut c.rx, &mut c.tx, LOAD_AK, blob, AK_LOADED)?;
        }
        *self.ak.lock().unwrap_or_else(PoisonError::into_inner) = Some(blob.to_vec());
        Ok(())
    }

    /// Quotes PCR 7 and PCR 11 with the attestation key over `nonce` (see [`TpmKey::quote`]).
    pub fn quote(&self, nonce: &[u8]) -> Result<BootQuote, TpmError> {
        decode_quote(&self.request(QUOTE, nonce, QUOTED)?)
    }

    /// One request to the helper; one that died is started again (once per request), with the
    /// node key and, if it was given, the attestation key.
    fn request(&self, kind: u8, body: &[u8], want: u8) -> Result<Vec<u8>, TpmError> {
        let mut g = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut again = true;
        loop {
            if g.is_none() {
                let (mut conn, public) = connect(&self.exe, &self.tcti, &self.blob)?;
                if public != self.public {
                    return Err(TpmError::Helper("the key changed".into()));
                }
                // The node key works without it: a refused attestation key fails quotes only.
                let ak = self
                    .ak
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(ak) = ak
                    && let Err(e) = call(&mut conn.rx, &mut conn.tx, LOAD_AK, &ak, AK_LOADED)
                {
                    tracing::warn!(error = %e, "the restarted TPM helper refused the attestation key");
                }
                *g = Some(conn);
            }
            let Some(c) = g.as_mut() else {
                return Err(TpmError::Helper("not running".into()));
            };
            match call(&mut c.rx, &mut c.tx, kind, body, want) {
                // One that cannot be talked to any more is replaced; one that answered with a
                // failure is fine.
                Err(TpmError::Helper(e)) => {
                    *g = None;
                    if !std::mem::take(&mut again) {
                        return Err(TpmError::Helper(e));
                    }
                }
                r => return r,
            }
        }
    }

    /// A CSR (DER) for this key.
    pub fn csr(&self) -> Result<Vec<u8>, TpmError> {
        crate::tpm::csr_of(self)
    }

    /// The helper's process id, if one runs (for tests).
    #[doc(hidden)]
    pub fn helper_pid(&self) -> Option<u32> {
        let g = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        g.as_ref().map(|c| c.child.id())
    }
}

impl crate::tpm::Sign for TpmHelper {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, TpmError> {
        TpmHelper::sign(self, msg)
    }
}

impl rcgen::PublicKeyData for TpmHelper {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for TpmHelper {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        TpmHelper::sign(self, msg).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn frames_round_trip_and_are_bounded() {
        let mut buf = Vec::new();
        write_frame(&mut buf, SIGN, b"hello").unwrap();
        write_frame(&mut buf, LOAD, b"").unwrap();
        let mut r = buf.as_slice();
        assert_eq!(read_frame(&mut r).unwrap(), Some((SIGN, b"hello".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), Some((LOAD, vec![])));
        assert_eq!(read_frame(&mut r).unwrap(), None);
        assert!(write_frame(&mut Vec::new(), SIGN, &vec![0; MAX_FRAME + 1]).is_err());
        let mut big = vec![SIGN];
        big.extend_from_slice(&u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes());
        assert!(read_frame(&mut big.as_slice()).is_err());
        // Cut short: an error, not a silent end.
        assert!(read_frame(&mut &buf[..7]).is_err());
        // In the header too.
        assert!(read_frame(&mut &buf[..3]).is_err());
    }

    #[test]
    fn a_quote_crosses_the_pipe_whole_and_bounded() {
        let q = BootQuote {
            quote: vec![1; 145],
            signature: vec![2; 72],
            pcr7: [7; 32],
            pcr11: [11; 32],
            ak_public: vec![3; 90],
        };
        let b = encode_quote(&q).unwrap();
        let back = decode_quote(&b).unwrap();
        assert_eq!(
            (
                back.quote,
                back.signature,
                back.pcr7,
                back.pcr11,
                back.ak_public
            ),
            (
                q.quote.clone(),
                q.signature.clone(),
                q.pcr7,
                q.pcr11,
                q.ak_public.clone()
            )
        );
        assert!(decode_quote(&b[..b.len() - 1]).is_err());
        let mut longer = b.clone();
        longer.extend_from_slice(&[0]);
        assert!(decode_quote(&longer).is_err());
        // A PCR value that is not 32 bytes.
        let mut short = b.clone();
        short[2 + 145 + 2 + 72 + 1] = 31;
        assert!(decode_quote(&short).is_err());
        // Quoting and loading an attestation key need the node key first.
        for kind in [QUOTE, LOAD_AK] {
            let mut req = Vec::new();
            write_frame(&mut req, kind, b"x").unwrap();
            let mut out = Vec::new();
            serve("device:/nonexistent", req.as_slice(), &mut out).unwrap();
            assert_eq!(read_frame(&mut out.as_slice()).unwrap().unwrap().0, FAILED);
        }
    }

    #[test]
    fn the_helper_refuses_to_sign_before_a_key() {
        let mut req = Vec::new();
        write_frame(&mut req, SIGN, b"msg").unwrap();
        let mut out = Vec::new();
        serve("device:/nonexistent", req.as_slice(), &mut out).unwrap();
        let (kind, why) = read_frame(&mut out.as_slice()).unwrap().unwrap();
        assert_eq!(kind, FAILED);
        assert_eq!(why, b"tpm: unexpected request");
        // And a damaged blob is told apart.
        let mut req = Vec::new();
        write_frame(&mut req, LOAD, b"\x00").unwrap();
        let mut out = Vec::new();
        serve("device:/nonexistent", req.as_slice(), &mut out).unwrap();
        let (mut rx, mut tx) = (out.as_slice(), Vec::new());
        assert!(matches!(
            call(&mut rx, &mut tx, LOAD, b"", LOADED),
            Err(TpmError::BadBlob)
        ));
    }
}
