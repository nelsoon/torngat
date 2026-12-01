//! The TPM2 policy digest `systemd-cryptenroll` seals a token to, recomputed from public data,
//! and which LUKS2 token is for which (policy key, PCR 7 value) pair. Ported from the spike's
//! `policy.py` (issue #116).
//!
//! **Calibration:** the policy vector committed in this crate's tests is from systemd 259 (the
//! workstation's). Agreement with systemd 257, the version the image ships, rests on the spike's
//! offline calibration of `policy.py` against 257 tokens, which is not in CI. A 257 token vector
//! must be added before a caller relies on this module.
//!
//! The policy, in the order systemd builds it:
//! 1. `TPM2_PolicyAuthorize` with the name of the RSA PCR policy key and an empty policyRef (the
//!    signed PCR 11 policy of the UKI);
//! 2. `TPM2_PolicyPCR` over PCRs 7, 12, 13 and 15 of the SHA-256 bank: PCR 7 the given value, the
//!    others zero (as the image seals).

use base64::Engine as _;
use serde::Deserialize;

use crate::der::{self, BIT_STRING, INTEGER, OID, SEQUENCE};
use crate::{Error, Result, sha256};

/// Largest LUKS2 JSON metadata accepted: 256 KiB. The root's LUKS2 header has 64 KiB of
/// metadata (plan for #116), of which 60 KiB is JSON; `cryptsetup luksDump --dump-json-metadata`
/// prints it indented, which adds up to about twice that. 256 KiB leaves room and still refuses
/// anything that is not such a header.
pub const MAX_JSON_SIZE: usize = 256 << 10;

const TPM2_CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
const TPM2_CC_POLICY_PCR: u32 = 0x0000_017F;
const TPM2_ALG_RSA: u16 = 0x0001;
const TPM2_ALG_SHA256: u16 = 0x000B;
const TPM2_ALG_NULL: u16 = 0x0010;
/// The object attributes systemd gives a PEM public key it loads: sign | decrypt | userWithAuth.
const OBJECT_ATTRIBUTES: u32 = 0x0006_0040;
/// rsaEncryption, 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// Largest RSA modulus accepted (TPM2B_PUBLIC_KEY_RSA holds 512 bytes).
const MAX_MODULUS: usize = 512;

/// The PCRs the policy covers, and those of the signed policy.
const SEALED_PCRS: [u32; 4] = [7, 12, 13, 15];
const SIGNED_PCRS: [u32; 1] = [11];

/// The policy digest of a token sealed to the RSA key `rsa_spki_der` (a DER
/// SubjectPublicKeyInfo) for its signed PCR 11 policy, and to `pcr7` with PCRs 12, 13 and 15 zero.
pub fn digest(rsa_spki_der: &[u8], pcr7: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(digest_for_name(&key_name(rsa_spki_der)?, pcr7))
}

fn digest_for_name(name: &[u8; 34], pcr7: &[u8; 32]) -> [u8; 32] {
    let d = sha256(&[&[0; 32], &TPM2_CC_POLICY_AUTHORIZE.to_be_bytes(), name]);
    let d = sha256(&[&d]); // the empty policyRef
    // TPML_PCR_SELECTION: one bank, SHA-256, 3 bytes: PCR 7; PCRs 12, 13, 15; none.
    let selection = [0, 0, 0, 1, 0x00, 0x0B, 3, 0x80, 0xB0, 0x00];
    let values = sha256(&[pcr7, &[0; 32], &[0; 32], &[0; 32]]);
    sha256(&[&d, &TPM2_CC_POLICY_PCR.to_be_bytes(), &selection, &values])
}

/// The TPM name (SHA-256 name algorithm) of the public key as systemd loads it.
fn key_name(rsa_spki_der: &[u8]) -> Result<[u8; 34]> {
    const WHAT: &str = "public key";
    let spki = der::only(rsa_spki_der, SEQUENCE, WHAT)?;
    let (alg, rest) = der::expect(spki, SEQUENCE, WHAT)?;
    let bits = der::only(rest, BIT_STRING, WHAT)?;
    let (oid, _) = der::expect(alg.content, OID, WHAT)?;
    if oid.content != RSA_ENCRYPTION {
        return Err(Error::Unsupported("public key: not RSA"));
    }
    let key = match bits {
        [0, key @ ..] => key,
        _ => return Err(Error::Malformed(WHAT)),
    };
    let rsa = der::only(key, SEQUENCE, WHAT)?;
    let (n, rest) = der::expect(rsa, INTEGER, WHAT)?;
    let e = der::only(rest, INTEGER, WHAT)?;
    let n = der::unsigned(n.content, WHAT)?;
    let e = der::unsigned(e, WHAT)?;
    if n.is_empty() || e.is_empty() {
        return Err(Error::Malformed(WHAT)); // a zero modulus or exponent
    }
    if n.len() > MAX_MODULUS || e.len() > 4 {
        return Err(Error::Unsupported("public key: RSA size"));
    }
    let exponent = e.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
    // TPMT_PUBLIC; systemd writes the exponent itself, not 0 for 65537 (calibrated in the spike).
    let mut public = Vec::with_capacity(22 + n.len());
    public.extend_from_slice(&TPM2_ALG_RSA.to_be_bytes());
    public.extend_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&OBJECT_ATTRIBUTES.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes()); // no authPolicy
    public.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes()); // symmetric
    public.extend_from_slice(&TPM2_ALG_NULL.to_be_bytes()); // scheme
    public.extend_from_slice(&((n.len() * 8) as u16).to_be_bytes());
    public.extend_from_slice(&exponent.to_be_bytes());
    public.extend_from_slice(&(n.len() as u16).to_be_bytes());
    public.extend_from_slice(n);
    let mut name = [0; 34];
    name[..2].copy_from_slice(&TPM2_ALG_SHA256.to_be_bytes());
    name[2..].copy_from_slice(&sha256(&[&public]));
    Ok(name)
}

/// What [`match_slots`] found for one `systemd-tpm2` token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// A token this crate could read.
    Slot(Slot),
    /// A token with a non-numeric id, a field of the wrong type, an unreadable policy hash or an
    /// unreadable public key, with its keyslots when they can be read (empty otherwise). It is
    /// reported, not trusted, and does not stop the others. If any token is malformed, the
    /// caller removes nothing at all.
    Malformed { id: String, keyslots: Vec<u32> },
}

/// A readable `systemd-tpm2` token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The token's id in the LUKS2 header.
    pub token: u32,
    /// The keyslots the token claims to open.
    pub keyslots: Vec<u32>,
    /// The index in `keys` of the token's policy key; `None` when the token has no public key,
    /// one that is not RSA, or one not in `keys`.
    pub key: Option<usize>,
    /// The index in `candidates` of the PCR 7 value the token is sealed to; `None` when no
    /// candidate gives its policy hash with its key, or the token is not of the shape above.
    pub state: Option<usize>,
}

#[derive(Deserialize)]
struct Metadata {
    tokens: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Tpm2Token {
    #[serde(rename = "tpm2-pcrs", default)]
    pcrs: Vec<u32>,
    #[serde(rename = "tpm2-pcr-bank", default)]
    bank: Option<String>,
    #[serde(rename = "tpm2-policy-hash")]
    policy_hash: String,
    #[serde(rename = "tpm2_pubkey", default)]
    pubkey: Option<String>,
    #[serde(rename = "tpm2_pubkey_pcrs", default)]
    pubkey_pcrs: Vec<u32>,
}

/// For each `systemd-tpm2` token of a LUKS2 header's JSON metadata (`cryptsetup luksDump
/// --dump-json-metadata`; only its `tokens` object is read), its policy key among `keys` (DER
/// SubjectPublicKeyInfo) and its state among `candidates` (PCR 7 values). Reads only each
/// token's `type`, `keyslots`, `tpm2-pcrs`, `tpm2-pcr-bank`, `tpm2-policy-hash`, `tpm2_pubkey`
/// and `tpm2_pubkey_pcrs`; never the sealed blob. Tokens of other types are left out; a token
/// that cannot be read is reported as [`Token::Malformed`]. Sorted by token id. An error means
/// the document itself (or one of `keys`) could not be read.
///
/// This is what the header's tokens claim. The header is untrusted: a match is no proof that the
/// keyslot exists or is sealed by the TPM. The caller checks the keyslot as well, and never keeps
/// or removes a slot on a match or a `None` alone. If any token is [`Token::Malformed`], the
/// caller removes nothing at all. The unlock path must not depend on this function: it is for
/// enrollment and clean-up, where refusing to act is safe.
pub fn match_slots(
    luks_json: &[u8],
    keys: &[&[u8]],
    candidates: &[[u8; 32]],
) -> Result<Vec<Token>> {
    const WHAT: &str = "LUKS2 metadata";
    if luks_json.len() > MAX_JSON_SIZE {
        return Err(Error::TooLarge(WHAT));
    }
    let meta: Metadata = serde_json::from_slice(luks_json).map_err(|_| Error::Malformed(WHAT))?;
    let names = keys
        .iter()
        .map(|k| key_name(k))
        .collect::<Result<Vec<_>>>()?;
    let mut tokens: Vec<(String, Token)> = meta
        .tokens
        .into_iter()
        .filter(|(_, value)| value.get("type").and_then(|t| t.as_str()) == Some("systemd-tpm2"))
        .map(|(id, value)| {
            let keyslots = keyslots(&value);
            let token = match read_token(&id, value, keyslots.clone(), &names, candidates) {
                Ok(slot) => Token::Slot(slot),
                Err(_) => Token::Malformed {
                    id: id.clone(),
                    keyslots: keyslots.unwrap_or_default(),
                },
            };
            (id, token)
        })
        .collect();
    tokens.sort_by_key(|(id, _)| (id.parse::<u64>().unwrap_or(u64::MAX), id.clone()));
    Ok(tokens.into_iter().map(|(_, t)| t).collect())
}

/// A token's `keyslots` (an array of decimal strings), if they can be read.
fn keyslots(value: &serde_json::Value) -> Option<Vec<u32>> {
    value
        .get("keyslots")?
        .as_array()?
        .iter()
        .map(|k| k.as_str()?.parse().ok())
        .collect()
}

fn read_token(
    id: &str,
    value: serde_json::Value,
    keyslots: Option<Vec<u32>>,
    names: &[[u8; 34]],
    candidates: &[[u8; 32]],
) -> Result<Slot> {
    const WHAT: &str = "systemd-tpm2 token";
    let token = id.parse().map_err(|_| Error::Malformed(WHAT))?;
    let t: Tpm2Token = serde_json::from_value(value).map_err(|_| Error::Malformed(WHAT))?;
    let keyslots = keyslots.ok_or(Error::Malformed(WHAT))?;
    let policy_hash = parse_hash(&t.policy_hash)?;
    let key = match &t.pubkey {
        Some(b64) => token_key_name(b64)?.and_then(|n| names.iter().position(|k| *k == n)),
        None => None,
    };
    let shape = t.pcrs == SEALED_PCRS
        && t.bank.as_deref() == Some("sha256")
        && t.pubkey_pcrs == SIGNED_PCRS;
    let state = match key {
        Some(k) if shape => candidates
            .iter()
            .position(|c| digest_for_name(&names[k], c) == policy_hash),
        _ => None,
    };
    Ok(Slot {
        token,
        keyslots,
        key,
        state,
    })
}

/// The name of a token's `tpm2_pubkey` (base64 of a PEM public key); `None` for a key that is not
/// RSA.
fn token_key_name(b64: &str) -> Result<Option<[u8; 34]>> {
    const WHAT: &str = "systemd-tpm2 token public key";
    let pem_text = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| Error::Malformed(WHAT))?;
    let block = pem::parse(pem_text).map_err(|_| Error::Malformed(WHAT))?;
    if block.tag() != "PUBLIC KEY" {
        return Err(Error::Malformed(WHAT));
    }
    match key_name(block.contents()) {
        Ok(name) => Ok(Some(name)),
        Err(Error::Unsupported(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

fn parse_hash(hex: &str) -> Result<[u8; 32]> {
    const WHAT: &str = "systemd-tpm2 token policy hash";
    let nibble = |c: u8| char::from(c).to_digit(16).ok_or(Error::Malformed(WHAT));
    let hex = hex.as_bytes();
    if hex.len() != 64 {
        return Err(Error::Malformed(WHAT));
    }
    let mut out = [0; 32];
    for (o, &[hi, lo]) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *o = (nibble(hi)? * 16 + nibble(lo)?) as u8;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parse_hash_takes_either_case_and_refuses_the_rest() {
        let h = "8C4284cc0edf662967d01859daf302d6cefa4b20310dbbe0f029be78db53148a";
        assert_eq!(parse_hash(h).unwrap()[..2], [0x8C, 0x42]);
        assert!(parse_hash(&h[..62]).is_err());
        assert!(parse_hash(&h.replace('8', "g")).is_err());
        assert!(parse_hash("+1".repeat(32).as_str()).is_err());
    }

    #[test]
    fn key_name_refuses_what_is_not_an_rsa_key() {
        assert!(key_name(&[]).is_err());
        assert!(key_name(&[0x30, 0x00]).is_err());
        // An EC key (id-ecPublicKey, P-256): unsupported, not malformed.
        let ec = [
            &[
                0x30, 0x19, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            ][..],
            &[
                0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x02, 0x00, 0x04,
            ],
        ]
        .concat();
        assert_eq!(
            key_name(&ec),
            Err(Error::Unsupported("public key: not RSA"))
        );
    }

    const PCR_A: &[u8] = include_bytes!("../tests/fixtures/pcr-a.pub.der");

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let len = match content.len() {
            n @ 0..=0x7F => vec![n as u8],
            n @ 0x80..=0xFF => vec![0x81, n as u8],
            n => vec![0x82, (n >> 8) as u8, n as u8],
        };
        [&[tag][..], &len, content].concat()
    }

    /// An RSA SubjectPublicKeyInfo with INTEGER contents `n` and `e`, and `extra` after the
    /// BIT STRING.
    fn spki(n: &[u8], e: &[u8], extra: &[u8]) -> Vec<u8> {
        let alg = [tlv(OID, RSA_ENCRYPTION), vec![0x05, 0x00]].concat();
        let rsa = tlv(SEQUENCE, &[tlv(INTEGER, n), tlv(INTEGER, e)].concat());
        let bits = tlv(BIT_STRING, &[&[0][..], &rsa].concat());
        tlv(
            SEQUENCE,
            &[tlv(SEQUENCE, &alg), bits, extra.to_vec()].concat(),
        )
    }

    #[test]
    fn key_name_is_strict_about_the_encoding() {
        // The fixture key, rebuilt from its modulus and exponent: the builder is faithful.
        let n = &PCR_A[PCR_A.len() - 5 - 257..PCR_A.len() - 5];
        assert_eq!(n[0], 0, "the modulus INTEGER has its sign byte");
        let e = [1, 0, 1];
        assert_eq!(spki(n, &e, &[]), PCR_A);
        assert!(key_name(PCR_A).is_ok());
        let malformed = Err(Error::Malformed("public key"));
        assert_eq!(
            key_name(&spki(n, &e, &[0x05, 0x00])),
            malformed,
            "bytes after the BIT STRING"
        );
        assert_eq!(key_name(&spki(n, &[0], &[])), malformed, "exponent zero");
        assert_eq!(
            key_name(&spki(n, &[0, 0], &[])),
            malformed,
            "exponent zero, padded"
        );
        assert_eq!(key_name(&spki(n, &[], &[])), malformed, "empty exponent");
        assert_eq!(key_name(&spki(&[0], &e, &[])), malformed, "modulus zero");
        let size = Err(Error::Unsupported("public key: RSA size"));
        let n512 = [&[0][..], &[0x80; MAX_MODULUS]].concat();
        assert!(
            key_name(&spki(&n512, &e, &[])).is_ok(),
            "a 4096-bit modulus"
        );
        let n513 = [&[0][..], &[0x80; MAX_MODULUS + 1]].concat();
        assert_eq!(
            key_name(&spki(&n513, &e, &[])),
            size,
            "a modulus over 512 bytes"
        );
        assert_eq!(
            key_name(&spki(n, &[1, 0, 0, 0, 1], &[])),
            size,
            "a 5-byte exponent"
        );
        let trailing = [PCR_A, &[0]].concat();
        assert!(
            key_name(&trailing).is_err(),
            "bytes after the SubjectPublicKeyInfo"
        );
    }
}
