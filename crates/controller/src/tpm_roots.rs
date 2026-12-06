//! The TPM vendor roots: the CA certificates trusted to issue TPM endorsement key certificates
//! (`torngatd init --tpm-ca`), against which a TPM join checks a node's EK certificate (one hop,
//! [`torngat_attest::verify_endorsement`]).
//!
//! Public data, kept in the store (`platform/settings/tpmroots`) so that every controller and
//! every backup has them: a small JSON value that carries a format version,
//! `{"version":1,"roots":["<DER, lowercase hex>", ...]}`; a value of another version or shape is
//! refused, never read as something else. The same checks run when the value is made and when it
//! is read: at most [`MAX_ROOTS`] certificates, each at most [`MAX_ROOT_BYTES`] and all together
//! at most [`MAX_ROOTS_BYTES`] of DER, each one X.509 certificate with nothing after it. A join
//! that cannot read them is refused (fail closed).

use serde::{Deserialize, Serialize};
use torngat_store::{Key, KeyError, Precondition, Store, StoreError};

/// The format version of the value.
const VERSION: u32 = 1;

/// Most certificates kept: vendors' roots and intermediates for the TPMs of a fleet.
pub const MAX_ROOTS: usize = 64;
/// Largest certificate kept (DER); vendor CA certificates are one to two KiB.
pub const MAX_ROOT_BYTES: usize = 8 * 1024;
/// Most DER kept in all: its hex form stays well under the store's largest value (1 MiB).
pub const MAX_ROOTS_BYTES: usize = 256 * 1024;

/// Where the store keeps them.
pub fn key() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "tpmroots"])
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RootsError {
    #[error("more than {MAX_ROOTS} TPM vendor certificates")]
    TooMany,
    #[error(
        "a TPM vendor certificate over {MAX_ROOT_BYTES} bytes, or more than {MAX_ROOTS_BYTES} bytes in all"
    )]
    TooLarge,
    #[error("TPM vendor certificate {0} (counting from 0) is not an X.509 certificate")]
    NotACertificate(usize),
    #[error("the TPM vendor roots are not in a form this version reads")]
    Format,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootsValue {
    version: u32,
    /// DER, lowercase hex.
    roots: Vec<String>,
}

/// Whether `roots` (DER) may be kept: within the bounds, each one certificate.
fn check(roots: &[Vec<u8>]) -> Result<(), RootsError> {
    if roots.len() > MAX_ROOTS {
        return Err(RootsError::TooMany);
    }
    if roots.iter().any(|r| r.len() > MAX_ROOT_BYTES)
        || roots.iter().map(Vec::len).sum::<usize>() > MAX_ROOTS_BYTES
    {
        return Err(RootsError::TooLarge);
    }
    for (i, der) in roots.iter().enumerate() {
        match x509_parser::parse_x509_certificate(der) {
            Ok(([], _)) => {}
            _ => return Err(RootsError::NotACertificate(i)),
        }
    }
    Ok(())
}

/// The stored form of `roots` (DER certificates), refused when [`check`] refuses them.
pub fn encode(roots: &[Vec<u8>]) -> Result<Vec<u8>, RootsError> {
    check(roots)?;
    serde_json::to_vec(&RootsValue {
        version: VERSION,
        roots: roots
            .iter()
            .map(|r| r.iter().map(|b| format!("{b:02x}")).collect())
            .collect(),
    })
    .map_err(|_| RootsError::Format)
}

/// The roots (DER) of a stored value of format 1 that passes the checks it was written with.
pub fn decode(value: &[u8]) -> Result<Vec<Vec<u8>>, RootsError> {
    let v: RootsValue = serde_json::from_slice(value).map_err(|_| RootsError::Format)?;
    if v.version != VERSION {
        return Err(RootsError::Format);
    }
    if v.roots.len() > MAX_ROOTS {
        return Err(RootsError::TooMany);
    }
    let roots = v
        .roots
        .iter()
        .map(|h| unhex(h).ok_or(RootsError::Format))
        .collect::<Result<Vec<_>, _>>()?;
    check(&roots)?;
    Ok(roots)
}

/// Lowercase hex only.
fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2)
        || !b
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    {
        return None;
    }
    b.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error(transparent)]
    Roots(#[from] RootsError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// Writes `roots` (DER) into a store that has none (`torngatd init`).
pub async fn write(store: &Store, roots: &[Vec<u8>]) -> Result<(), WriteError> {
    store
        .put(key()?, encode(roots)?, Precondition::Absent)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A self-signed P-256 CA certificate (`CN=Example TPM Vendor CA`, made once with
    /// `openssl req -x509`), as DER in lowercase hex.
    const CA_HEX: &str = "308201a73082014da003020102021423b0030750dd9fb79e7bf7182c8d9a4bd521047e300a06082a8648ce3d04\
         03023020311e301c06035504030c154578616d706c652054504d2056656e646f722043413020170d3236313230\
         363034323034355a180f32313236313131323034323034355a3020311e301c06035504030c154578616d706c65\
         2054504d2056656e646f722043413059301306072a8648ce3d020106082a8648ce3d030107034200048eb6310c\
         56608cf7465d05a25a9837c8959b6c9544d205ca61b6a916ec8ca1f8498358dd693f1f8da75e3ba6771ee1da63\
         16ba1a69e06a46bb2447320d8e872ea3633061301d0603551d0e041604143021d7a28588db25ef714a54fafe38\
         600a05ec6b301f0603551d230418301680143021d7a28588db25ef714a54fafe38600a05ec6b300f0603551d13\
         0101ff040530030101ff300e0603551d0f0101ff040403020204300a06082a8648ce3d04030203480030450221\
         00e6f792273bb19529fdaabae9dfdd8aa1970efc77982452ab76af5d7a90c7743a022064367019cb07ec1a4684\
         35edec5b8f07919514b52d3d9953cb1e83ef69e75c04";

    fn ca() -> Vec<u8> {
        unhex(CA_HEX).unwrap()
    }

    /// Known answers: only ever added to. A change here is a change of an at-rest format.
    #[test]
    fn stored_form_known_answers() {
        assert_eq!(key().unwrap().as_str(), "platform/settings/tpmroots");
        assert_eq!(encode(&[]).unwrap(), br#"{"version":1,"roots":[]}"#);
        assert_eq!(decode(br#"{"version":1,"roots":[]}"#), Ok(vec![]));
        let text = format!(r#"{{"version":1,"roots":["{CA_HEX}","{CA_HEX}"]}}"#);
        let two = vec![ca(), ca()];
        assert_eq!(String::from_utf8(encode(&two).unwrap()).unwrap(), text);
        assert_eq!(decode(text.as_bytes()), Ok(two));
    }

    #[test]
    fn other_versions_and_shapes_are_refused() {
        let hex = CA_HEX;
        for bad in [
            format!(r#"{{"version":2,"roots":["{hex}"]}}"#),
            format!(r#"{{"version":1,"roots":["{}"]}}"#, hex.to_uppercase()),
            format!(r#"{{"version":1,"roots":["{hex}0"]}}"#),
            format!(r#"{{"version":1,"roots":["{hex}","more"]}}"#),
            format!(r#"{{"version":1,"roots":["{hex}"],"more":1}}"#),
            format!(r#"{{"roots":["{hex}"]}}"#),
            r#"{"version":1}"#.into(),
            "{}".into(),
        ] {
            assert!(decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// What does not parse, or is past a bound, is refused when written and when read.
    #[test]
    fn roots_are_checked_when_written_and_when_read() {
        let der = ca();
        let stored = |roots: &[Vec<u8>]| {
            let hex: Vec<String> = roots
                .iter()
                .map(|r| r.iter().map(|b| format!("{b:02x}")).collect())
                .collect();
            serde_json::to_vec(&RootsValue {
                version: VERSION,
                roots: hex,
            })
            .unwrap()
        };
        let mut trailing = der.clone();
        trailing.push(0);
        let cases = [
            (
                vec![der.clone(), b"not a certificate".to_vec()],
                RootsError::NotACertificate(1),
            ),
            (vec![trailing], RootsError::NotACertificate(0)),
            (
                vec![der[..der.len() - 1].to_vec()],
                RootsError::NotACertificate(0),
            ),
            (vec![der.clone(); MAX_ROOTS + 1], RootsError::TooMany),
            (vec![vec![0x30; MAX_ROOT_BYTES + 1]], RootsError::TooLarge),
            (
                vec![vec![0x30; MAX_ROOT_BYTES]; MAX_ROOTS_BYTES / MAX_ROOT_BYTES + 1],
                RootsError::TooLarge,
            ),
        ];
        for (roots, e) in cases {
            assert_eq!(encode(&roots), Err(e.clone()));
            assert_eq!(decode(&stored(&roots)), Err(e));
        }
        let most = vec![der; MAX_ROOTS];
        assert!(most.iter().map(Vec::len).sum::<usize>() <= MAX_ROOTS_BYTES);
        let v = encode(&most).unwrap();
        assert!(v.len() < torngat_store::MAX_VALUE_LEN);
        assert_eq!(decode(&v), Ok(most));
        // The largest value the bounds allow fits in one store value.
        const { assert!(2 * MAX_ROOTS_BYTES + 64 * MAX_ROOTS + 64 < torngat_store::MAX_VALUE_LEN) };
    }
}
