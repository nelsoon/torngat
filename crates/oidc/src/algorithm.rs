//! The signature algorithms a token may use: one closed list, and what each needs of a key.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ML_DSA_44, ML_DSA_65, ML_DSA_87, ParsedPublicKey,
    PqdsaVerificationAlgorithm, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
};

use crate::base64url;
use crate::json::Object;

/// An accepted signature algorithm. `none` and the symmetric ones (`HS256` and its like) have no
/// variant, so no provider can accept them and no code verifies them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// ECDSA on P-256 with SHA-256 (RFC 7518, 3.4).
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, 3.3).
    Rs256,
    /// ML-DSA-44 (FIPS 204; RFC 9964), as the two below: post-quantum, without a context string.
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// An algorithm's row: its name in `alg`, its keys' `kty`, and how such a key is read (`None`: not
/// a key of this algorithm, or one that is refused). `signature_len` is for the algorithms whose
/// signature's length a token is refused by before any key is looked for; that of the others
/// aws-lc-rs checks against the key.
struct Row {
    name: &'static str,
    kty: &'static str,
    key: fn(&Object) -> Option<ParsedPublicKey>,
    signature_len: Option<usize>,
}

impl Algorithm {
    pub const ALL: [Self; 5] = [
        Self::Es256,
        Self::Rs256,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
    ];

    const fn row(self) -> Row {
        match self {
            Self::Es256 => Row {
                name: "ES256",
                kty: "EC",
                key: p256_key,
                signature_len: None,
            },
            Self::Rs256 => Row {
                name: "RS256",
                kty: "RSA",
                key: rsa_key,
                signature_len: None,
            },
            // The lengths of FIPS 204, table 2.
            Self::MlDsa44 => Row {
                name: "ML-DSA-44",
                kty: "AKP",
                key: |key| ml_dsa_key(key, &ML_DSA_44, 1312),
                signature_len: Some(2420),
            },
            Self::MlDsa65 => Row {
                name: "ML-DSA-65",
                kty: "AKP",
                key: |key| ml_dsa_key(key, &ML_DSA_65, 1952),
                signature_len: Some(3309),
            },
            Self::MlDsa87 => Row {
                name: "ML-DSA-87",
                kty: "AKP",
                key: |key| ml_dsa_key(key, &ML_DSA_87, 2592),
                signature_len: Some(4627),
            },
        }
    }

    /// Its name in a token's `alg` (RFC 7518, RFC 9964).
    pub const fn name(self) -> &'static str {
        self.row().name
    }

    /// The algorithm of exactly this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Whether a signature of `len` bytes can be one of this algorithm.
    pub(crate) fn may_sign_with(self, len: usize) -> bool {
        self.row().signature_len.is_none_or(|exact| exact == len)
    }

    /// The one algorithm this key is used for, and the key: by its `kty`, its `alg` when it has
    /// one, and its parameters.
    pub(crate) fn of_key(key: &Object) -> Option<(Self, ParsedPublicKey)> {
        let kty = key.text("kty")?;
        Self::ALL.into_iter().find_map(|algorithm| {
            let row = algorithm.row();
            let named = key
                .get("alg")
                .is_none_or(|alg| alg.text() == Some(row.name));
            if row.kty != kty || !named {
                return None;
            }
            Some((algorithm, (row.key)(key)?))
        })
    }
}

/// A P-256 key (RFC 7518, 6.2.1): both coordinates whole. aws-lc-rs refuses a point that is not on
/// the curve.
fn p256_key(key: &Object) -> Option<ParsedPublicKey> {
    if key.text("crv") != Some("P-256") {
        return None;
    }
    let coordinate = |name| base64url(key.text(name)?).filter(|c| c.len() == 32);
    let point = [vec![0x04], coordinate("x")?, coordinate("y")?].concat();
    ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point).ok()
}

/// An RSA key (RFC 7518, 6.3.1): an odd modulus of 2048 to 8192 bits, an odd exponent of at least 3
/// (with 1, anyone can sign) and at most 33 bits (aws-lc's own bound), no leading zero byte.
fn rsa_key(key: &Object) -> Option<ParsedPublicKey> {
    let odd = |name| {
        base64url(key.text(name)?).filter(|n| {
            n.first().is_some_and(|first| *first != 0) && n.last().is_some_and(|last| last % 2 == 1)
        })
    };
    let (n, e) = (odd("n")?, odd("e")?);
    let bits = 8 * n.len() - n.first()?.leading_zeros() as usize;
    if !(2048..=8192).contains(&bits) || e.len() > 5 {
        return None;
    }
    let exponent = e
        .iter()
        .fold(0_u64, |all, byte| all << 8 | u64::from(*byte));
    if !(3..1 << 33).contains(&exponent) {
        return None;
    }
    RsaPublicKeyComponents { n, e }
        .to_parsed_public_key(&RSA_PKCS1_2048_8192_SHA256)
        .ok()
}

/// An ML-DSA key (`AKP`, RFC 9964): `alg` is required, for `kty` does not tell which of the three it
/// is, and `pub` is the raw key of exactly `len` bytes. aws-lc-rs would take it in DER too.
fn ml_dsa_key(
    key: &Object,
    algorithm: &'static PqdsaVerificationAlgorithm,
    len: usize,
) -> Option<ParsedPublicKey> {
    key.get("alg")?;
    let public = base64url(key.text("pub")?).filter(|public| public.len() == len)?;
    ParsedPublicKey::new(algorithm, &public).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use torngat_api::identity::TokenAlgorithm;

    use super::*;

    /// A record (`torngat_api::identity`) can name each algorithm that is verified here, and none
    /// that is not.
    #[test]
    fn a_record_s_algorithms_are_the_ones_verified() {
        for algorithm in Algorithm::ALL {
            let name = serde_json::Value::from(algorithm.name());
            let named: TokenAlgorithm = serde_json::from_value(name.clone()).unwrap();
            let same = match named {
                TokenAlgorithm::Es256 => Algorithm::Es256,
                TokenAlgorithm::Rs256 => Algorithm::Rs256,
                TokenAlgorithm::MlDsa44 => Algorithm::MlDsa44,
                TokenAlgorithm::MlDsa65 => Algorithm::MlDsa65,
                TokenAlgorithm::MlDsa87 => Algorithm::MlDsa87,
            };
            assert_eq!(same, algorithm);
            assert_eq!(serde_json::to_value(named).unwrap(), name);
        }
    }
}
