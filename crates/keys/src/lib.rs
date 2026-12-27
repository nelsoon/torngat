//! Key hierarchy: the platform key wraps project keys, which wrap volume keys.
//!
//! The platform key is a file on the controller's (sealed) root. Project keys never leave the
//! control plane; volume keys go to the node that has the volume. The store only holds wrapped keys.
//! Wrapping is AES-256-GCM with a random nonce. What a key is for is authenticated with it, so a
//! wrapped key that was moved to another record does not unwrap. A short text that a customer gave
//! to keep is sealed the same way ([`Text`]).

#![forbid(unsafe_code)]

mod platform;
mod recovery;
mod text;

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use torngat_pki::{hex, unhex};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use platform::PlatformKey;
pub use recovery::{Recovery, RecoveryCode, RecoveryError};
pub use text::{MAX_TEXT_LEN, ProviderBinding, SealedText, Text};

pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const WRAPPED_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Wrong key, wrong purpose, or damaged.
    #[error("the key cannot be unwrapped")]
    Unwrap,
    #[error("malformed key")]
    Malformed,
    #[error("a text to seal has 1 to {MAX_TEXT_LEN} bytes")]
    TextLength,
    #[error("randomness unavailable")]
    Random,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// A 256-bit key. Erased from memory on drop and never printed.
pub struct Secret(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// What a wrapped key is for. Never change the encoding of a variant: keys would be lost.
#[derive(Debug, Clone, Copy)]
pub enum Purpose<'a> {
    /// A project's key, under the platform key.
    Project { id: Uuid, project: &'a str },
    /// A volume's key, under its project's key.
    Volume { volume: Uuid },
    /// The authentication key of backups, under the platform key.
    Recovery { public: &'a str },
    /// The secret of the client that an organization's web sign-in has at its provider (a
    /// [`Text`]), under the platform key.
    ProviderSecret {
        organization: Uuid,
        provider: Uuid,
        binding: &'a ProviderBinding,
    },
}

impl Purpose<'_> {
    fn aad(&self) -> Vec<u8> {
        match self {
            Purpose::Project { id, project } => {
                format!("torngat/v1/project-key/{id}/{project}").into_bytes()
            }
            Purpose::Volume { volume } => format!("torngat/v1/volume-key/{volume}").into_bytes(),
            Purpose::Recovery { public } => format!("torngat/v1/recovery/{public}").into_bytes(),
            Purpose::ProviderSecret {
                organization,
                provider,
                binding,
            } => {
                let binding = binding.as_str();
                format!("torngat/v1/provider-secret/{organization}/{provider}/{binding}")
                    .into_bytes()
            }
        }
    }
}

/// An encrypted key, as stored: nonce, ciphertext and tag in lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Wrapped(String);

impl Secret {
    pub fn generate() -> Result<Self, KeyError> {
        let mut k = Zeroizing::new([0; KEY_LEN]);
        getrandom::fill(k.as_mut()).map_err(|_| KeyError::Random)?;
        Ok(Self(k))
    }

    /// A key made elsewhere and received whole (the seam's volume-key answer, #144 S2-5c); makes
    /// no key, no primitive, no parameter; erased on drop. Moving it may leave a copy on the
    /// stack, as for any `Secret` returned by value.
    pub fn received(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> Result<LessSafeKey, KeyError> {
        let k = UnboundKey::new(&AES_256_GCM, self.0.as_ref()).map_err(|_| KeyError::Malformed)?;
        Ok(LessSafeKey::new(k))
    }

    /// Encrypts in place what `buf` holds between the room for the nonce and that for the tag, and
    /// fills both. Random nonces are safe up to 2^32 uses of one key, for keys and texts together.
    fn seal_in(&self, buf: &mut [u8], purpose: Purpose<'_>) -> Result<(), KeyError> {
        let (nonce, rest) = buf.split_at_mut(NONCE_LEN);
        let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        getrandom::fill(nonce).map_err(|_| KeyError::Random)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| KeyError::Malformed)?;
        let made = self
            .cipher()?
            .seal_in_place_separate_tag(nonce, Aad::from(purpose.aad()), body)
            .map_err(|_| KeyError::Malformed)?;
        tag.copy_from_slice(made.as_ref());
        Ok(())
    }

    /// Decrypts in place what [`Secret::seal_in`] left in `buf`.
    fn open_in<'b>(&self, buf: &'b mut [u8], purpose: Purpose<'_>) -> Result<&'b [u8], KeyError> {
        let (nonce, body) = buf.split_at_mut(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| KeyError::Malformed)?;
        let plain = self
            .cipher()?
            .open_in_place(nonce, Aad::from(purpose.aad()), body)
            .map_err(|_| KeyError::Unwrap)?;
        Ok(plain)
    }

    /// Encrypts `key` under this key.
    pub fn wrap(&self, key: &Secret, purpose: Purpose<'_>) -> Result<Wrapped, KeyError> {
        let mut buf = Zeroizing::new([0; WRAPPED_LEN]);
        buf[NONCE_LEN..NONCE_LEN + KEY_LEN].copy_from_slice(key.expose());
        self.seal_in(buf.as_mut(), purpose)?;
        Ok(Wrapped(hex(buf.as_ref())))
    }

    pub fn unwrap(&self, wrapped: &Wrapped, purpose: Purpose<'_>) -> Result<Secret, KeyError> {
        // Holds the plain key after opening.
        let mut buf = Zeroizing::new(unhex::<WRAPPED_LEN>(&wrapped.0).ok_or(KeyError::Malformed)?);
        let mut key = Zeroizing::new([0; KEY_LEN]);
        key.copy_from_slice(self.open_in(buf.as_mut(), purpose)?);
        Ok(Secret(key))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const A: Uuid = Uuid::from_u128(1);
    const B: Uuid = Uuid::from_u128(2);

    #[test]
    fn wrapped_keys_only_unwrap_for_their_purpose() {
        let (kek, key) = (Secret::generate().unwrap(), Secret::generate().unwrap());
        let p = Purpose::Volume { volume: A };
        let w = kek.wrap(&key, p).unwrap();
        assert_eq!(kek.unwrap(&w, p).unwrap().expose(), key.expose());
        // Never the same twice.
        assert_ne!(kek.wrap(&key, p).unwrap(), w);

        let wrong = |r: Result<Secret, KeyError>| matches!(r, Err(KeyError::Unwrap));
        assert!(wrong(kek.unwrap(&w, Purpose::Volume { volume: B })));
        let project = Purpose::Project {
            id: A,
            project: "orgs/a/projects/b",
        };
        assert!(wrong(kek.unwrap(&w, project)));
        let w2 = kek.wrap(&key, project).unwrap();
        let moved = Purpose::Project {
            id: A,
            project: "orgs/a/projects/c",
        };
        assert!(wrong(kek.unwrap(&w2, moved)));
        assert!(wrong(Secret::generate().unwrap().unwrap(&w, p)));
        // Any changed digit.
        for i in 0..w.0.len() {
            let mut s = w.0.clone().into_bytes();
            s[i] = if s[i] == b'0' { b'1' } else { b'0' };
            assert!(wrong(
                kek.unwrap(&Wrapped(String::from_utf8(s).unwrap()), p)
            ));
        }
        for bad in ["", "00", &w.0[2..], &w.0.to_uppercase()] {
            assert!(matches!(
                kek.unwrap(&Wrapped(bad.into()), p),
                Err(KeyError::Malformed)
            ));
        }
    }

    /// Stored keys must unwrap in every later version.
    #[test]
    fn purposes_are_encoded_as_ever() {
        assert_eq!(
            Purpose::Volume { volume: A }.aad(),
            b"torngat/v1/volume-key/00000000-0000-0000-0000-000000000001"
        );
        assert_eq!(
            Purpose::Project {
                id: A,
                project: "orgs/a/projects/b"
            }
            .aad(),
            b"torngat/v1/project-key/00000000-0000-0000-0000-000000000001/orgs/a/projects/b"
        );
        // A project by its uid (#555).
        assert_eq!(
            Purpose::Project {
                id: A,
                project: UID
            }
            .aad(),
            b"torngat/v1/project-key/00000000-0000-0000-0000-000000000001/\
              0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b"
        );
    }

    /// A project's uid, as text.
    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

    /// Known answers of stored project keys, computed apart from this code (AES-256-GCM of the
    /// bytes 0 to 31 under 32 bytes of 0x11): by the project's uid, by a project's path (before
    /// #555) and the platform's. Each opens for its own text only.
    #[test]
    fn a_stored_project_key_opens_as_ever() {
        let platform = Secret::received(Zeroizing::new([0x11; KEY_LEN]));
        let stored = [
            (
                UID,
                "01010101010101010101010146b282df8a06cacb0901a3d5a3bc78b28f573190a2faecb4\
                 4018b794e8c5888a747edba7f626ae004a3159dfc49eacbf",
            ),
            (
                "orgs/a/projects/b",
                "02020202020202020202020242310c2de244315da7c24514c78549f608022c00fe008ab5\
                 a474ab11232019e21e53d63654eed7e3811d7df76b6fdaab",
            ),
            (
                "platform",
                "0303030303030303030303033278567f248d0bc18f84c8a27d4664a5d24ec69fd55cc456\
                 df3e69dc05f087624f6cc3edfbcb54b75d17670319d06e2a",
            ),
        ];
        for (of, wrapped) in stored {
            let wrapped = Wrapped(wrapped.to_owned());
            for (project, _) in stored {
                let opened = platform.unwrap(&wrapped, Purpose::Project { id: A, project });
                if project == of {
                    let want: [u8; KEY_LEN] = std::array::from_fn(|i| i as u8);
                    assert_eq!(opened.unwrap().expose(), &want, "{of}");
                } else {
                    assert!(matches!(opened, Err(KeyError::Unwrap)), "{of} as {project}");
                }
            }
        }
    }

    /// A wrapped project key copied to the record of another uid does not unwrap.
    #[test]
    fn the_record_of_another_uid_does_not_unwrap() {
        let (platform, key) = (Secret::generate().unwrap(), Secret::generate().unwrap());
        let (one, other) = (A.to_string(), B.to_string());
        let of = |project| Purpose::Project { id: A, project };
        let wrapped = platform.wrap(&key, of(&one)).unwrap();
        assert_eq!(
            platform.unwrap(&wrapped, of(&one)).unwrap().expose(),
            key.expose()
        );
        assert!(matches!(
            platform.unwrap(&wrapped, of(&other)),
            Err(KeyError::Unwrap)
        ));
    }

    /// No uid's text is a path's: what a project key was bound to before #555 (`orgs/...`) and
    /// what the platform's is bound to (`platform`) are never what a project's is bound to now.
    #[test]
    fn a_uid_is_never_a_path_text() {
        for uid in [Uuid::nil(), Uuid::max(), A, UID.parse().unwrap()] {
            let text = uid.to_string();
            assert_eq!(text.len(), 36);
            assert!(
                text.bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
            );
        }
        for path in ["platform", "orgs/"] {
            assert!(path.contains(|c: char| !c.is_ascii_hexdigit() && c != '-'));
        }
    }

    /// A key received whole is the same key: it opens what the original wrapped.
    #[test]
    fn a_key_received_whole_is_the_same_key() {
        let key = Secret::generate().unwrap();
        let received = Secret::received(Zeroizing::new(*key.expose()));
        assert_eq!(received.expose(), key.expose());
        let inner = Secret::generate().unwrap();
        let purpose = Purpose::Volume { volume: A };
        let wrapped = key.wrap(&inner, purpose).unwrap();
        assert_eq!(
            received.unwrap(&wrapped, purpose).unwrap().expose(),
            inner.expose()
        );
    }

    #[test]
    fn secrets_are_not_printed() {
        assert_eq!(
            format!("{:?}", Secret::generate().unwrap()),
            "Secret(<redacted>)"
        );
    }
}
