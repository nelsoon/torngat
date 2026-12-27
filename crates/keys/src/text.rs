//! A short text that a customer gave to keep, sealed as keys are wrapped: the same algorithm, key
//! length, nonce and tag. It is padded to one length first, so that what is stored says nothing of
//! how long the text is.

use ring::aead::NONCE_LEN;
use serde::{Deserialize, Serialize};
use torngat_pki::{hex, hex_sha256, unhex};
use zeroize::Zeroizing;

use crate::{KeyError, Purpose, Secret, TAG_LEN};

/// Longest text, in bytes: its length is one byte.
pub const MAX_TEXT_LEN: usize = u8::MAX as usize;
/// The length, the text, and zeros up to the longest.
const PADDED_LEN: usize = 1 + MAX_TEXT_LEN;
const SEALED_LEN: usize = NONCE_LEN + PADDED_LEN + TAG_LEN;

/// A text of 1 to [`MAX_TEXT_LEN`] bytes. Erased from memory on drop and never printed.
pub struct Text(Zeroizing<String>);

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Text(<redacted>)")
    }
}

impl Text {
    /// Refuses one that is empty or too long ([`KeyError::TextLength`]).
    pub fn new(text: Zeroizing<String>) -> Result<Self, KeyError> {
        if !(1..=MAX_TEXT_LEN).contains(&text.len()) {
            return Err(KeyError::TextLength);
        }
        Ok(Self(text))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// A sealed text, as stored: nonce, ciphertext and tag in lowercase hex, of one length for all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SealedText(String);

/// What decides where a provider's secret is sent: a SHA-256, in lowercase hex. It is no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderBinding(String);

/// `text` behind its length, at the end of `input`.
fn part(input: &mut Vec<u8>, text: &str) {
    input.extend_from_slice(&(text.len() as u64).to_be_bytes());
    input.extend_from_slice(text.as_bytes());
}

impl ProviderBinding {
    /// Of a provider's `issuer`, the client id its secret belongs to, and the `ca` trusted in place
    /// of the system's. Never change the encoding: secrets would be lost. Each part is hashed behind
    /// its length in bytes (64 bits, big-endian); before `ca` comes one byte more, 1, or 0 and
    /// nothing else when there is none. So no two providers give the same input.
    pub fn of(issuer: &str, client_id: &str, ca: Option<&str>) -> Self {
        let mut input = Vec::new();
        part(&mut input, issuer);
        part(&mut input, client_id);
        input.extend_from_slice(&[u8::from(ca.is_some())]);
        if let Some(ca) = ca {
            part(&mut input, ca);
        }
        Self(hex_sha256(&input))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Secret {
    /// Encrypts `text` under this key.
    pub fn seal(&self, text: &Text, purpose: Purpose<'_>) -> Result<SealedText, KeyError> {
        let text = text.expose().as_bytes();
        let mut buf = Zeroizing::new([0; SEALED_LEN]);
        buf[NONCE_LEN] = u8::try_from(text.len()).map_err(|_| KeyError::TextLength)?;
        buf[NONCE_LEN + 1..][..text.len()].copy_from_slice(text);
        self.seal_in(buf.as_mut(), purpose)?;
        Ok(SealedText(hex(buf.as_ref())))
    }

    pub fn open(&self, sealed: &SealedText, purpose: Purpose<'_>) -> Result<Text, KeyError> {
        // Holds the plain text after opening.
        let mut buf = Zeroizing::new(unhex::<SEALED_LEN>(&sealed.0).ok_or(KeyError::Malformed)?);
        let padded = self.open_in(buf.as_mut(), purpose)?;
        text_of(padded).ok_or(KeyError::Malformed)
    }
}

/// The text in `padded`, if that is what [`Secret::seal`] encrypts.
fn text_of(padded: &[u8]) -> Option<Text> {
    let (len, rest) = padded.split_first()?;
    let (text, padding) = rest.split_at_checked(usize::from(*len))?;
    if padding.iter().any(|b| *b != 0) {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?;
    Text::new(Zeroizing::new(text.to_owned())).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use uuid::Uuid;

    const A: Uuid = Uuid::from_u128(1);
    const B: Uuid = Uuid::from_u128(2);
    const ISSUER: &str = "https://accounts.google.com";
    const CLIENT: &str = "web.apps.example";

    fn text(text: &str) -> Text {
        Text::new(Zeroizing::new(text.to_owned())).unwrap()
    }

    fn of(organization: Uuid, provider: Uuid, binding: &ProviderBinding) -> Purpose<'_> {
        Purpose::ProviderSecret {
            organization,
            provider,
            binding,
        }
    }

    fn does_not_open(key: &Secret, sealed: &SealedText, purpose: Purpose<'_>) -> bool {
        matches!(key.open(sealed, purpose), Err(KeyError::Unwrap))
    }

    /// The organization, the provider, and each part of what the binding is made of.
    #[test]
    fn a_secret_opens_only_for_its_provider() {
        let key = Secret::generate().unwrap();
        let ca = Some("a certificate");
        let binding = ProviderBinding::of(ISSUER, CLIENT, ca);
        let sealed = key.seal(&text("s3cret"), of(A, B, &binding)).unwrap();
        let opened = key.open(&sealed, of(A, B, &binding)).unwrap();
        assert_eq!(opened.expose(), "s3cret");
        // Never the same twice.
        let again = key.seal(&text("s3cret"), of(A, B, &binding)).unwrap();
        assert_ne!(again, sealed);
        for (organization, provider) in [(B, B), (A, A), (B, A)] {
            let other = of(organization, provider, &binding);
            assert!(does_not_open(&key, &sealed, other), "{other:?}");
        }
        for other in [
            ProviderBinding::of("https://accounts.google.co", CLIENT, ca),
            ProviderBinding::of(ISSUER, "web.apps.exampl", ca),
            ProviderBinding::of(ISSUER, CLIENT, Some("another certificate")),
            ProviderBinding::of(ISSUER, CLIENT, Some("")),
            ProviderBinding::of(ISSUER, CLIENT, None),
        ] {
            assert!(does_not_open(&key, &sealed, of(A, B, &other)), "{other:?}");
        }
        let another = Secret::generate().unwrap();
        assert!(does_not_open(&another, &sealed, of(A, B, &binding)));
        assert!(does_not_open(&key, &sealed, Purpose::Volume { volume: A }));
    }

    #[test]
    fn a_changed_sealed_text_does_not_open() {
        let key = Secret::generate().unwrap();
        let binding = ProviderBinding::of(ISSUER, CLIENT, None);
        let sealed = key.seal(&text("s3cret"), of(A, B, &binding)).unwrap().0;
        for i in 0..sealed.len() {
            let mut s = sealed.clone().into_bytes();
            s[i] = if s[i] == b'0' { b'1' } else { b'0' };
            let changed = SealedText(String::from_utf8(s).unwrap());
            assert!(does_not_open(&key, &changed, of(A, B, &binding)), "{i}");
        }
        for bad in ["", "00", &sealed[2..], &sealed.to_uppercase()] {
            let opened = key.open(&SealedText(bad.to_owned()), of(A, B, &binding));
            assert!(matches!(opened, Err(KeyError::Malformed)));
        }
    }

    /// What was sealed under the right key and for the right purpose, and is no padded text: no
    /// length, something behind the text, or no UTF-8.
    #[test]
    fn a_sealed_block_that_is_no_padded_text_is_refused() {
        let key = Secret::generate().unwrap();
        let binding = ProviderBinding::of(ISSUER, CLIENT, None);
        for (start, opens) in [
            (&[1, b'a', 0][..], true),
            (&[0], false),
            (&[1, b'a', b'b'], false),
            (&[1, 0xff], false),
        ] {
            let mut buf = [0; SEALED_LEN];
            buf[NONCE_LEN..][..start.len()].copy_from_slice(start);
            key.seal_in(&mut buf, of(A, B, &binding)).unwrap();
            match key.open(&SealedText(hex(&buf)), of(A, B, &binding)) {
                Ok(text) => assert!(opens && text.expose() == "a", "{start:?}"),
                Err(e) => assert!(!opens && matches!(e, KeyError::Malformed), "{start:?}"),
            }
        }
    }

    #[test]
    fn a_sealed_secret_s_length_says_nothing() {
        let key = Secret::generate().unwrap();
        let binding = ProviderBinding::of(ISSUER, CLIENT, None);
        for len in [1, 24, 254, 255] {
            let long = "x".repeat(len);
            let sealed = key.seal(&text(&long), of(A, B, &binding)).unwrap();
            assert_eq!(sealed.0.len(), 2 * SEALED_LEN);
            let opened = key.open(&sealed, of(A, B, &binding)).unwrap();
            assert_eq!(opened.expose(), long);
        }
    }

    /// Bytes are counted, not characters.
    #[test]
    fn a_text_of_no_or_256_bytes_is_refused_with_its_reason() {
        for bad in [String::new(), "x".repeat(256), "\u{e9}".repeat(128)] {
            let refused = Text::new(Zeroizing::new(bad)).unwrap_err();
            assert!(matches!(refused, KeyError::TextLength));
            assert_eq!(refused.to_string(), "a text to seal has 1 to 255 bytes");
        }
    }

    /// Among them those that would be one text if their parts were only put behind each other.
    #[test]
    fn no_two_providers_have_one_binding() {
        let all = [
            ("ab", "c", None),
            ("a", "bc", None),
            ("abc", "", None),
            ("", "abc", None),
            ("ab", "c\0", None),
            ("ab", "c", Some("")),
            ("ab", "c", Some("\0")),
            ("ab", "", Some("c")),
        ];
        let bindings: Vec<_> = all
            .iter()
            .map(|(issuer, client, ca)| ProviderBinding::of(issuer, client, *ca))
            .collect();
        for (i, binding) in bindings.iter().enumerate() {
            assert!(!bindings[..i].contains(binding), "{:?}", all[i]);
        }
    }

    /// Known answers of the bindings and of a stored secret, computed apart from this code (SHA-256;
    /// AES-256-GCM under 32 bytes of 0x11, the nonce 12 bytes of 0x04).
    #[test]
    fn a_stored_provider_secret_opens_as_ever() {
        for (ca, want) in [
            (
                None,
                "1ee036b3fda0f9c167fd2899cd18907c0c2bb747d169a8c3b4ae5d4e12f8e0fe",
            ),
            (
                Some(""),
                "ed7de14949d9a2e62b53ddf34c42a48fd99cb4e6dac38e8f5dc60a48fe26e78b",
            ),
            (
                Some("a certificate"),
                "17a42df249d48f004f895afbed07416cb469eafe98e3cf26ee2ca0b0d036e635",
            ),
        ] {
            let binding = ProviderBinding::of(ISSUER, CLIENT, ca);
            assert_eq!(binding.as_str(), want, "{ca:?}");
        }
        let sealed = SealedText(
            "04040404040404040404040471104e66d84817517a5bbbb6c39425dfa61c07347b0d2d55\
             728fb109e028894ae3d334bcab08c3450035032b8c15019d8ba047acd4978dd68d1e4037\
             678f832acf613cd6e069a0599da48fd6488447ad1db4bc38b8841113320a62b8bb8c7024\
             93f6f5addd0ed04828066df9cc696675a9194e2daf189cc393e3d4879ecb4a89113d2072\
             9c5b7cabea940dda3db51a738f3958cbd3979fbf23fb7ea5de5abcd373e903fc69ad6183\
             9678adefa730af22c511978c34224475b7ae14cb99b9124fbf61aa125bc4124256b6ec9a\
             10b2b0861b442e6908ca25ce22293cb0f3012e937ae81dcc7cc92a0568b5d9e6c1f4fd83\
             15a5425ade28939d2d18a217945211619b701cf9d003f77185873d05617a96cc"
                .to_owned(),
        );
        let platform = Secret::received(Zeroizing::new([0x11; crate::KEY_LEN]));
        let binding = ProviderBinding::of(ISSUER, CLIENT, None);
        let opened = platform.open(&sealed, of(A, B, &binding)).unwrap();
        assert_eq!(opened.expose(), "a client's s\u{e9}cret");
    }

    #[test]
    fn a_text_is_never_printed() {
        let secret = text("s3cret");
        assert_eq!(format!("{secret:?}"), "Text(<redacted>)");
        let key = Secret::generate().unwrap();
        let binding = ProviderBinding::of(ISSUER, CLIENT, None);
        let sealed = key.seal(&secret, of(A, B, &binding)).unwrap();
        for shown in [
            format!("{sealed:?}"),
            serde_json::to_string(&sealed).unwrap(),
        ] {
            assert!(!shown.contains("s3cret") && !shown.contains(&hex(b"s3cret")));
        }
    }
}
