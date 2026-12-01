//! The UKI's `.osrel` section (an os-release file) and its `IMAGE_VERSION`.
//!
//! os-release readers differ: systemd's userspace parser takes `\` escapes, line continuations and
//! quoted values over several lines, systemd-boot's takes none of these. Only a subset that every
//! reader splits the same way is accepted: printable ASCII and newlines; each line empty, a
//! comment (`#` first), or `KEY=VALUE` with KEY of letters, digits and `_`, and VALUE bare (no
//! space, quote, `\`, `$` or `` ` ``) or wholly in one kind of quotes with none of that quote,
//! `\`, `$` or `` ` `` inside. The file mkosi and `image/mkosi.postinst.chroot` write is in it.

use crate::{Refusal, Section};

/// Largest `.osrel` section (the image's is about 600 bytes).
pub const MAX_OSREL_SIZE: usize = 16 * 1024;

/// A value without its quotes, or `None` when it is not in the accepted subset.
fn value(v: &str) -> Option<&str> {
    let special = |c: char| matches!(c, '\\' | '$' | '`');
    for q in ['"', '\''] {
        if let Some(rest) = v.strip_prefix(q) {
            let inner = rest.strip_suffix(q)?;
            return (!inner.contains(q) && !inner.contains(special)).then_some(inner);
        }
    }
    (!v.contains(|c: char| matches!(c, ' ' | '"' | '\'') || special(c))).then_some(v)
}

/// The one `IMAGE_VERSION` of an os-release file.
pub fn image_version(section: &[u8]) -> Result<&str, Refusal> {
    if section.len() > MAX_OSREL_SIZE {
        return Err(Refusal::SectionTooLarge(Section::Osrel));
    }
    if !section
        .iter()
        .all(|&b| b == b'\n' || (0x20..=0x7E).contains(&b))
    {
        return Err(Refusal::OsrelMalformed);
    }
    let text = std::str::from_utf8(section).map_err(|_| Refusal::OsrelMalformed)?;
    let mut found = None;
    for line in text.split('\n') {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, v) = line.split_once('=').ok_or(Refusal::OsrelMalformed)?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Refusal::OsrelMalformed);
        }
        let v = value(v).ok_or(Refusal::OsrelMalformed)?;
        if key == "IMAGE_VERSION" && found.replace(v).is_some() {
            return Err(Refusal::OsrelImageVersionTwice);
        }
    }
    found.ok_or(Refusal::OsrelNoImageVersion)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const OSREL: &str = "NAME=\"Torngat\"\nPRETTY_NAME=\"Torngat 2026.2.0 unnamed (Debian 13)\"\n\
                         ID=debian\nVERSION_ID=\"13\"\n# comment\n\nVARIANT='Host'\n\
                         IMAGE_ID=torngat\nIMAGE_VERSION=2026.2.0\n";

    #[test]
    fn reads_the_image_version_in_its_forms() {
        assert_eq!(image_version(OSREL.as_bytes()), Ok("2026.2.0"));
        for (line, want) in [
            ("IMAGE_VERSION=\"2026.2.0\"", "2026.2.0"),
            ("IMAGE_VERSION='2026.2.0'", "2026.2.0"),
            ("IMAGE_VERSION=", ""),
            ("IMAGE_VERSION=\"\"", ""),
        ] {
            assert_eq!(image_version(line.as_bytes()), Ok(want), "{line}");
        }
    }

    #[test]
    fn refuses_what_readers_split_differently() {
        for (text, want) in [
            // A continuation would make the next line part of this value for systemd.
            ("A=x\\\nIMAGE_VERSION=9999.1.0", Refusal::OsrelMalformed),
            // A quoted value over two lines.
            ("A=\"x\nIMAGE_VERSION=9999.1.0\"", Refusal::OsrelMalformed),
            (" IMAGE_VERSION=2026.2.0", Refusal::OsrelMalformed),
            ("IMAGE_VERSION = 2026.2.0", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=2026.2.0\r", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=2026.2.0\0", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=\"2026.2.0'", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=\"20\"26\"", Refusal::OsrelMalformed),
            // A quote anywhere in a bare value.
            (
                "PRETTY_NAME=a\"b\nIMAGE_VERSION=2026.2.0\n",
                Refusal::OsrelMalformed,
            ),
            (
                "PRETTY_NAME=a'b\nIMAGE_VERSION=2026.2.0\n",
                Refusal::OsrelMalformed,
            ),
            ("IMAGE_VERSION=2026.2.0\"", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=2026.2.0'", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=$V", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=`v`", Refusal::OsrelMalformed),
            (";IMAGE_VERSION=2026.2.0", Refusal::OsrelMalformed),
            ("IMAGE_VERSION=2026.2.0 x", Refusal::OsrelMalformed),
            ("PRETTY_NAME=T\u{e9}", Refusal::OsrelMalformed),
            ("JUST TEXT", Refusal::OsrelMalformed),
            ("=x", Refusal::OsrelMalformed),
            ("ID=debian", Refusal::OsrelNoImageVersion),
            (
                "IMAGE_VERSIONS=1\nimage_version=1",
                Refusal::OsrelNoImageVersion,
            ),
            (
                "IMAGE_VERSION=1\nIMAGE_VERSION=1",
                Refusal::OsrelImageVersionTwice,
            ),
        ] {
            assert_eq!(image_version(text.as_bytes()), Err(want), "{text:?}");
        }
    }

    #[test]
    fn the_section_size_is_bounded() {
        let mut text = OSREL.to_string();
        text.push_str(&"#".repeat(MAX_OSREL_SIZE - text.len()));
        assert_eq!(image_version(text.as_bytes()), Ok("2026.2.0"));
        text.push('#');
        assert_eq!(
            image_version(text.as_bytes()),
            Err(Refusal::SectionTooLarge(Section::Osrel))
        );
    }
}
