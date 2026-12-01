//! The UKI's `.osrel` section (an os-release file): its `IMAGE_VERSION` and the disk layout it
//! states (`TORNGAT_LAYOUT=1`).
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

/// The one line `key=` of an os-release file: its value as written and without its quotes.
/// `twice` is the refusal for a second one.
fn find<'a>(
    section: &'a [u8],
    key: &str,
    twice: Refusal,
) -> Result<Option<(&'a str, &'a str)>, Refusal> {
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
        let (k, raw) = line.split_once('=').ok_or(Refusal::OsrelMalformed)?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Refusal::OsrelMalformed);
        }
        let v = value(raw).ok_or(Refusal::OsrelMalformed)?;
        if k == key && found.replace((raw, v)).is_some() {
            return Err(twice);
        }
    }
    Ok(found)
}

/// The value of the one line `key=` of an os-release or extension-release file of the running
/// system, without its quotes, for showing (node status): `None` when the file is not in the
/// subset this module accepts, the key is missing, or it is there twice.
pub fn one_value<'a>(file: &'a [u8], key: &str) -> Option<&'a str> {
    // The refusal for a second line is not shown: any value is as good as another.
    find(file, key, Refusal::OsrelMalformed)
        .ok()
        .flatten()
        .map(|(_, v)| v)
}

/// The one `IMAGE_VERSION` of an os-release file.
pub fn image_version(section: &[u8]) -> Result<&str, Refusal> {
    find(section, "IMAGE_VERSION", Refusal::OsrelImageVersionTwice)?
        .map(|(_, v)| v)
        .ok_or(Refusal::OsrelNoImageVersion)
}

/// The one `TORNGAT_LAYOUT` of an os-release file: the disk layout the image needs. Stricter than
/// the other keys: the value must be bare (`TORNGAT_LAYOUT=1`, not `TORNGAT_LAYOUT="1"`), since
/// it is a statement a caller acts on. Whether the layout is a supported one is for the caller
/// ([`crate::layout::LAYOUT`]).
pub fn layout(section: &[u8]) -> Result<&str, Refusal> {
    match find(section, "TORNGAT_LAYOUT", Refusal::OsrelLayoutTwice)? {
        None => Err(Refusal::OsrelNoLayout),
        Some((raw, v)) if raw == v => Ok(v),
        Some(_) => Err(Refusal::LayoutUnsupported),
    }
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
    fn one_value_reads_a_running_systems_file() {
        let ext =
            "ID=debian\nVERSION_ID=13\nSYSEXT_ID=torngat-platform\nSYSEXT_VERSION_ID=2026.1.0\n";
        assert_eq!(
            one_value(ext.as_bytes(), "SYSEXT_VERSION_ID"),
            Some("2026.1.0")
        );
        assert_eq!(
            one_value(OSREL.as_bytes(), "IMAGE_VERSION"),
            Some("2026.2.0")
        );
        assert_eq!(one_value(OSREL.as_bytes(), "VARIANT"), Some("Host"));
        assert_eq!(one_value(OSREL.as_bytes(), "SYSEXT_VERSION_ID"), None);
        // Twice, or a file another reader would split differently: nothing.
        assert_eq!(one_value(b"A=1\nA=1\n", "A"), None);
        assert_eq!(one_value(b"B=x\\\nA=1\n", "A"), None);
        assert_eq!(one_value(b"A=1\x1b[2J\n", "A"), None);
    }

    #[test]
    fn the_layout_is_one_bare_line() {
        let with = |line: &str| layout(format!("{OSREL}{line}\n").as_bytes()).map(str::to_owned);
        assert_eq!(with("TORNGAT_LAYOUT=1").as_deref(), Ok("1"));
        assert_eq!(with("TORNGAT_LAYOUT=2").as_deref(), Ok("2"));
        assert_eq!(with("TORNGAT_LAYOUT=").as_deref(), Ok(""));
        assert_eq!(layout(OSREL.as_bytes()), Err(Refusal::OsrelNoLayout));
        assert_eq!(with("# TORNGAT_LAYOUT=1"), Err(Refusal::OsrelNoLayout));
        assert_eq!(with("torngat_layout=1"), Err(Refusal::OsrelNoLayout));
        assert_eq!(with("TORNGAT_LAYOUT_X=1"), Err(Refusal::OsrelNoLayout));
        for twice in [
            "TORNGAT_LAYOUT=1\nTORNGAT_LAYOUT=1",
            "TORNGAT_LAYOUT=1\nTORNGAT_LAYOUT=2",
        ] {
            assert_eq!(with(twice), Err(Refusal::OsrelLayoutTwice), "{twice}");
        }
        // A quoted value is not bare.
        for line in [
            "TORNGAT_LAYOUT=\"1\"",
            "TORNGAT_LAYOUT='1'",
            "TORNGAT_LAYOUT=\"\"",
        ] {
            assert_eq!(with(line), Err(Refusal::LayoutUnsupported), "{line}");
        }
        // Anything the other keys refuse is refused here too.
        assert_eq!(with("TORNGAT_LAYOUT=1 "), Err(Refusal::OsrelMalformed));
        assert_eq!(with("TORNGAT_LAYOUT=$1"), Err(Refusal::OsrelMalformed));
        // The layout line does not change what the version reads.
        let text = format!("{OSREL}TORNGAT_LAYOUT=1\nTORNGAT_LAYOUT=1\n");
        assert_eq!(image_version(text.as_bytes()), Ok("2026.2.0"));
        // The section limit applies.
        let mut text = format!("{OSREL}TORNGAT_LAYOUT=1\n");
        text.extend(std::iter::repeat_n('#', MAX_OSREL_SIZE - text.len()));
        assert_eq!(layout(text.as_bytes()), Ok("1"));
        text.extend(['#']);
        assert_eq!(
            layout(text.as_bytes()),
            Err(Refusal::SectionTooLarge(Section::Osrel))
        );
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
