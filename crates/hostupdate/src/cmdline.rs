//! The UKI's signed kernel command line.
//!
//! [`script_rules`] is `image/check-cmdline.sh`, rule for rule and in the same order: the build
//! runs the script on every UKI it makes, and an update must not install a UKI the build would have
//! refused. `tests/scripts.rs` runs both on the same list of lines and requires the same answer,
//! so that a change to one without the other fails CI. The update check adds two rules of its
//! own, outside the script: the section is at most [`MAX_CMDLINE_SIZE`] bytes, and it carries
//! exactly one `usrhash=`.

use crate::{Refusal, RootHash};

/// Largest `.cmdline` section: x86's `COMMAND_LINE_SIZE` (2048, its NUL included). The kernel
/// cuts a longer line, and would then not read the words after the cut that this check read.
pub const MAX_CMDLINE_SIZE: usize = 2048;

/// Which build's rules: a development image may carry `torngat.test.` switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Development,
    Release,
}

/// Why `image/check-cmdline.sh` refuses a line (one value per `die` of the script).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CmdlineFault {
    #[error("a NUL inside the command line")]
    NulInside,
    #[error("the command line is not words of printable ASCII one space apart")]
    NotWords,
    #[error("a quote or a backslash in the command line")]
    QuoteOrBackslash,
    #[error("-- in the command line")]
    DoubleDash,
    #[error("a torngat.test. option in a release command line")]
    TestSwitch,
    #[error("a sysctl option in the command line")]
    Sysctl,
    #[error("a required option with another value")]
    WrongValue,
    #[error("a required option is missing")]
    Missing,
    #[error("root= or panic= is not there exactly once")]
    NotOnce,
}

/// The options every command line must have, as `check-cmdline.sh`'s `required` lists them.
const REQUIRED: [&str; 5] = [
    "root=/dev/mapper/root",
    "systemd.gpt_auto=no",
    "systemd.import_credentials=no",
    "rd.fstab=no",
    "panic=30",
];

/// An option's name as the kernel's initrd and systemd both read it: `-` is `_`, and one `rd.`
/// prefix is dropped (the script's `norm`, which replaces first and strips after).
fn norm(key: &str) -> String {
    let k = key.replace('-', "_");
    match k.strip_prefix("rd.") {
        Some(rest) => rest.to_string(),
        None => k,
    }
}

/// The line the script checks: at most one NUL, as the last byte and after something, then at
/// most one trailing newline removed.
fn line(section: &[u8]) -> Result<&[u8], CmdlineFault> {
    let text = match section.iter().position(|&b| b == 0) {
        None => section,
        Some(at) if at > 0 && at + 1 == section.len() => &section[..at],
        Some(_) => return Err(CmdlineFault::NulInside),
    };
    Ok(text.strip_suffix(b"\n").unwrap_or(text))
}

/// The words of a line that passes the script's form rules.
fn words(section: &[u8]) -> Result<Vec<&str>, CmdlineFault> {
    let text = line(section)?;
    let printable = |w: &[u8]| !w.is_empty() && w.iter().all(|b| (0x21..=0x7E).contains(b));
    if !text.split(|&b| b == b' ').all(printable) {
        return Err(CmdlineFault::NotWords);
    }
    if text.iter().any(|b| matches!(b, b'"' | b'\'' | b'\\')) {
        return Err(CmdlineFault::QuoteOrBackslash);
    }
    // Printable ASCII: valid UTF-8.
    let text = std::str::from_utf8(text).map_err(|_| CmdlineFault::NotWords)?;
    Ok(text.split(' ').collect())
}

/// `image/check-cmdline.sh MODE` on `section` (the `.cmdline` section's bytes as they are).
pub fn script_rules(mode: Mode, section: &[u8]) -> Result<(), CmdlineFault> {
    let words = words(section)?;
    let want = |k: &str| {
        REQUIRED
            .iter()
            .find(|o| o.split_once('=').is_some_and(|(n, _)| norm(n) == k))
            .and_then(|o| o.split_once('=').map(|(_, v)| v))
    };
    let (mut root, mut panic) = (0, 0);
    for w in &words {
        if *w == "--" {
            return Err(CmdlineFault::DoubleDash);
        }
        let (key, value) = match w.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (*w, None),
        };
        let k = norm(key);
        if mode == Mode::Release && k.starts_with("torngat.test.") {
            return Err(CmdlineFault::TestSwitch);
        }
        if k.starts_with("sysctl.") || k.starts_with("sysctl/") {
            return Err(CmdlineFault::Sysctl);
        }
        let Some(wanted) = want(&k) else { continue };
        // A word without = is a boolean's yes.
        if value != Some(wanted) {
            return Err(CmdlineFault::WrongValue);
        }
        match k.as_str() {
            "root" => root += 1,
            "panic" => panic += 1,
            _ => {}
        }
    }
    if !REQUIRED.iter().all(|o| words.contains(o)) {
        return Err(CmdlineFault::Missing);
    }
    if root != 1 || panic != 1 {
        return Err(CmdlineFault::NotOnce);
    }
    Ok(())
}

/// The update's check of a UKI's `.cmdline`: at most [`MAX_CMDLINE_SIZE`] bytes, the script's
/// release rules, and exactly one `usrhash=` (in any spelling the initrd reads: `rd.usrhash=`
/// counts too), written `usrhash=` and 64 lowercase hex digits. Returns that root hash.
pub fn check(section: &[u8]) -> Result<RootHash, Refusal> {
    if section.len() > MAX_CMDLINE_SIZE {
        return Err(Refusal::SectionTooLarge(crate::Section::Cmdline));
    }
    script_rules(Mode::Release, section).map_err(Refusal::Cmdline)?;
    // The script passed: words() cannot fail.
    usrhash(&words(section).map_err(Refusal::Cmdline)?)
}

/// The root hash of `/usr` named by a command line's one `usrhash=`.
pub(crate) fn usrhash(words: &[&str]) -> Result<RootHash, Refusal> {
    let mut found = words
        .iter()
        .filter(|w| norm(w.split_once('=').map_or(**w, |(k, _)| k)) == "usrhash");
    match (found.next(), found.next()) {
        (None, _) => Err(Refusal::UsrhashMissing),
        (Some(_), Some(_)) => Err(Refusal::UsrhashTwice),
        (Some(w), None) => w
            .strip_prefix("usrhash=")
            .and_then(RootHash::from_hex)
            .ok_or(Refusal::UsrhashMalformed),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const BASE: &str = "root=/dev/mapper/root systemd.gpt_auto=no systemd.import_credentials=no \
                        rd.fstab=no panic=30";
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn release(line: &str) -> Result<(), CmdlineFault> {
        script_rules(Mode::Release, line.as_bytes())
    }

    #[test]
    fn each_rule_has_its_fault() {
        use CmdlineFault::*;
        for (line, want) in [
            (BASE.to_string(), Ok(())),
            (format!("{BASE}\n"), Ok(())),
            (format!("{BASE}\0"), Ok(())),
            (format!("{BASE}\n\0"), Ok(())),
            (format!("{BASE}\0\0"), Err(NulInside)),
            (format!("{BASE}\0x"), Err(NulInside)),
            ("\0".to_string(), Err(NulInside)),
            (String::new(), Err(NotWords)),
            (format!("{BASE}\n\n"), Err(NotWords)),
            (format!(" {BASE}"), Err(NotWords)),
            (format!("{BASE}  quiet"), Err(NotWords)),
            (format!("{BASE}\tquiet"), Err(NotWords)),
            (format!("{BASE} caf\u{e9}"), Err(NotWords)),
            (format!("{BASE} a=\"b\""), Err(QuoteOrBackslash)),
            (format!("{BASE} a\\b"), Err(QuoteOrBackslash)),
            (format!("{BASE} -- init=/bin/sh"), Err(DoubleDash)),
            (
                format!("{BASE} torngat.test.boot-check=fail"),
                Err(TestSwitch),
            ),
            (format!("{BASE} rd.torngat.test.x"), Err(TestSwitch)),
            (format!("{BASE} sysctl.kernel.panic=0"), Err(Sysctl)),
            (format!("{BASE} rd.sysctl/kernel/panic=0"), Err(Sysctl)),
            (format!("{BASE} panic=0"), Err(WrongValue)),
            (format!("{BASE} systemd.gpt-auto"), Err(WrongValue)),
            (
                format!("{BASE} rd.systemd.import-credentials=yes"),
                Err(WrongValue),
            ),
            (format!("{BASE} fstab=yes"), Err(WrongValue)),
            (BASE.replace("rd.fstab=no", "fstab=no"), Err(Missing)),
            (format!("{BASE} root=/dev/mapper/root"), Err(NotOnce)),
            (format!("{BASE} rd.panic=30"), Err(NotOnce)),
        ] {
            assert_eq!(release(&line), want, "{line:?}");
        }
        assert_eq!(
            script_rules(
                Mode::Development,
                format!("{BASE} torngat.test.x=1").as_bytes()
            ),
            Ok(())
        );
    }

    #[test]
    fn exactly_one_usrhash() {
        let ok = format!("{BASE} usrhash={HASH}");
        assert_eq!(check(ok.as_bytes()).unwrap().to_string(), HASH);
        for (line, want) in [
            (BASE.to_string(), Refusal::UsrhashMissing),
            (format!("{ok} usrhash={HASH}"), Refusal::UsrhashTwice),
            (format!("{ok} rd.usrhash={HASH}"), Refusal::UsrhashTwice),
            (format!("{ok} usrhash"), Refusal::UsrhashTwice),
            (
                format!("{BASE} rd.usrhash={HASH}"),
                Refusal::UsrhashMalformed,
            ),
            (
                format!("{BASE} usrhash={}", HASH.to_uppercase()),
                Refusal::UsrhashMalformed,
            ),
            (
                format!("{BASE} usrhash={}", &HASH[1..]),
                Refusal::UsrhashMalformed,
            ),
            (format!("{BASE} usrhash={HASH}0"), Refusal::UsrhashMalformed),
        ] {
            assert_eq!(check(line.as_bytes()), Err(want), "{line:?}");
        }
        assert_eq!(
            check(format!("{ok} torngat.test.x").as_bytes()),
            Err(Refusal::Cmdline(CmdlineFault::TestSwitch))
        );
    }

    #[test]
    fn the_section_size_is_bounded() {
        let mut line = format!("{BASE} usrhash={HASH} ");
        line.push_str(&"x".repeat(MAX_CMDLINE_SIZE - line.len()));
        assert_eq!(line.len(), MAX_CMDLINE_SIZE);
        assert!(check(line.as_bytes()).is_ok());
        line.push('x');
        assert_eq!(
            check(line.as_bytes()),
            Err(Refusal::SectionTooLarge(crate::Section::Cmdline))
        );
    }
}
