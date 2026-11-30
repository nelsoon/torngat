//! The release name rule and the way the name is read from the workspace manifest. Used by
//! `build.rs` (which includes this file) and tested with the crate, so a normal `cargo test` runs
//! these tests.
//!
//! The rule and the reading are the same in `image/build.sh` and `image/mkosi.postinst.chroot`
//! (tested by `scripts/test-release-name.sh` with the same cases): the exact key `release-name` in
//! `[workspace.metadata.torngat]`, its value up to the closing quote, a comment allowed after the
//! header and after the value, one definition only; the name is 1 to 32 ASCII characters, letters,
//! digits, `.`, `_` or `-`, the first a letter or a digit.

const MAX_LEN: usize = 32;

/// Whether `name` follows the rule.
pub(crate) fn valid(name: &str) -> bool {
    let mut bytes = name.bytes();
    (1..=MAX_LEN).contains(&name.len())
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// The value of `release-name` in `[workspace.metadata.torngat]`, checked.
pub(crate) fn from_manifest(manifest: &str) -> Result<&str, String> {
    let mut in_section = false;
    let mut found: Option<&str> = None;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let header = line.split_once('#').map_or(line, |(h, _)| h).trim();
            in_section = header == "[workspace.metadata.torngat]";
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "release-name" {
            continue;
        }
        if found.is_some() {
            return Err("release-name is defined twice in [workspace.metadata.torngat]".into());
        }
        let (value, after) = rest
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.split_once('"'))
            .ok_or("release-name must be a string: release-name = \"...\"")?;
        let after = after.trim();
        if !after.is_empty() && !after.starts_with('#') {
            return Err(format!(
                "release-name: unexpected text after the value: {after:?}"
            ));
        }
        found = Some(value);
    }
    let value = found.ok_or("[workspace.metadata.torngat] release-name is missing")?;
    if !valid(value) {
        return Err(format!(
            "release-name {value:?} must be 1 to {MAX_LEN} characters: letters, digits, '.', '_' or '-', \
             the first a letter or a digit"
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same cases as `scripts/test-release-name.sh`.
    #[test]
    fn name_rule_boundaries() {
        let ok = ["a", "7", &"a".repeat(32), "unnamed", "a.b_c-d", "A1"];
        let refused = [
            "",
            &"a".repeat(33),
            ".a",
            "-a",
            "_a",
            "a b",
            "a\"b",
            "a'b",
            "a$b",
            "aé",
            "é",
            "a\n",
            "a\\n",
        ];
        for n in ok {
            assert!(valid(n), "should be accepted: {n:?}");
        }
        for n in refused {
            assert!(!valid(n), "should be refused: {n:?}");
        }
    }

    fn manifest(body: &str) -> String {
        format!(
            "[workspace]\nmembers = []\n\n[workspace.metadata.torngat]\n{body}\n[other]\nx = 1\n"
        )
    }

    #[test]
    fn manifest_reading() {
        let cases: &[(&str, Option<&str>)] = &[
            ("release-name = \"a\"", Some("a")),
            ("release-name = \"unnamed\" # a comment", Some("unnamed")),
            ("  release-name=\"a.b\"  ", Some("a.b")),
            (
                &format!("release-name = \"{}\"", "a".repeat(32)),
                Some(&"a".repeat(32)),
            ),
            (&format!("release-name = \"{}\"", "a".repeat(33)), None),
            ("release-name = \"\"", None),
            ("release-name = \".a\"", None),
            ("release-name = \"-a\"", None),
            ("release-name = \"_a\"", None),
            ("release-name = \"a b\"", None),
            ("release-name = \"a$b\"", None),
            ("release-name = \"aé\"", None),
            ("release-name = \"a\\n\"", None),
            ("release-name = 'a'", None),
            ("release-name = \"a\" trailing", None),
            ("release-name = \"a\"\nrelease-name = \"b\"", None),
            ("release-names = \"a\"", None),
            ("", None),
        ];
        for (body, want) in cases {
            let text = manifest(body);
            assert_eq!(from_manifest(&text).ok(), *want, "{body:?}");
        }
    }

    #[test]
    fn manifest_section() {
        let other = "[workspace.metadata.other]\nrelease-name = \"a\"\n";
        assert!(from_manifest(other).is_err());
        let commented = "[workspace.metadata.torngat] # here\nrelease-name = \"a\"\n";
        assert_eq!(from_manifest(commented).ok(), Some("a"));
    }

    #[test]
    fn workspace_manifest() {
        let text = include_str!("../../Cargo.toml");
        assert_eq!(from_manifest(text).ok(), Some(crate::version::NAME));
    }
}
