//! The Rust rules that copy a shell rule must give the same answer on the same input, so that
//! changing one without the other fails here:
//! - `cmdline::script_rules` and `image/check-cmdline.sh` (both modes);
//! - `Version::parse` and `valid_version` in `scripts/release/lib.sh` and in `image/build.sh`;
//! - `Version::parse` and its order and `valid_version` and `older` in the image's
//!   `check-extensions` (the platform extension's version rule of `torngat-install-extension`).
//!
//! It also holds `torngat-install-extension`'s text to the order of its AppArmor profiles' step.
//!
//! Each case runs the script with bash, on a fixed list and on seeded random combinations.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use common::Rng;
use torngat_hostupdate::Version;
use torngat_hostupdate::cmdline::{Mode, script_rules};

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

/// `image/check-cmdline.sh MODE` on `line` (as its standard input): passes or not.
fn script(mode: Mode, line: &[u8]) -> bool {
    let mode = match mode {
        Mode::Development => "dev",
        Mode::Release => "release",
    };
    let mut child = Command::new("bash")
        .arg(repo("image/check-cmdline.sh"))
        .args([mode, "test.efi"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(line).unwrap();
    let status = child.wait().unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "{status} on {line:?}");
    status.success()
}

const REQUIRED: [&str; 5] = [
    "root=/dev/mapper/root",
    "systemd.gpt_auto=no",
    "systemd.import_credentials=no",
    "rd.fstab=no",
    "panic=30",
];

/// Words that each rule of the script looks at, and some it must not trip on.
const WORDS: &[&str] = &[
    "rootfstype=ext4",
    "rw",
    "mount.usr=/dev/mapper/usr",
    "quiet",
    "console=ttyS0",
    "usrhash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "--",
    "-",
    "---",
    "torngat.test.boot-check=fail",
    "torngat.test.apparmor=complain",
    "rd.torngat.test.x",
    "torngat-test.x=1",
    "torngat.testx=1",
    "sysctl.kernel.panic=0",
    "sysctl/kernel/panic=0",
    "rd.sysctl.x=1",
    "sysctlx=1",
    "root=/dev/sda",
    "root",
    "root=",
    "rd.root=/dev/mapper/root",
    "ROOT=/dev/sda",
    "panic=0",
    "panic=30",
    "rd.panic=30",
    "panic",
    "panic=30=",
    "systemd.gpt-auto=no",
    "systemd.gpt_auto",
    "rd.systemd.gpt_auto=no",
    "systemd.gpt_auto=yes",
    "fstab=no",
    "rd.fstab=yes",
    "rd-fstab=no",
    "rd.rd.fstab=no",
    "systemd.import-credentials=no",
    "rd.systemd.import_credentials=0",
    "@=x",
    "*",
    "]",
    "[",
    "[x]=1",
    "a[b]=c",
    "$(id)",
    "${x}",
    "`id`",
    "~",
    "=",
    "=x",
    "a==b",
    "rd.",
    "rd.=x",
    "#",
    "!",
    "%s",
    "-n",
    "-e",
];

/// Bytes the form rules are about.
const ODD: &[&[u8]] = &[
    b"a\"b",
    b"a'b",
    b"a\\b",
    "caf\u{e9}".as_bytes(),
    b"\x7f",
    b"\xa0",
    b"x\xffy",
    b"\x01",
];

#[test]
fn check_cmdline_agrees_with_the_script() {
    let base = REQUIRED.join(" ");
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for end in [
        &b""[..],
        b"\n",
        b"\0",
        b"\n\0",
        b"\0\0",
        b"\0x",
        b"\n\n",
        b"\r",
        b"\r\n",
        b" ",
    ] {
        lines.push([base.as_bytes(), end].concat());
    }
    for start in [&b""[..], b" ", b"\n", b"\0", b"\t"] {
        lines.push([start, base.as_bytes()].concat());
    }
    for w in WORDS {
        lines.push(format!("{base} {w}").into_bytes());
        lines.push(format!("{w} {base}").into_bytes());
    }
    for odd in ODD {
        lines.push([base.as_bytes(), b" ", odd].concat());
    }
    for sep in [&b"  "[..], b"\t", b"\n", b"\x0b", b"\x0c", b"\r", b"\xa0"] {
        lines.push([base.as_bytes(), sep, b"quiet"].concat());
    }
    for o in REQUIRED {
        lines.push(base.replace(o, "").trim().replace("  ", " ").into_bytes());
    }
    lines.extend([b"".to_vec(), b"\0".to_vec(), b"\n".to_vec(), b"--".to_vec()]);

    // Random lines from those parts, mostly well formed so that the option rules are reached.
    let mut rng = Rng(0xC0DE_0087);
    for _ in 0..300 {
        let mut words: Vec<Vec<u8>> = REQUIRED
            .iter()
            .filter(|_| rng.below(8) != 0)
            .map(|w| w.as_bytes().to_vec())
            .collect();
        for _ in 0..rng.below(4) {
            let w = if rng.below(10) == 0 {
                ODD[rng.below(ODD.len())].to_vec()
            } else {
                WORDS[rng.below(WORDS.len())].as_bytes().to_vec()
            };
            let at = rng.below(words.len() + 1);
            words.insert(at, w);
        }
        let mut line = Vec::new();
        for (i, w) in words.iter().enumerate() {
            if i > 0 {
                line.extend_from_slice(if rng.below(20) == 0 { b"\t" } else { b" " });
            }
            line.extend_from_slice(w);
        }
        line.extend_from_slice([&b""[..], b"\n", b"\0", b"\n\0", b"\0\0"][rng.below(5)]);
        lines.push(line);
    }

    let mut passed = [0, 0];
    for line in &lines {
        for (i, mode) in [Mode::Development, Mode::Release].into_iter().enumerate() {
            let rust = script_rules(mode, line).is_ok();
            assert_eq!(
                rust,
                script(mode, line),
                "{mode:?} {:?}",
                String::from_utf8_lossy(line)
            );
            passed[i] += usize::from(rust);
        }
    }
    // Both answers occur often enough for the comparison to mean something.
    for p in passed {
        assert!(
            p > 30 && p < lines.len() - 30,
            "{passed:?} of {}",
            lines.len()
        );
    }
}

/// `valid_version` from `scripts/release/lib.sh` on `v`.
fn valid_version(v: &str) -> bool {
    let status = Command::new("bash")
        .args(["-c", "source \"$1\" && valid_version \"$2\"", "bash"])
        .arg(repo("scripts/release/lib.sh"))
        .arg(v)
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "{status} on {v:?}");
    status.success()
}

/// A bash program that loads the one-line definitions of `functions` from the script `$1`, as
/// `scripts/release/lib.sh` loads the release name rule (the scripts themselves need root), then
/// runs `then`. A function missing, or defined on more than one line, fails it with status 2.
fn with_definitions(functions: &[&str], then: &str) -> String {
    let mut program = String::new();
    for f in functions {
        program.push_str(&format!(
            "def=$(grep -E '^{f}\\(\\) \\{{' \"$1\") && [ \"$(wc -l <<<\"$def\")\" = 1 ] && eval \"$def\" || exit 2\n"
        ));
    }
    program + then
}

/// `valid_version` from `image/build.sh` on `v`.
fn build_valid_version(v: &str) -> bool {
    let status = Command::new("bash")
        .args([
            "-c",
            &with_definitions(&["valid_version"], "valid_version \"$2\""),
            "bash",
        ])
        .arg(repo("image/build.sh"))
        .arg(v)
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "{status} on {v:?}");
    status.success()
}

/// `check-extensions`' rules on each pair `(a, b)`, in one bash process: whether `a` and `b` are
/// release versions, and, when both are, whether `a` is older than `b`.
fn extension_rules(pairs: &[(String, String)]) -> Vec<(bool, bool, Option<bool>)> {
    let program = with_definitions(
        &["valid_version", "version_key", "older"],
        "yes() { if \"$@\"; then echo 1; else echo 0; fi; }
        while IFS= read -r -d '' a && IFS= read -r -d '' b; do
          va=$(yes valid_version \"$a\") vb=$(yes valid_version \"$b\") o=-
          [ \"$va$vb\" != 11 ] || o=$(yes older \"$a\" \"$b\")
          echo \"$va $vb $o\"
        done",
    );
    let mut child = Command::new("bash")
        .args(["-c", &program, "bash"])
        .arg(repo("image/mkosi.extra/usr/lib/torngat/check-extensions"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = Vec::new();
    for (a, b) in pairs {
        assert!(!a.contains('\0') && !b.contains('\0'));
        for s in [a, b] {
            input.extend_from_slice(s.as_bytes());
            input.push(0);
        }
    }
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", out.status);
    let lines: Vec<(bool, bool, Option<bool>)> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| {
            let w: Vec<&str> = l.split(' ').collect();
            let o = match w[2] {
                "-" => None,
                o => Some(o == "1"),
            };
            (w[0] == "1", w[1] == "1", o)
        })
        .collect();
    assert_eq!(lines.len(), pairs.len());
    lines
}

#[test]
fn versions_agree_with_the_release_scripts() {
    let mut cases: Vec<String> = [
        "2026.1.0",
        "2026.12.3",
        "2027.1.10",
        "0000.1.0",
        "9999.999.9999",
        "2026.0.0",
        "2026.01.0",
        "2026.1.00",
        "2026.1.01",
        "2026.1000.0",
        "2026.1.10000",
        "202.1.0",
        "20260.1.0",
        "2026.1.0\n",
        " 2026.1.0",
        "2026.1",
        "2026.1.0.0",
        "",
        "2026..0",
        "2026.1.0-rc1",
        "２０２６.1.0",
        "2026.1.٣",
        "2026.+1.0",
        "v2026.1.0",
    ]
    .map(String::from)
    .to_vec();
    let mut rng = Rng(0x0BAD_0087);
    // Mostly three parts, sometimes two or four, of digits (leading zeros included), now and then
    // another character.
    let alphabet = b"00123456789123456789a-+ ";
    for _ in 0..300 {
        let count = [3, 3, 3, 2, 4][rng.below(5)];
        let parts: Vec<String> = (0..count)
            .map(|i| {
                let len = if i == 0 {
                    3 + rng.below(3)
                } else {
                    rng.below(6)
                };
                let pool = if rng.below(10) == 0 {
                    alphabet.len()
                } else {
                    20
                };
                (0..len)
                    .map(|_| alphabet[rng.below(pool)] as char)
                    .collect()
            })
            .collect();
        cases.push(parts.join("."));
    }
    let mut passed = 0;
    for v in &cases {
        let rust = Version::parse(v).is_some();
        assert_eq!(rust, valid_version(v), "{v:?}");
        assert_eq!(rust, build_valid_version(v), "build.sh: {v:?}");
        passed += usize::from(rust);
    }
    assert!(passed > 10, "{passed} of {}", cases.len());
    // check-extensions' copy too (one function, for the new version and the merged one).
    let pairs: Vec<(String, String)> = cases
        .iter()
        .map(|v| (v.clone(), "2026.1.0".into()))
        .collect();
    for ((a, _), (va, vb, _)) in pairs.iter().zip(extension_rules(&pairs)) {
        assert_eq!(va, Version::parse(a).is_some(), "check-extensions: {a:?}");
        assert!(vb);
    }
}

/// The platform extension's version rule (`check-extensions --update`, run by
/// `torngat-install-extension`) orders versions as `Version` does, the order the host image's
/// `newer` uses: an extension is refused when it is older than the merged one, and only then.
#[test]
fn the_extension_version_rule_orders_as_version() {
    let mut versions: Vec<String> = [
        "2026.1.0",
        "2026.1.1",
        "2026.1.9",
        "2026.1.10",
        "2026.2.0",
        "2026.9.0",
        "2026.10.0",
        "2026.99.9999",
        "2026.100.0",
        "2026.999.9999",
        "2027.1.0",
        "0999.1.0",
        "1000.1.0",
        "0000.1.0",
        "9999.999.9999",
    ]
    .map(String::from)
    .to_vec();
    let mut rng = Rng(0x0E87_0002);
    for _ in 0..30 {
        // Nearby numbers, so that the parts often tie and the later ones decide.
        let year = 2025 + rng.below(3);
        let release = 1 + [rng.below(3), rng.below(120)][rng.below(2)];
        let revision = [rng.below(3), rng.below(1200)][rng.below(2)];
        versions.push(format!("{year}.{release}.{revision}"));
    }
    let pairs: Vec<(String, String)> = versions
        .iter()
        .flat_map(|a| versions.iter().map(move |b| (a.clone(), b.clone())))
        .collect();
    let (mut older, mut not) = (0, 0);
    for ((a, b), (va, vb, o)) in pairs.iter().zip(extension_rules(&pairs)) {
        let (x, y) = (Version::parse(a).unwrap(), Version::parse(b).unwrap());
        assert!(va && vb, "{a} {b}");
        assert_eq!(o, Some(x < y), "older {a} {b}");
        // The host image's rule on the same pair: `newer` refuses exactly what is not above.
        assert_eq!(
            torngat_hostupdate::version::newer(y, a).is_ok(),
            x < y,
            "{a} {b}"
        );
        if x < y { older += 1 } else { not += 1 }
    }
    assert!(older > 100 && not > 100, "{older} {not}");
}

/// `torngat-install-extension` and the agent's AppArmor profiles (#144 step 1, S1-9b, owner's
/// decision Q142 a): after each merge the script makes (the install, the rollback, the recovery
/// of a run cut short) the merged extension's profiles are loaded before anything else, a load
/// that fails at the install puts the previous extension back as a merge that fails does, and the
/// agent is restarted only by the exit trap, after every load. The text of the commands printed
/// for the operator (`*_cmd=`) is not code the script runs. What the steps do is in
/// `scripts/test-image-keys.sh` (the `installer, …` cases).
#[test]
fn the_installer_loads_the_profiles_before_it_restarts_the_agent() {
    let script =
        std::fs::read_to_string(repo("image/mkosi.extra/usr/sbin/torngat-install-extension"))
            .unwrap();
    let code: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        code.iter()
            .filter(|l| l.starts_with("load_profile() {"))
            .count(),
        1,
        "one load_profile"
    );
    let mut install = 0;
    let mut then_load = 0;
    let mut without_load = Vec::new();
    for (i, l) in code.iter().enumerate() {
        if !l.split_whitespace().any(|w| w == "refresh") {
            continue;
        }
        if l.starts_with("if ! refresh || ") && l.ends_with(" || ! load_profile; then") {
            install += 1;
        } else if l.starts_with("refresh || stuck ")
            && code
                .get(i + 1)
                .is_some_and(|n| n.starts_with("load_profile || stuck "))
        {
            then_load += 1;
        } else {
            without_load.push(*l);
        }
    }
    assert!(
        without_load.is_empty(),
        "merges without a load of the profiles right after: {without_load:?}"
    );
    assert_eq!((install, then_load), (1, 2), "the three merges");
    // The agent's restart: one line, in `restart_agent`, which only the exit trap calls. Printed
    // commands (`*_cmd=`) and messages (`echo`) are not code that restarts anything.
    let runs = |l: &&&str| {
        let printed = l
            .split_once('=')
            .is_some_and(|(k, _)| k.ends_with("_cmd") && !k.contains(' '));
        !printed && !l.starts_with("echo ")
    };
    let restarts: Vec<&&str> = code
        .iter()
        .filter(|l| runs(l) && l.contains("restart torngatd"))
        .collect();
    assert_eq!(restarts, [&"systemctl restart torngatd.service || true"]);
    let calls: Vec<&&str> = code
        .iter()
        .filter(|l| runs(l) && l.contains("restart_agent"))
        .collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(*calls[0], "restart_agent() {", "{calls:?}");
    let trap = calls[1];
    assert!(trap.starts_with("trap "), "{calls:?}");
    // Q221 a: always restarted, also when it is not running (a start refused for want of its
    // profile), so that it runs under the profiles just loaded; the controller program only if it
    // runs (the agent starts it on a member).
    assert!(
        trap.contains("restart_agent;")
            && !trap.contains("try-restart torngatd")
            && trap.contains("systemctl try-restart torngat-controller.service"),
        "{trap}"
    );
    // Q227 b: but not when it is masked for maintenance (the test is in restart_agent, before the
    // restart; what it does is in scripts/test-image-keys.sh).
    let body: Vec<&&str> = code
        .iter()
        .skip_while(|l| **l != "restart_agent() {")
        .take_while(|l| **l != "}")
        .collect();
    let masked = body
        .iter()
        .position(|l| l.contains("show -P LoadState torngatd.service") && l.contains("= masked"));
    let restart = body.iter().position(|l| l.contains("restart torngatd"));
    assert!(
        masked.is_some() && masked < restart,
        "restart_agent: {body:?}"
    );
}

/// `torngat-install-extension` refuses an extension without the agent's profiles (#144 step 1,
/// S1-9b, owner's decision Q168 a): the install tests that the profile file is a regular file and
/// not empty (`-f`, `-s`; never `-e`, which a dangling link or an empty file would get wrong)
/// before it loads it, and the command printed for a merge by hand loads the profiles before it
/// restarts the agent (Q179 a). What the steps do is in `scripts/test-image-keys.sh`.
#[test]
fn the_installer_refuses_an_extension_without_profiles() {
    let script =
        std::fs::read_to_string(repo("image/mkosi.extra/usr/sbin/torngat-install-extension"))
            .unwrap();
    let code: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let has: Vec<&&str> = code
        .iter()
        .filter(|l| l.starts_with("has_profiles() {"))
        .collect();
    assert_eq!(has.len(), 1, "one has_profiles, on one line: {has:?}");
    let words: Vec<&str> = has[0].split_whitespace().collect();
    assert!(
        words.contains(&"-f") && words.contains(&"-s") && !words.contains(&"-e"),
        "{has:?}"
    );
    assert!(
        has[0].contains("/usr/lib/torngat/apparmor.d/torngat-agent"),
        "{has:?}"
    );
    let install: Vec<&&str> = code
        .iter()
        .filter(|l| l.starts_with("if ! refresh || "))
        .collect();
    assert_eq!(install.len(), 1, "{install:?}");
    assert!(
        install[0].ends_with(" || ! has_profiles || ! load_profile; then"),
        "the install tests the profiles before it loads them: {install:?}"
    );
    let merge: Vec<&&str> = code
        .iter()
        .filter(|l| l.starts_with("merge_cmd="))
        .collect();
    assert_eq!(merge.len(), 1, "{merge:?}");
    let at = |what: &str| merge[0].find(what);
    let sysext = at("restart systemd-sysext");
    let load = at("reload-or-restart torngat-apparmor");
    let restart = at("systemctl restart torngatd");
    assert!(
        sysext.is_some() && load.is_some() && restart.is_some(),
        "merge_cmd merges, loads the profiles and restarts the agent: {merge:?}"
    );
    assert!(sysext < load && load < restart, "{merge:?}");
    // Q221 a: the printed commands restart the agent whether it runs or not, as the script does.
    for line in code
        .iter()
        .filter(|l| l.starts_with("merge_cmd=") || l.starts_with("load_cmd="))
    {
        assert!(
            line.contains("systemctl restart torngatd") && !line.contains("try-restart torngatd"),
            "{line}"
        );
    }
}

/// The administrator's guide quotes the command the installer prints for a merge by hand as it is
/// printed (a table cell, so `|` is written `\|`): an operator runs what the guide says.
#[test]
fn the_guide_quotes_the_installer_s_merge_command() {
    let script =
        std::fs::read_to_string(repo("image/mkosi.extra/usr/sbin/torngat-install-extension"))
            .unwrap();
    let merge: Vec<&str> = script
        .lines()
        .filter_map(|l| l.strip_prefix("merge_cmd=\""))
        .collect();
    assert_eq!(merge.len(), 1, "{merge:?}");
    let raw = merge[0].strip_suffix('"').unwrap();
    // A fixed text: no `$` but an escaped one (`\$`, printed as `$`, Q227 b's mask test).
    assert!(
        !raw.replace("\\$", "").contains('$'),
        "merge_cmd is a fixed text: {raw}"
    );
    let merge = raw.replace("\\$", "$").replace("\\\"", "\"");
    let guide = std::fs::read_to_string(repo("docs/admin/troubleshooting.md")).unwrap();
    let quoted = format!(" && {}`", merge.replace('|', "\\|"));
    assert!(
        guide.contains(&quoted),
        "docs/admin/troubleshooting.md does not quote the printed command: {merge}"
    );
}

/// The os-release the image build writes (`image/mkosi.postinst.chroot`, plus the two lines mkosi
/// adds) states the layout `check` requires, in the form it accepts: if the build stops writing
/// `TORNGAT_LAYOUT=1` (or writes it quoted, twice, or with another value), no real image can be
/// staged and this fails. The heredoc is expanded by bash itself. This covers the build script's
/// text, not the built image: that the line reaches the signed `.osrel` is checked only by the lab
/// script `image/test/host-update.sh` (scenario 1).
#[test]
fn the_image_build_writes_the_layout_line_check_requires() {
    let script = std::fs::read_to_string(repo("image/mkosi.postinst.chroot")).unwrap();
    let start = script.find("cat >/usr/lib/os-release.new <<EOR\n").unwrap();
    let end = start + script[start..].find("\nEOR\n").unwrap() + "\nEOR\n".len();
    let heredoc = script[start..end].replace("/usr/lib/os-release.new", "/dev/stdout");
    let program = format!(
        "version=2026.9.0 name=test VERSION_ID=13 VERSION='13 (trixie)' VERSION_CODENAME=trixie\n{heredoc}"
    );
    let out = Command::new("bash")
        .args(["-c", &program])
        .output()
        .unwrap();
    assert!(out.status.success());
    // What mkosi appends.
    let mut osrel = out.stdout;
    osrel.extend_from_slice(b"IMAGE_ID=torngat\nIMAGE_VERSION=2026.9.0\n");
    assert_eq!(
        torngat_hostupdate::osrel::layout(&osrel),
        Ok(torngat_hostupdate::layout::LAYOUT)
    );
    assert_eq!(
        torngat_hostupdate::osrel::image_version(&osrel),
        Ok("2026.9.0")
    );
}
