//! The Rust rules that copy a shell rule must give the same answer on the same input, so that
//! changing one without the other fails here:
//! - `cmdline::script_rules` and `image/check-cmdline.sh` (both modes);
//! - `Version::parse` and `valid_version` in `scripts/release/lib.sh` and in `image/build.sh`.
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

/// `valid_version` from `image/build.sh` on `v`: its one-line definition, loaded as
/// `scripts/release/lib.sh` loads the release name rule (the script itself needs root).
fn build_valid_version(v: &str) -> bool {
    let status = Command::new("bash")
        .args([
            "-c",
            "def=$(grep -E '^valid_version\\(\\) \\{' \"$1\") && [ \"$(wc -l <<<\"$def\")\" = 1 ] && eval \"$def\" && valid_version \"$2\"",
            "bash",
        ])
        .arg(repo("image/build.sh"))
        .arg(v)
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "{status} on {v:?}");
    status.success()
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
