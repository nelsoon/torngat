//! `torngatd` refuses PEM armour in any argument before parsing it (#257): a key file pasted by
//! mistake into a name, a host or a device is never echoed, recorded or acted on.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn key_armour_is_refused_in_every_argument_before_parsing() {
    let (file, _) = common::admin_key();
    let lines: Vec<&str> = file.lines().filter(|l| l.starts_with("-----")).collect();
    assert!(lines.len() >= 2);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("d");
    let data = data.to_str().unwrap();
    for text in std::iter::once(file.as_str()).chain(lines) {
        let cases: Vec<Vec<&str>> = vec![
            vec!["init", "--name", text],
            vec![
                "join",
                "--controller",
                text,
                "--token-file",
                "t",
                "--name",
                "n",
            ],
            vec![
                "join",
                "--controller",
                "c",
                "--token-file",
                "t",
                "--name",
                text,
            ],
            vec!["init", "--tpm-device", text],
            vec!["restore", "--keep-standby", text],
            vec!["restore", "--backup", text],
            vec!["set-controller", text],
            vec!["set-admin-key", text],
            vec!["set-admin-key", "--name", text, "fp"],
            vec!["--data", text],
            vec!["no-such-command", text],
            vec!["init", "--data", data, "--admin-key", text],
        ];
        for argv in cases {
            let o = run(&argv);
            assert_eq!(o.status.code(), Some(2), "{argv:?}");
            let said = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(said.contains("PEM armour"), "{said}");
            assert!(
                !said.contains("BEGIN") && !said.contains("PRIVATE"),
                "{said}"
            );
        }
    }
    assert!(!std::path::Path::new(data).exists());
}

/// An argument that is not UTF-8 and holds armour is refused as well.
#[cfg(unix)]
#[test]
fn armour_in_an_argument_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let bad = std::ffi::OsStr::from_bytes(b"x\xff-----BEGIN PRIVATE KEY-----\xfe");
    let o = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["init", "--name"])
        .arg(bad)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(
        said.contains("PEM armour") && !said.contains("BEGIN"),
        "{said}"
    );
}

#[test]
fn an_argument_with_dashes_is_not_refused() {
    for argv in [
        &["init", "--name", "a-b"][..],
        &["init", "--name", "a----b"],
    ] {
        let o = run(argv);
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(!said.contains("PEM armour"), "{argv:?}: {said}");
        assert!(said.contains("required arguments"), "{argv:?}: {said}");
    }
}
