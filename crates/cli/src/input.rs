use crate::Cli;
use std::io::Read;
use std::path::PathBuf;

/// `torngat api`'s body, from the file given to `--data` or from standard input (`-`), since it is
/// refused when it holds a private key. Only the final buffer is erased when dropped: the copies a
/// reallocation leaves behind, and standard input's own buffer, are not (a file's buffer is sized
/// from its length first, so that it is not reallocated). A body that passes is sent from a plain
/// buffer.
pub(crate) fn api_body(
    data: Option<&std::path::Path>,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let Some(f) = data else {
        return Ok(None);
    };
    let mut b = zeroize::Zeroizing::new(Vec::new());
    if f.as_os_str() == "-" {
        std::io::stdin()
            .read_to_end(&mut b)
            .map_err(|e| format!("cannot read standard input: {e}"))?;
    } else {
        std::fs::File::open(f)
            .and_then(|mut file| {
                // A size that cannot be reserved is read as it comes.
                let len = file.metadata()?.len();
                let _ = b.try_reserve_exact(usize::try_from(len).unwrap_or(0));
                file.read_to_end(&mut b)
            })
            .map_err(|e| format!("cannot read the file given to --data: {e}"))?;
    }
    Ok(Some(b))
}

/// Whether `body` holds a private key's PEM armour anywhere, on a line of its own or inside a
/// JSON string: `-----BEGIN `, a label that ends in `PRIVATE KEY` (PKCS#8, RSA, EC, OPENSSH,
/// ENCRYPTED, ...), then `-----` (Q386 a, #257). A certificate's armour is not one.
pub(crate) fn holds_private_key(body: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN ";
    (0..body.len())
        .filter(|&i| body[i..].starts_with(BEGIN))
        .any(|i| {
            let label = &body[i + BEGIN.len()..];
            label
                .windows(5)
                .position(|w| w == b"-----")
                .is_some_and(|end| label[..end].ends_with(b"PRIVATE KEY"))
        })
}

/// Said when the body given to `torngat api --data` holds a private key; it shows none of it.
pub(crate) const PRIVATE_KEY_REFUSED: &str = "the body given to --data holds a private key (PEM armour): it \
     is not shown, and nothing was sent. A request never carries a private key";

/// Whether `s` is clearly key text pasted by mistake, not a path or a label: a control or hidden
/// character (the line ends of a PEM block), `-----` (its armour), whitespace at either end, or
/// more than 1024 bytes. Anything else may be a real path and is taken: a path the user gave is
/// never printed anyway ([`FileArg`]), so a single line of a key given as one is not shown either.
fn is_key_text(s: &str) -> bool {
    const MAX_LEN: usize = 1024;
    s.len() > MAX_LEN
        || s.contains("-----")
        || s.trim() != s
        || s.chars().any(torngat_api::is_hidden)
}

/// The parser of every path argument (and of its environment variable): clear key text
/// ([`is_key_text`]) is refused with a fixed message, never shown.
pub(crate) fn path_arg() -> impl clap::builder::TypedValueParser<Value = PathBuf> {
    use clap::builder::TypedValueParser as _;
    clap::builder::OsStringValueParser::new().try_map(|s| {
        if is_key_text(&s.to_string_lossy()) {
            Err("this looks like key text, not a file path")
        } else {
            Ok(PathBuf::from(s))
        }
    })
}

/// Longest label: the upper bound of an X.520 common name (`ub-common-name`, RFC 5280 appendix A),
/// which is where it is written.
const MAX_LABEL_LEN: usize = 64;

/// `admin-key new --label`: written in the certificate, which is presented to the API in every
/// connection; clear key text ([`is_key_text`]) and a longer label are refused unseen.
pub(crate) fn label_arg(s: &str) -> Result<String, &'static str> {
    if is_key_text(s) || s.chars().count() > MAX_LABEL_LEN {
        Err("a label of at most 64 characters, not key text")
    } else {
        Ok(s.to_owned())
    }
}

/// Whether `s` has the shape of a flag or word of the command line (`--key-file`, `list`):
/// short and lowercase, which key text does not have.
fn is_plain_word(s: &str) -> bool {
    let w = s
        .strip_prefix("--")
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    w.len() <= 32
        && w.starts_with(|c: char| c.is_ascii_lowercase())
        && w.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The parser's error without what the user typed: clap echoes a value it refuses
/// (`invalid value '…'`), an argument it does not know (`unexpected argument '…'`) and a tip with
/// it, and that could be a key file pasted by mistake. Flag-like words stay, to say what was wrong.
pub(crate) fn without_input(mut e: clap::Error) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if matches!(
        e.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) {
        return e;
    }
    let hidden = || ContextValue::String("<hidden>".to_owned());
    e.remove(ContextKind::Suggested);
    // An empty one is none given: clap then says that a value is required (#257).
    if let Some(given) = e.get(ContextKind::InvalidValue)
        && !matches!(given, ContextValue::String(s) if s.is_empty())
    {
        e.insert(ContextKind::InvalidValue, hidden());
    }
    let typed = match e.kind() {
        ErrorKind::UnknownArgument => ContextKind::InvalidArg,
        ErrorKind::InvalidSubcommand => ContextKind::InvalidSubcommand,
        _ => return e,
    };
    if !matches!(e.get(typed), Some(ContextValue::String(s)) if is_plain_word(s)) {
        e.insert(typed, hidden());
    }
    e
}

/// Said when an argument or a variable holds PEM armour ([`armoured`]); it names none of them.
pub(crate) const ARMOUR_REFUSED: &str = "an argument or a TORNGAT_ variable holds PEM armour (five dashes): \
     it is key text, not shown, and nothing was done. Give a key file by its path (--key-file)";

/// The environment variables the parser reads (`TORNGAT_*`), from its own definitions.
fn env_vars(cmd: &clap::Command) -> Vec<std::ffi::OsString> {
    cmd.get_arguments()
        .filter_map(|a| a.get_env().map(std::ffi::OsStr::to_owned))
        .chain(cmd.get_subcommands().flat_map(env_vars))
        .collect()
}

/// Whether any argument in `args`, or any variable the parser reads (as `var` gives it), holds
/// PEM armour (`-----`): a key file pasted by mistake (#257). Looked at before parsing, so that no
/// free text (a description, a source, an uplink, the method and path of `torngat api`, a
/// fingerprint, a label, an address, a project) carries it to the API or into a message.
pub(crate) fn armoured(
    args: &[std::ffi::OsString],
    var: impl Fn(&std::ffi::OsStr) -> Option<std::ffi::OsString>,
) -> bool {
    let holds = |v: &std::ffi::OsStr| v.to_string_lossy().contains("-----");
    args.iter().any(|a| holds(a))
        || env_vars(&<Cli as clap::CommandFactory>::command())
            .iter()
            .filter_map(|v| var(v))
            .any(|v| holds(&v))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::Command;
    use crate::admin::AdminKeyCmd;
    use crate::output::FileArg;
    use crate::tests::parsed;
    use clap::Parser;
    use serde_json::json;

    /// A key file given where a fingerprint goes (a mistake) is taken as the value, not echoed by
    /// the parser, and the fingerprint check names no part of it.
    #[test]
    fn a_key_given_as_a_fingerprint_is_never_echoed() {
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        for text in [file.as_str(), "-----BEGIN PRIVATE KEY-----"] {
            let given = match parsed(&["admin-key", "add", "laptop", text]) {
                Command::AdminKey(AdminKeyCmd::Add { fingerprint, .. }) => fingerprint,
                c => panic!("{c:?}"),
            };
            let removed = match parsed(&["admin-key", "remove", "laptop", "--fingerprint", text]) {
                Command::AdminKey(AdminKeyCmd::Remove { fingerprint, .. }) => fingerprint.unwrap(),
                c => panic!("{c:?}"),
            };
            for f in [given, removed] {
                let e = torngat_pki::admin::AdminFingerprint::parse(&f).unwrap_err();
                assert!(!e.contains("PRIVATE") && !e.contains("BEGIN"), "{e}");
            }
        }
        // Every other argument that could receive key text. Clear key text (a block, its armour,
        // a padded line) is refused by the parser everywhere but a fingerprint, which takes it and
        // refuses it without naming it (above). A bare line (or a hex or base64url value) may be
        // a path, and is taken there: a path the user gave is never printed (`FileArg`, and
        // `pasted_key_text_is_never_printed` in tests/cli.rs). Wherever the parser refuses, its
        // error as `main` prints it holds none of the text (the value, the argument, the tip).
        let cert_line = file.lines().nth(1).unwrap().to_owned();
        let body = file
            .lines()
            .skip_while(|l| !l.contains("PRIVATE KEY"))
            .nth(1)
            .unwrap()
            .to_owned();
        let padded = format!(" {body} ");
        let clear = [
            file.as_str(),
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGINSECRETKEY",
            padded.as_str(),
        ];
        let lines = [
            cert_line.as_str(),
            body.as_str(),
            RSA_LAST_LINE,
            OPENSSH_LAST_LINE,
            HEX_64,
            BASE64URL,
        ];
        // What the parser does there: `Taken` as the value, `Refused`, or `Refused` by the
        // value's own check (`ValueValidation`); for clear key text, then for a bare line.
        #[derive(Debug, Clone, Copy)]
        enum Want {
            Taken,
            Refused,
            Invalid,
        }
        use Want::{Invalid, Refused, Taken};
        use clap::error::ErrorKind::{InvalidValue, ValueValidation};
        let positions: [(&[&str], Want, Want); 22] = [
            (&["ca", "download", "--ca-fingerprint", "@"], Taken, Taken),
            (&["ca", "download", "--ca-fingerprint=@"], Taken, Taken),
            (&["admin-key", "add", "x", "@"], Taken, Taken),
            (
                &["admin-key", "remove", "x", "--fingerprint", "@"],
                Taken,
                Taken,
            ),
            (
                &["ca", "download", "--ca-fingerprint", "x", "--out", "@"],
                Refused,
                Taken,
            ),
            (
                &["ca", "download", "--ca-fingerprint", "x", "--out=@"],
                Invalid,
                Taken,
            ),
            (&["admin-key", "add", "@", "x"], Refused, Refused),
            (&["admin-key", "remove", "@"], Refused, Refused),
            (
                &["admin-key", "replace", "--name", "@", "--new-key-file", "x"],
                Refused,
                Refused,
            ),
            (
                &["admin-key", "replace", "--name", "x", "--new-key-file", "@"],
                Refused,
                Taken,
            ),
            (
                &["admin-key", "replace", "--name", "x", "--new-key-file=@"],
                Invalid,
                Taken,
            ),
            (&["--key-file", "@", "node", "list"], Refused, Taken),
            (&["--key-file=@", "node", "list"], Invalid, Taken),
            (&["--ca-file=@", "node", "list"], Invalid, Taken),
            (&["admin-key", "add", "x", "y", "@"], Refused, Refused),
            (&["node", "set-roles", "n", "@"], Refused, Refused),
            (
                &["node", "set-roles", "n", "compute", "--peer-address", "@"],
                Refused,
                Refused,
            ),
            (
                &["node", "set-roles", "n", "compute", "--peer-address=@"],
                Invalid,
                Invalid,
            ),
            (&["network", "create", "n", "--cidr=@"], Invalid, Invalid),
            (&["boot", "add-signer", "db", "--cert=@"], Invalid, Taken),
            (&["api", "GET", "/v1/x", "--data=@"], Invalid, Taken),
            (&["admin-key", "new", "--label=@"], Invalid, Taken),
        ];
        let never_shown: Vec<&str> = clear
            .iter()
            .chain(&lines)
            .map(|t| t.trim())
            .chain(["BEGIN", "PRIVATE", "SECRET"])
            .collect();
        for (texts, is_clear) in [(&clear[..], true), (&lines[..], false)] {
            for &text in texts {
                for (pos, want_clear, want_line) in positions {
                    let want = if is_clear { want_clear } else { want_line };
                    let argv: Vec<String> = ["torngat"]
                        .into_iter()
                        .chain(pos.iter().copied())
                        .map(|a| a.replace('@', text))
                        .collect();
                    let e = match (Cli::try_parse_from(&argv), want) {
                        (Ok(_), Taken) => continue,
                        (Err(e), Refused) => e,
                        (Err(e), Invalid) if e.kind() == ValueValidation => e,
                        (r, _) => panic!(
                            "{pos:?} with {text:?}: {want:?} expected, got {:?}",
                            r.err()
                        ),
                    };
                    let shown = without_input(e).render().to_string();
                    for part in &never_shown {
                        assert!(!shown.contains(part), "{pos:?} printed {part}: {shown}");
                    }
                }
            }
        }
        // Every option of the CLI, given a padded line (clear key text), then a bare line: refused
        // by the parser, which prints none of it, or taken by exactly the options listed.
        let mut all = Vec::new();
        options_of(&<Cli as clap::CommandFactory>::command(), &[], &mut all);
        assert!(all.len() > 30, "{all:?}");
        for (text, takers) in [
            (padded.as_str(), FREE_TEXT.to_vec()),
            (body.as_str(), [FREE_TEXT, PATHS, &["label"]].concat()),
        ] {
            let mut taken = std::collections::BTreeSet::new();
            for (subcommands, long) in &all {
                let argv: Vec<String> = ["torngat".to_owned()]
                    .into_iter()
                    .chain(subcommands.iter().cloned())
                    .chain([format!("--{long}={text}")])
                    .collect();
                // Refused by the value's check, or taken (an error then is about something else,
                // such as a missing argument).
                match Cli::try_parse_from(&argv) {
                    Err(e) if matches!(e.kind(), ValueValidation | InvalidValue) => {
                        let shown = without_input(e).render().to_string();
                        assert!(!shown.contains(&body), "{argv:?}: {shown}");
                    }
                    _ => {
                        taken.insert(long.as_str());
                    }
                }
            }
            // Exactly those: a new option that takes key text is noticed here.
            let want: std::collections::BTreeSet<&str> = takers.into_iter().collect();
            assert_eq!(taken, want, "{text:?}");
        }
        // What was wrong is still said for an ordinary mistake.
        let e = Cli::try_parse_from(["torngat", "--nope"]).unwrap_err();
        assert!(without_input(e).render().to_string().contains("--nope"));
    }

    /// #257: an option given no value says so; only a value given is hidden.
    #[test]
    fn a_missing_value_is_said_and_only_a_value_given_is_hidden() {
        for argv in [
            &["torngat", "node", "renewal-token", "n1", "--out"][..],
            &["torngat", "node", "list", "--key-file"],
            &["torngat", "node", "list", "--output"],
        ] {
            let e = Cli::try_parse_from(argv).unwrap_err();
            let shown = without_input(e).render().to_string();
            assert!(shown.contains("a value is required"), "{argv:?}: {shown}");
            assert!(!shown.contains("<hidden>"), "{argv:?}: {shown}");
        }
        let e =
            Cli::try_parse_from(["torngat", "node", "list", "--output", "x9f86d081"]).unwrap_err();
        let shown = without_input(e).render().to_string();
        assert!(shown.contains("<hidden>"), "{shown}");
        assert!(!shown.contains("x9f86d081"), "{shown}");
    }

    /// #257: the parsed command line and a file given to an option show no path in `Debug`: what
    /// was given there could be key text pasted by mistake.
    #[test]
    fn debug_shows_no_path_or_free_text() {
        let secret = "x9f86d081884c7d659a2feaa0c55ad015";
        let file = FileArg::given(PathBuf::from(secret), "--key-file");
        assert!(!format!("{file:?}").contains(secret), "{file:?}");
        assert!(!format!("{:?}", FileArg::default(PathBuf::from(secret))).contains(secret));
        let cli = Cli::try_parse_from([
            "torngat",
            &format!("--api=https://{secret}:8443"),
            &format!("--platform-api=https://{secret}:8444"),
            &format!("--ca-file={secret}"),
            &format!("--key-file={secret}"),
            &format!("--project={secret}/p"),
            "api",
            "POST",
            &format!("/v1/{secret}"),
            &format!("--data={secret}"),
        ])
        .unwrap();
        for shown in [format!("{cli:?}"), format!("{cli:#?}")] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    /// #257: a key file, its armour included, is refused before parsing wherever it is given:
    /// every option of the CLI (`FREE_TEXT` above among them), an argument, or a variable the
    /// parser reads; with a message that holds none of it. Text without armour goes on to the
    /// parser.
    #[test]
    fn key_armour_is_refused_before_parsing() {
        use std::ffi::{OsStr, OsString};
        let file = torngat_pki::admin::new_admin_key("t")
            .unwrap()
            .0
            .to_string();
        let none = |_: &OsStr| None::<OsString>;
        let argv = |a: &[String]| a.iter().map(OsString::from).collect::<Vec<_>>();
        let mut all = Vec::new();
        options_of(&<Cli as clap::CommandFactory>::command(), &[], &mut all);
        for long in FREE_TEXT {
            assert!(all.iter().any(|(_, l)| l == long), "{long}");
        }
        for (subcommands, long) in &all {
            let mut a = subcommands.clone();
            a.push(format!("--{long}={file}"));
            assert!(armoured(&argv(&a), none), "{a:?}");
            // An argument where a value or a positional goes.
            a.pop();
            a.push(file.clone());
            assert!(armoured(&argv(&a), none), "{a:?}");
        }
        // The variables: those the parser reads, each one.
        let mut vars = env_vars(&<Cli as clap::CommandFactory>::command());
        vars.sort();
        vars.dedup();
        assert_eq!(
            vars,
            [
                "TORNGAT_API",
                "TORNGAT_CA_FILE",
                "TORNGAT_KEY_FILE",
                "TORNGAT_PLATFORM_API",
                "TORNGAT_PROJECT",
                "TORNGAT_SESSION"
            ]
        );
        let args = argv(&["node".into(), "list".into()]);
        for name in &vars {
            let set = |v: &OsStr| (v == name).then(|| OsString::from(&file));
            assert!(armoured(&args, set), "{name:?}");
        }
        // Another variable is not read; text without the armour goes on.
        assert!(!armoured(&args, |v: &OsStr| {
            (v == "TORNGAT_OTHER").then(|| OsString::from(&file))
        }));
        let plain = argv(&[
            "volume-type".into(),
            "create".into(),
            "t".into(),
            "--pool".into(),
            "p".into(),
            "--description".into(),
            "fast -- tier 1 ---- ssd".into(),
        ]);
        assert!(!armoured(&plain, none));
        assert!(!armoured(&[], |_: &OsStr| Some(OsString::from("----"))));
        for part in ["BEGIN", "PRIVATE", "-----"] {
            assert!(!ARMOUR_REFUSED.contains(part), "{part}");
        }
    }

    /// Q386 a: a body holds a private key when it has a private key's armour, raw or in a JSON
    /// string; a certificate, the words alone or an armour that is not closed are not one.
    #[test]
    fn a_private_key_is_found_in_a_body() {
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        let block = |l: &str| format!("-----BEGIN {l}-----\nMIIB\n-----END {l}-----\n");
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "DSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            for body in [
                block(label),
                json!({"spec": {"user_data": block(label)}}).to_string(),
                format!("x{}", block(label).replace('\n', "\r\n")),
            ] {
                assert!(holds_private_key(body.as_bytes()), "{body:?}");
            }
        }
        assert!(holds_private_key(file.as_bytes()));
        let cert_only = &file[..file.find("-----BEGIN PRIVATE KEY").unwrap()];
        for body in [
            cert_only.to_owned(),
            json!({"cert": cert_only}).to_string(),
            block("PUBLIC KEY"),
            "a PRIVATE KEY, said in words".to_owned(),
            "-----BEGIN PRIVATE KEY".to_owned(),
            "-----BEGIN ".to_owned(),
            String::new(),
        ] {
            assert!(!holds_private_key(body.as_bytes()), "{body:?}");
        }
        for part in ["BEGIN", "-----", "PRIVATE KEY-"] {
            assert!(!PRIVATE_KEY_REFUSED.contains(part), "{part}");
        }
    }

    /// The last line of the PEM block of an RSA key, and of an OpenSSH key; a 64-hex value (a
    /// raw P-256 scalar); a base64url one (a JWK `d`). Shapes, not real keys.
    const RSA_LAST_LINE: &str = "o8hBaJm3nWq7fXr2Kd9LpE5ZsYtU1vGcHx4iMbN6eQ==";
    const OPENSSH_LAST_LINE: &str = "c2hBXWuHk9QzLm2vN4pR7tY1sF8gJ3dE6aZ0oKqIwAAAAEHJvb3QBAgMEBQ==";
    const HEX_64: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    const BASE64URL: &str = "nO3fL9q-Xk2_Wb7mVd4ZtR8sYpQ1aE6hJcU0iGvKlMx";

    /// Clear key text is refused where a path or a label goes; anything else that may be a path
    /// is taken (and never printed).
    #[test]
    fn clear_key_text_is_refused_and_paths_are_taken() {
        let (file, _) = torngat_pki::admin::new_admin_key("t").unwrap();
        let key_line = file
            .lines()
            .skip_while(|l| !l.contains("PRIVATE KEY"))
            .nth(1)
            .unwrap();
        let long = "/".repeat(1025);
        for text in [
            file.as_str(),
            &file.replace('\n', ""),
            &file.replace('\n', " "),
            "-----BEGIN",
            "KEY-----",
            &format!(" {key_line}"),
            &format!("{key_line} "),
            &format!("{key_line}\n"),
            &format!("\t{HEX_64}"),
            "a\nb",
            "a\u{202e}b",
            &long,
        ] {
            assert!(is_key_text(text), "{text:?}");
            assert!(label_arg(text).is_err(), "{text:?}");
        }
        let long = format!("/srv/{}/admin.pem", "Data".repeat(240));
        for path in [
            "-",
            "admin.pem",
            "./ca.pem",
            "/home/johndoe/.config/torngat/admin.pem",
            "/srv/Backups/TorngatAdminKeys/CurrentProductionClusterKeyFile",
            "/home/JohnDoe/Documents/KeysForTorngatAdmin2026",
            "/mnt/USB-KEY/Torngat Admin Key (Backup).pem",
            "/var/lib/torngat/identity/ca.pem",
            key_line,
            RSA_LAST_LINE,
            OPENSSH_LAST_LINE,
            HEX_64,
            BASE64URL,
            &long,
        ] {
            assert!(!is_key_text(path), "{path:?}");
        }
        let e = Cli::try_parse_from([
            "torngat",
            "--key-file",
            &format!(" {key_line}"),
            "node",
            "list",
        ])
        .unwrap_err();
        let shown = without_input(e).render().to_string();
        assert!(
            shown.contains("this looks like key text, not a file path"),
            "{shown}"
        );
        assert!(!shown.contains(key_line), "{shown}");
        // A label: at most 64 characters (an X.520 common name).
        assert!(label_arg(&"a".repeat(64)).is_ok());
        assert!(label_arg(&"a".repeat(65)).is_err());
        assert!(label_arg("torngat administrator").is_ok());
    }

    /// The options whose value is free text the parser takes as it is (#257): each is checked
    /// later with a message that names no part of it (`--api` and `--platform-api`, whose address a
    /// message shows only when it has the shape of one: `Api::is_shown`; `--project`, the
    /// fingerprints, `--sha256`, `--sha512`, `--url`), or sent to the API, whose checks name none
    /// either (`--description`, `--source`, `--uplink`, `--reason`, `--reference`, `--note`, `--group`, a provider's texts). A
    /// value the API takes and keeps is printed in its answer, like any stored value. PEM armour in
    /// any of them is refused before parsing
    /// (`armoured`, `key_armour_is_refused_before_parsing`).
    const FREE_TEXT: &[&str] = &[
        "api",
        "platform-api",
        "project",
        "ca-fingerprint",
        "fingerprint",
        "sha256",
        "sha512",
        "url",
        "description",
        "display-name",
        "source",
        "condition",
        "condition-title",
        "title",
        "uplink",
        "reason",
        "reference",
        "note",
        "issuer",
        "client-id",
        "web-client-id",
        "groups-claim",
        "scope",
        "expression",
        "message",
        "group",
    ];

    /// The path options: they refuse clear key text and take anything else, which no message
    /// prints (`FileArg`: a path the user gave is named by its option).
    const PATHS: &[&str] = &[
        "ca-file",
        "key-file",
        "out",
        "data",
        "new-key-file",
        "cert",
        "ssh-key-file",
        "provider-ca",
        "issuer-ca-file",
        "client-secret-file",
        "secret-file",
        "file",
        "expression-file",
        "object-file",
    ];

    /// Every option that takes a value: the subcommands that lead to it, and its long name.
    fn options_of(
        cmd: &clap::Command,
        subcommands: &[String],
        out: &mut Vec<(Vec<String>, String)>,
    ) {
        for a in cmd.get_arguments() {
            if let Some(long) = a.get_long()
                && a.get_action().takes_values()
            {
                out.extend([(subcommands.to_vec(), long.to_owned())]);
            }
        }
        for sub in cmd.get_subcommands() {
            let path = [subcommands, &[sub.get_name().to_owned()]].concat();
            options_of(sub, &path, out);
        }
    }
}
