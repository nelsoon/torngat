//! The boot policy `torngatd init` records (`platform/settings/boot`): whether nodes must prove
//! their boot at join, and the Secure Boot certificates accepted, read from this controller's own
//! boot (its event log). The operator is the trust root here, as for the controller's own key: the
//! log is taken as it is, not checked against a quote.

use std::io::Read as _;
use std::path::Path;

use torngat_api::node::BootReason;
use torngat_attest::boot::{MAX_LOG_BYTES, Signers, signers_of};
use torngat_pki::{BOOT_POLICY_VERSION, BootPolicy};

use crate::Res;

/// `torngatd init --boot-attestation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BootAttestation {
    /// Required when TPMs are and this machine's own boot shows the signers to accept; otherwise
    /// optional, said plainly.
    Auto,
    /// Required: refused if this machine's boot does not show the signers to accept.
    Required,
    /// Not required (the signers of this machine's boot are still recorded, if it shows them).
    Optional,
}

/// What this machine's own boot event log gives.
enum Found {
    Signers(Signers),
    /// No log at all (no TPM, or a firmware without a TPM log): a development machine.
    Missing(String),
    /// A log that is there but cannot be read, is too large or does not parse.
    Unreadable(String),
    /// A log that shows no signers to accept (Secure Boot off, an entry that is not a
    /// certificate).
    NoSigners(String),
}

/// The policy to record, and lines saying what it is and why (with the SHA-256 of every
/// certificate recorded). With `auto` and TPMs required, a log that is there but cannot be read
/// is an error, not a reason to record boot attestation as optional.
pub fn for_init(
    mode: BootAttestation,
    tpm_required: bool,
    log: &Path,
) -> Res<(BootPolicy, String)> {
    let found = match read(log) {
        Err(NoLog::Missing(why)) => Found::Missing(why),
        Err(NoLog::Failed(why)) => Found::Unreadable(why),
        Ok(l) => match signers_of(&l) {
            Ok(s) => Found::Signers(s),
            Err(
                r @ (BootReason::LogTooLarge
                | BootReason::MalformedLog
                | BootReason::UnsupportedLog),
            ) => Found::Unreadable(format!("its boot event log: {}", r.describe())),
            Err(r) => Found::NoSigners(format!("its boot event log: {}", r.describe())),
        },
    };
    let required = match (mode, &found) {
        (BootAttestation::Required, Found::Signers(_)) => true,
        (
            BootAttestation::Required,
            Found::Missing(why) | Found::Unreadable(why) | Found::NoSigners(why),
        ) => {
            return Err(format!(
                "--boot-attestation required, but this machine's boot does not show which Secure Boot \
                 certificates to accept ({why})"
            )
            .into());
        }
        (BootAttestation::Auto, Found::Unreadable(why)) if tpm_required => {
            return Err(format!(
                "this machine's boot event log cannot be read ({why}): fix that, or choose with \
                 --boot-attestation optional"
            )
            .into());
        }
        (BootAttestation::Auto, Found::Signers(_)) => tpm_required,
        (BootAttestation::Auto | BootAttestation::Optional, _) => false,
    };
    let (s, line) = match found {
        Found::Signers(s) => {
            let mut line = if required {
                "required; accepted, from this machine's boot (SHA-256 of each certificate):"
            } else {
                "optional; accepted when set to required, from this machine's boot (SHA-256 of \
                 each certificate):"
            }
            .to_owned();
            for (list, hashes) in [
                ("pk", &s.pk),
                ("kek", &s.kek),
                ("db", &s.db),
                ("boot", &s.boot),
            ] {
                for h in hashes {
                    let subject = s.subjects.get(h).map_or("", String::as_str);
                    line += &format!("\n    {list:<5} {h}  {subject}");
                }
            }
            (s, line)
        }
        Found::Missing(why) | Found::Unreadable(why) | Found::NoSigners(why) => (
            Signers::default(),
            format!(
                "optional: this machine's boot does not show which Secure Boot certificates to \
                 accept ({why}); nodes are not asked to prove their boot"
            ),
        ),
    };
    let policy = BootPolicy {
        version: BOOT_POLICY_VERSION,
        required,
        pk: s.pk,
        kek: s.kek,
        db: s.db,
        boot: s.boot,
    };
    Ok((policy, line))
}

/// Why there is no log to read.
enum NoLog {
    Missing(String),
    Failed(String),
}

/// The boot event log at `path`, bounded (one byte more than a proof takes, so that a larger one
/// is told as such).
fn read(path: &Path) -> Result<Vec<u8>, NoLog> {
    let mut log = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_LOG_BYTES as u64 + 1).read_to_end(&mut log))
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                NoLog::Missing("no boot event log (no TPM, or no firmware log)".into())
            }
            _ => NoLog::Failed(format!("{}: {e}", path.display())),
        })?;
    if log.is_empty() {
        return Err(NoLog::Failed("an empty boot event log".into()));
    }
    Ok(log)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const SEALED: &[u8] = include_bytes!("../../boottrust/tests/fixtures/eventlog-sealed.bin");

    /// `init` takes boot attestation as required as TPMs are when its own boot shows the signers;
    /// otherwise optional, with a plain line, or refused when asked for explicitly.
    #[test]
    fn init_records_its_own_boot_s_signers() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        std::fs::write(&log, SEALED).unwrap();
        let (p, line) = for_init(BootAttestation::Auto, true, &log).unwrap();
        assert!(
            p.required && !p.pk.is_empty() && p.boot.len() == 1,
            "{line}"
        );
        assert!(line.starts_with("required"), "{line}");
        // Every certificate recorded is printed, by its SHA-256.
        for h in p.pk.iter().chain(&p.kek).chain(&p.db).chain(&p.boot) {
            assert!(line.contains(h.as_str()), "{h}: {line}");
        }
        // With each certificate's subject beside its hash.
        assert!(line.lines().skip(1).all(|l| l.contains("CN=")), "{line}");
        assert_eq!(
            p,
            for_init(BootAttestation::Required, false, &log).unwrap().0
        );
        let (p, line) = for_init(BootAttestation::Auto, false, &log).unwrap();
        assert!(!p.required && !p.db.is_empty(), "{line}");
        let (p, _) = for_init(BootAttestation::Optional, true, &log).unwrap();
        assert!(!p.required && !p.db.is_empty());

        // A development machine: no log, or one without Secure Boot.
        let none = dir.path().join("none");
        for mode in [BootAttestation::Auto, BootAttestation::Optional] {
            let (p, line) = for_init(mode, true, &none).unwrap();
            assert!(!p.required && p.pk.is_empty() && p.boot.is_empty());
            assert!(line.contains("no boot event log"), "{line}");
        }
        let err = for_init(BootAttestation::Required, true, &none).unwrap_err();
        assert!(
            err.to_string().contains("--boot-attestation required"),
            "{err}"
        );
        // A log that is there but cannot be read: an error while TPMs are required, never a
        // silent "optional".
        std::fs::write(&log, b"junk").unwrap();
        let err = for_init(BootAttestation::Auto, true, &log).unwrap_err();
        assert!(err.to_string().contains("does not parse"), "{err}");
        let (p, line) = for_init(BootAttestation::Auto, false, &log).unwrap();
        assert!(!p.required && line.contains("does not parse"), "{line}");
        std::fs::write(&log, vec![0; MAX_LOG_BYTES + 1]).unwrap();
        let err = for_init(BootAttestation::Auto, true, &log).unwrap_err();
        assert!(err.to_string().contains("larger than 1 MiB"), "{err}");
        // A log that cannot be opened (a directory stands in for one read without permission).
        let err = for_init(BootAttestation::Auto, true, dir.path()).unwrap_err();
        assert!(err.to_string().contains("cannot be read"), "{err}");
        let (p, _) = for_init(BootAttestation::Optional, true, dir.path()).unwrap();
        assert!(!p.required);
    }
}
