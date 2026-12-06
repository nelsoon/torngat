//! The boot policy `torngatd init` records (`platform/settings/boot`): whether nodes must prove
//! their boot at join, and the Secure Boot certificates accepted, read from this controller's own
//! boot (its event log). The operator is the trust root here, as for the controller's own key: the
//! log is taken as it is, not checked against a quote.

use std::io::Read as _;
use std::path::Path;

use torngat_attest::boot::{MAX_LOG_BYTES, signers_of};
use torngat_pki::{BOOT_POLICY_VERSION, BootPolicy};

use crate::Res;

/// `torngatd init --boot-proof`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BootProof {
    /// Required when TPMs are and this machine's own boot shows the signers to accept; otherwise
    /// optional, said plainly.
    Auto,
    /// Required: refused if this machine's boot does not show the signers to accept.
    Required,
    /// Not required (the signers of this machine's boot are still recorded, if it shows them).
    Optional,
}

/// The policy to record, and a line saying what it is and why.
pub fn for_init(mode: BootProof, tpm_required: bool, log: &Path) -> Res<(BootPolicy, String)> {
    let signers = read(log)
        .and_then(|l| signers_of(&l).map_err(|r| format!("its boot event log: {}", r.describe())));
    let required = match (mode, &signers) {
        (BootProof::Required, Err(why)) => {
            return Err(format!(
                "--boot-proof required, but this machine's boot does not show which Secure Boot \
                 certificates to accept ({why})"
            )
            .into());
        }
        (BootProof::Required, Ok(_)) => true,
        (BootProof::Auto, Ok(_)) => tpm_required,
        (BootProof::Auto | BootProof::Optional, _) => false,
    };
    let s = signers.as_ref().cloned().unwrap_or_default();
    let line = match (&signers, required) {
        (Ok(_), true) => format!(
            "required (accepted: the Secure Boot certificates of this machine's boot: PK {}, KEK \
             {}, db {}, boot {})",
            s.pk.len(),
            s.kek.len(),
            s.db.len(),
            s.boot.len()
        ),
        (Ok(_), false) => format!(
            "optional (accepted when set to required: the Secure Boot certificates of this \
             machine's boot: PK {}, KEK {}, db {}, boot {})",
            s.pk.len(),
            s.kek.len(),
            s.db.len(),
            s.boot.len()
        ),
        (Err(why), _) => format!(
            "optional: this machine's boot does not show which Secure Boot certificates to \
             accept ({why}); nodes are not asked to prove their boot"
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

/// The boot event log at `path`, bounded; why there is none.
fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut log = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_LOG_BYTES as u64 + 1).read_to_end(&mut log))
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "no boot event log (no TPM, or no firmware log)".into(),
            _ => format!("{}: {e}", path.display()),
        })?;
    if log.is_empty() {
        return Err("an empty boot event log".into());
    }
    Ok(log)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const SEALED: &[u8] = include_bytes!("../../boottrust/tests/fixtures/eventlog-sealed.bin");

    /// `init` takes boot proof as required as TPMs are when its own boot shows the signers;
    /// otherwise optional, with a plain line, or refused when asked for explicitly.
    #[test]
    fn init_records_its_own_boot_s_signers() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        std::fs::write(&log, SEALED).unwrap();
        let (p, line) = for_init(BootProof::Auto, true, &log).unwrap();
        assert!(
            p.required && !p.pk.is_empty() && p.boot.len() == 1,
            "{line}"
        );
        assert!(line.starts_with("required"), "{line}");
        assert_eq!(p, for_init(BootProof::Required, false, &log).unwrap().0);
        let (p, line) = for_init(BootProof::Auto, false, &log).unwrap();
        assert!(!p.required && !p.db.is_empty(), "{line}");
        let (p, _) = for_init(BootProof::Optional, true, &log).unwrap();
        assert!(!p.required && !p.db.is_empty());

        // A development machine: no log, or one without Secure Boot.
        let none = dir.path().join("none");
        for mode in [BootProof::Auto, BootProof::Optional] {
            let (p, line) = for_init(mode, true, &none).unwrap();
            assert!(!p.required && p.pk.is_empty() && p.boot.is_empty());
            assert!(line.contains("no boot event log"), "{line}");
        }
        let err = for_init(BootProof::Required, true, &none).unwrap_err();
        assert!(err.to_string().contains("--boot-proof required"), "{err}");
        std::fs::write(&log, b"junk").unwrap();
        let (p, line) = for_init(BootProof::Auto, true, &log).unwrap();
        assert!(!p.required, "{line}");
        assert!(line.contains("does not parse"), "{line}");
    }
}
