//! For tests only (feature `tpm-test-util`, which nothing but tests enables): a software TPM has no
//! firmware, so nothing measured a boot into its PCR 7. [`TpmKey::test_boot_log`] extends PCR 7
//! with the PCR 7 events of a real boot (the sealed development node of `torngat-boottrust`'s
//! fixtures: OVMF, Secure Boot on) and gives the log of those events, so that a quote and its log
//! agree. Never in production code: extending PCR 7 by hand is what an attacker would do.

use torngat_boottrust::eventlog::{self, EV_NO_ACTION, Event};
use tss_esapi::handles::PcrHandle;
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::structures::{Digest, DigestValues};

use super::{TpmError, TpmKey, other, read_pcrs};

/// The boot whose PCR 7 events the test TPM gets.
const BOOT: &[u8] = include_bytes!("../../../boottrust/tests/fixtures/eventlog-sealed.bin");

/// The PCR 7 events of [`BOOT`].
fn events() -> Result<Vec<Event>, TpmError> {
    Ok(eventlog::parse(BOOT)
        .map_err(other)?
        .events()
        .iter()
        .filter(|e| e.pcr == 7)
        .cloned()
        .collect())
}

impl TpmKey {
    /// Makes PCR 7 of this (software) TPM what the boot of the fixture measured, if it is still
    /// zero (a fresh TPM), and returns the boot event log of those events. A TPM whose PCR 7
    /// already holds them is left alone: PCR 7 cannot be reset, so every test of a run shares this
    /// one boot. Anything else in PCR 7 is an error: start the software TPM again.
    pub fn test_boot_log(&self) -> Result<Vec<u8>, TpmError> {
        let events = events()?;
        let log = eventlog::encode(&events);
        let want = eventlog::parse(&log).map_err(other)?.replay(7);
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_, pcr7, _) = read_pcrs(&mut g.ctx)?;
        if pcr7 == want {
            return Ok(log);
        }
        if pcr7 != [0; 32] {
            return Err(other(
                "PCR 7 of the test TPM holds another boot: start it again (scripts/swtpm.sh start)",
            ));
        }
        for e in events.iter().filter(|e| e.event_type != EV_NO_ACTION) {
            let mut digests = DigestValues::new();
            digests.set(
                HashingAlgorithm::Sha256,
                Digest::try_from(e.sha256.to_vec())?,
            );
            g.ctx
                .execute_with_nullauth_session(|c| c.pcr_extend(PcrHandle::Pcr7, digests))?;
        }
        Ok(log)
    }
}

/// Flushes every transient object of the TPM at `tcti`; how many. A software TPM has no resource
/// manager: the objects of a process killed while it held them stay loaded (the kernel's resource
/// manager, `/dev/tpmrm0`, flushes them on a node), and the TPM has room for three. For a test that
/// kills a TPM helper.
pub fn flush_transient_objects(tcti: &str) -> Result<usize, TpmError> {
    use tss_esapi::constants::CapabilityType;
    use tss_esapi::constants::tss::TPM2_TRANSIENT_FIRST;
    use tss_esapi::structures::CapabilityData;
    let mut ctx = super::open(tcti)?;
    let (data, _) = ctx.get_capability(CapabilityType::Handles, TPM2_TRANSIENT_FIRST, 16)?;
    let CapabilityData::Handles(handles) = data else {
        return Err(other("not a handle list"));
    };
    let handles = handles.into_inner();
    for h in &handles {
        let object = ctx.tr_from_tpm_public(*h)?;
        ctx.flush_context(object)?;
    }
    Ok(handles.len())
}

/// The data of the NV index `index` of the TPM at `tcti`, read as
/// [`super::ek_certificate_if_any`] reads the endorsement certificate's: `None` if the TPM does
/// not define it, an error if it defines it and it cannot be read.
pub fn nv_if_defined(tcti: &str, index: u32) -> Result<Option<Vec<u8>>, TpmError> {
    super::nv_if_defined(&mut super::open(tcti)?, index)
}

thread_local! {
    /// Whether the reads of the endorsement certificate on this thread fail ([`EkReadFails`]).
    static EK_READ_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether [`super::ek_certificate`]'s read, and [`TpmKey::attest`]'s, fail on this thread.
pub(super) fn ek_read_fails() -> bool {
    EK_READ_FAILS.get()
}

/// While it lives, [`super::ek_certificate`]'s read of the endorsement certificate, and
/// [`TpmKey::attest`]'s, fail on this thread ("the read failed (test)") without asking the TPM: a
/// software TPM's certificate always reads.
pub struct EkReadFails(bool);

impl EkReadFails {
    pub fn new() -> Self {
        Self(EK_READ_FAILS.replace(true))
    }
}

impl Default for EkReadFails {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for EkReadFails {
    fn drop(&mut self) {
        EK_READ_FAILS.set(self.0);
    }
}
