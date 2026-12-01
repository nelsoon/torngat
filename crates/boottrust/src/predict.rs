//! PCR 7 after a change: new contents for PK, KEK, db or dbx, or a boot chain signed by other db
//! entries. Ported from the spike's `pcr7.py` (issue #116), whose predictions matched the PCR 7
//! value of the next boot on virtual firmware for each kind of change.
//!
//! The prediction replays the log's PCR 7 events and substitutes:
//! - for each replaced variable, the SHA-256 of the `UEFI_VARIABLE_DATA` with the new contents, at
//!   that variable's `EV_EFI_VARIABLE_DRIVER_CONFIG` event;
//! - if authorities are given, the db `EV_EFI_VARIABLE_AUTHORITY` events: one per distinct entry,
//!   in the given order, at the place of the first one (other authority events, such as a shim's,
//!   are kept).
//!
//! Each replaced event must be logged as the SHA-256 of its whole event data, as the prediction
//! assumes; otherwise it is an error. The log must already have been checked against the TPM.

use crate::efivar::{
    EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE, VariableData, parse_variable_data,
    variable_data,
};
use crate::eventlog::{
    EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_NO_ACTION, Event, Log,
};
use crate::{Error, Guid, Result, sha256};

/// A db entry the firmware used to verify an image: the owner GUID and the DER certificate, as
/// in the db `EFI_SIGNATURE_DATA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub owner: Guid,
    pub cert: Vec<u8>,
}

/// What changes. `None` keeps what the log shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// New variable contents (signature lists, without attribute bytes).
    pub pk: Option<Vec<u8>>,
    pub kek: Option<Vec<u8>>,
    pub db: Option<Vec<u8>>,
    pub dbx: Option<Vec<u8>>,
    /// The db entries that will verify the boot chain (loader, then UKI), in order. A repeated
    /// entry is measured once, as the firmware does.
    pub authorities: Option<Vec<Authority>>,
}

/// The SHA-256 PCR 7 value the firmware will reach with `changes` applied to the state `log`
/// was measured in.
///
/// Before calling it, the caller compares `log.replay(7)` with the TPM's real PCR 7 and stops on
/// a difference. `changes` must come from trusted content (the signed image's manifest), never
/// from the ESP or the running system: a slot enrolled for a prediction made from untrusted
/// changes unlocks the disk in a state nobody approved.
pub fn pcr7(log: &Log, changes: &Changes) -> Result<[u8; 32]> {
    let variables = [
        (EFI_GLOBAL_VARIABLE, "PK", &changes.pk),
        (EFI_GLOBAL_VARIABLE, "KEK", &changes.kek),
        (EFI_IMAGE_SECURITY_DATABASE, "db", &changes.db),
        (EFI_IMAGE_SECURITY_DATABASE, "dbx", &changes.dbx),
    ];
    let any_variable = variables.iter().any(|(_, _, new)| new.is_some());
    let authorities = match &changes.authorities {
        Some(list) if list.is_empty() => return Err(Error::Malformed("prediction: no authority")),
        Some(list) => Some(authority_digests(list)),
        None => None,
    };
    let mut replaced = [false; 4];
    let mut authorities_done = false;
    let mut value = [0u8; 32];
    for e in log
        .events()
        .iter()
        .filter(|e| e.pcr == 7 && e.event_type != EV_NO_ACTION)
    {
        // The digests to extend instead of the logged one, if this event changes.
        let mut substitute = None;
        if e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG && any_variable {
            let v = parse_variable_data(&e.data)?;
            let found = variables.iter().enumerate().find_map(|(i, &(g, n, new))| {
                new.as_ref()
                    .filter(|_| g == v.guid && n == v.name)
                    .map(|new| (i, n, new))
            });
            if let Some((i, name, new)) = found {
                check_digest_form(e, name)?;
                replaced[i] = true;
                substitute = Some(vec![sha256(&[&variable_data(v.guid, name, new)])]);
            }
        } else if e.event_type == EV_EFI_VARIABLE_AUTHORITY
            && let Some(new) = &authorities
            && is_db(&parse_variable_data(&e.data)?)
        {
            check_digest_form(e, "db authority")?;
            let first = !std::mem::replace(&mut authorities_done, true);
            substitute = Some(if first { new.clone() } else { Vec::new() });
        }
        for d in substitute
            .as_deref()
            .unwrap_or(std::slice::from_ref(&e.sha256))
        {
            value = sha256(&[&value, d]);
        }
    }
    if let Some(i) = (0..variables.len()).find(|&i| variables[i].2.is_some() && !replaced[i]) {
        return Err(Error::NoEvent(variables[i].1));
    }
    if authorities.is_some() && !authorities_done {
        return Err(Error::NoEvent("db authority"));
    }
    Ok(value)
}

fn is_db(v: &VariableData<'_>) -> bool {
    v.guid == EFI_IMAGE_SECURITY_DATABASE && v.name == "db"
}

fn check_digest_form(e: &Event, what: &'static str) -> Result<()> {
    if sha256(&[&e.data]) == e.sha256 {
        Ok(())
    } else {
        Err(Error::DigestForm(what))
    }
}

/// The authority event digests, repeated entries measured once.
fn authority_digests(list: &[Authority]) -> Vec<[u8; 32]> {
    list.iter()
        .enumerate()
        .filter(|&(i, a)| !list[..i].contains(a))
        .map(|(_, a)| {
            let entry = [a.owner.to_bytes_le().as_slice(), &a.cert].concat();
            sha256(&[&variable_data(EFI_IMAGE_SECURITY_DATABASE, "db", &entry)])
        })
        .collect()
}
