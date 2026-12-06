//! PCR 7 after a change: new contents for PK, KEK, db or dbx, or a boot chain verified by other
//! db entries. Ported from the spike's `pcr7.py` (issue #116), whose predictions matched the PCR 7
//! value of the next boot on virtual firmware for each kind of change.
//!
//! # The model
//!
//! Every PCR 7 event of the log must be one this module knows (anything else is an error, never
//! carried through unexamined):
//! - `EV_EFI_VARIABLE_DRIVER_CONFIG` for SecureBoot (which must be `1`), PK, KEK, db, dbx, dbt,
//!   dbr, DeployedMode or AuditMode;
//! - `EV_SEPARATOR` with data `00000000`;
//! - `EV_EFI_VARIABLE_AUTHORITY` for db: the db entry (`EFI_SIGNATURE_DATA`) that verified an
//!   image;
//! - `EV_NO_ACTION`, which is not extended.
//!
//! SecureBoot, PK, KEK, db, dbx and the separator must each be logged exactly once.
//!
//! A replaced variable's event becomes the SHA-256 of its `UEFI_VARIABLE_DATA` with the new
//! contents. For the boot chain, the caller names the db entries that verify it now (`old`) and
//! after the change (`new`). The events of the old entries are replaced by the new entries, in
//! order, at the place of the first; every other db authority event (an option ROM's, say) stays
//! where it is. This follows EDK2: each db entry is measured once per boot (de-duplicated on the
//! whole event data), when it first verifies an image, so a new entry already measured earlier in
//! the boot is not measured again. It assumes the firmware verifies the images in the same order
//! as before and that the boot chain's images are verified after everything whose authority is
//! kept before them. What does not fit this model is an error: an old entry not in the log, old
//! entries out of order or with a kept event between them, a new entry equal to a kept event that
//! comes after the boot chain.
//!
//! It also assumes that no image verified after the boot chain (an add-on, a driver) is signed by
//! an old boot chain entry: the firmware would then measure that entry again at that image's
//! place, and the prediction would be wrong. That fails as an unlock that needs the recovery key,
//! not as a bypass.
//!
//! Inputs are checked: new variable contents must be signature lists (no `.auth` header, no
//! efivarfs attribute bytes), a new PK must not be empty, and every authority measured after the
//! change (kept or new) must be an entry of the db in force and not revoked by the dbx in force.
//! Every variable, separator and authority event must be logged as the SHA-256 of its event data.

use crate::efivar::{
    EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE, SignatureList, parse_esl,
    parse_variable_data, variable_data,
};
use crate::eventlog::{
    EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_NO_ACTION, EV_SEPARATOR, Event,
    Log,
};
use crate::{Error, Guid, Result, sha256, trust};

/// A db entry the firmware used to verify an image, as the db `EFI_SIGNATURE_DATA`: the owner GUID
/// and the entry's data (a DER certificate, or an image hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub owner: Guid,
    pub data: Vec<u8>,
}

impl Authority {
    fn signature_data(&self) -> Vec<u8> {
        [self.owner.to_bytes_le().as_slice(), &self.data].concat()
    }
}

/// The db entries that verify the boot chain (loader, then UKI), now and after the change, each in
/// the order the firmware first uses them. A repeated entry is measured once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootChain {
    pub old: Vec<Authority>,
    pub new: Vec<Authority>,
}

/// What changes. `None` keeps what the log shows. Must come from trusted content (the signed
/// image's manifest), never from the ESP or the running system.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// New variable contents: signature lists, without the 4 efivarfs attribute bytes.
    pub pk: Option<Vec<u8>>,
    pub kek: Option<Vec<u8>>,
    pub db: Option<Vec<u8>>,
    pub dbx: Option<Vec<u8>>,
    pub boot_chain: Option<BootChain>,
}

/// The variables whose PCR 7 events are allowed, by GUID and name.
pub(crate) const ALLOWED_VARIABLES: [(Guid, &str); 9] = [
    (EFI_GLOBAL_VARIABLE, "SecureBoot"),
    (EFI_GLOBAL_VARIABLE, "PK"),
    (EFI_GLOBAL_VARIABLE, "KEK"),
    (EFI_IMAGE_SECURITY_DATABASE, "db"),
    (EFI_IMAGE_SECURITY_DATABASE, "dbx"),
    (EFI_IMAGE_SECURITY_DATABASE, "dbt"),
    (EFI_IMAGE_SECURITY_DATABASE, "dbr"),
    (EFI_GLOBAL_VARIABLE, "DeployedMode"),
    (EFI_GLOBAL_VARIABLE, "AuditMode"),
];

/// One extended PCR 7 event, as the prediction sees it.
enum Step<'a> {
    /// Extended as logged.
    Logged([u8; 32]),
    /// A variable `changes` replaces: its index in the replaceable variables.
    Variable(usize),
    /// A db authority event: its `EFI_SIGNATURE_DATA`, and its logged digest.
    Authority(&'a [u8], [u8; 32]),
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
    let mut new_lists: [Option<Vec<SignatureList>>; 4] = Default::default();
    for (lists, (_, _, new)) in new_lists.iter_mut().zip(&variables) {
        if let Some(new) = new {
            *lists = Some(parse_esl(new)?);
        }
    }
    if new_lists[0]
        .as_ref()
        .is_some_and(|pk| pk.iter().all(|l| l.entries.is_empty()))
    {
        return Err(Error::Inconsistent("a new PK is empty"));
    }

    // Classify every PCR 7 event; note the logged db and dbx.
    let mut steps = Vec::new();
    let mut replaced = [false; 4];
    let mut logged_db = None;
    let mut logged_dbx = None;
    // How often SecureBoot, PK, KEK, db, dbx and the separator are logged: each exactly once.
    let mut once = [
        ("SecureBoot", 0),
        ("PK", 0),
        ("KEK", 0),
        ("db", 0),
        ("dbx", 0),
        ("separator", 0),
    ];
    let mut count = |what: &str| {
        if let Some((_, n)) = once.iter_mut().find(|(w, _)| *w == what) {
            *n += 1;
        }
    };
    for e in log.events().iter().filter(|e| e.pcr == 7) {
        match e.event_type {
            EV_NO_ACTION => {}
            EV_SEPARATOR => {
                if e.data != [0; 4] {
                    return Err(Error::Unsupported("PCR 7 separator other than 00000000"));
                }
                check_digest_form(e, "separator")?;
                count("separator");
                steps.push(Step::Logged(e.sha256));
            }
            EV_EFI_VARIABLE_DRIVER_CONFIG => {
                let v = parse_variable_data(&e.data)?;
                let Some(&(guid, name)) = ALLOWED_VARIABLES
                    .iter()
                    .find(|(g, n)| *g == v.guid && *n == v.name)
                else {
                    return Err(Error::Unsupported("PCR 7 variable event"));
                };
                check_digest_form(e, name)?;
                count(name);
                if name == "SecureBoot" && v.data != [1] {
                    return Err(Error::Unsupported("Secure Boot not enabled"));
                }
                match name {
                    "db" => logged_db = Some(v.data),
                    "dbx" => logged_dbx = Some(v.data),
                    _ => {}
                }
                match variables
                    .iter()
                    .position(|&(g, n, new)| g == guid && n == name && new.is_some())
                {
                    Some(i) => {
                        replaced[i] = true;
                        steps.push(Step::Variable(i));
                    }
                    None => steps.push(Step::Logged(e.sha256)),
                }
            }
            EV_EFI_VARIABLE_AUTHORITY => {
                let v = parse_variable_data(&e.data)?;
                if v.guid != EFI_IMAGE_SECURITY_DATABASE || v.name != "db" {
                    return Err(Error::Unsupported("PCR 7 authority event not for db"));
                }
                check_digest_form(e, "db authority")?;
                steps.push(Step::Authority(v.data, e.sha256));
            }
            other => return Err(Error::UnsupportedEvent(other)),
        }
    }
    if let Some(i) = (0..4).find(|&i| variables[i].2.is_some() && !replaced[i]) {
        return Err(Error::NoEvent(variables[i].1));
    }
    if once.iter().any(|&(_, n)| n != 1) {
        return Err(Error::Inconsistent(
            "PCR 7: SecureBoot, PK, KEK, db, dbx and the separator must each be logged once",
        ));
    }

    // The authorities measured after the change, in log order, and where the new ones go.
    let logged: Vec<&[u8]> = steps
        .iter()
        .filter_map(|s| match s {
            Step::Authority(data, _) => Some(*data),
            _ => None,
        })
        .collect();
    let plan = plan_authorities(&logged, changes.boot_chain.as_ref())?;
    let measured: Vec<&[u8]> = logged
        .iter()
        .enumerate()
        .filter(|(i, _)| !plan.replaced.contains(i))
        .map(|(_, d)| *d)
        .chain(plan.inserted.iter().map(Vec::as_slice))
        .collect();
    if !measured.is_empty() {
        let [_, _, new_db, new_dbx] = &new_lists;
        let db = match new_db {
            Some(lists) => lists,
            None => &parse_esl(logged_db.ok_or(Error::NoEvent("db"))?)?,
        };
        let dbx = match new_dbx {
            Some(lists) => lists,
            None => &parse_esl(logged_dbx.ok_or(Error::NoEvent("dbx"))?)?,
        };
        for entry in measured {
            check_authority(entry, db, dbx)?;
        }
    }

    // Extend.
    let mut value = [0u8; 32];
    let mut extend = |d: &[u8; 32]| value = sha256(&[&value, d]);
    let mut authority = 0;
    for step in &steps {
        match step {
            Step::Logged(d) => extend(d),
            Step::Variable(i) => {
                if let (guid, name, Some(new)) = variables[*i] {
                    extend(&sha256(&[&variable_data(guid, name, new)]));
                }
            }
            Step::Authority(_, d) => {
                if plan.replaced.first() == Some(&authority) {
                    for entry in &plan.inserted {
                        extend(&authority_digest(entry));
                    }
                }
                if !plan.replaced.contains(&authority) {
                    extend(d);
                }
                authority += 1;
            }
        }
    }
    Ok(value)
}

/// Which logged db authority events the boot chain change replaces, where the new entries go,
/// and which new entries are measured (those not already measured earlier).
#[derive(Default)]
struct AuthorityPlan {
    replaced: Vec<usize>,
    inserted: Vec<Vec<u8>>,
}

fn plan_authorities(logged: &[&[u8]], chain: Option<&BootChain>) -> Result<AuthorityPlan> {
    let Some(chain) = chain else {
        return Ok(AuthorityPlan::default());
    };
    let old = dedup(&chain.old);
    let new = dedup(&chain.new);
    if old.is_empty() || new.is_empty() {
        return Err(Error::Inconsistent("a boot chain without authorities"));
    }
    let mut replaced = Vec::new();
    for entry in &old {
        let mut found = logged
            .iter()
            .enumerate()
            .filter(|(_, d)| **d == entry.as_slice());
        let (Some((i, _)), None) = (found.next(), found.next()) else {
            return Err(Error::Inconsistent(
                "an old boot chain entry is not logged once",
            ));
        };
        if replaced.last().is_some_and(|&last| i < last) {
            return Err(Error::Inconsistent("old boot chain entries out of order"));
        }
        replaced.push(i);
    }
    let (Some(&first), Some(&last)) = (replaced.first(), replaced.last()) else {
        return Err(Error::Inconsistent("a boot chain without authorities"));
    };
    if (first..=last).any(|i| !replaced.contains(&i)) {
        return Err(Error::Inconsistent(
            "a kept authority between boot chain entries",
        ));
    }
    let mut inserted = Vec::new();
    for entry in new {
        match logged.iter().position(|d| *d == entry.as_slice()) {
            Some(i) if !replaced.contains(&i) && i < first => {} // measured earlier: not again
            Some(i) if !replaced.contains(&i) => {
                return Err(Error::Inconsistent(
                    "a new boot chain entry is measured after it",
                ));
            }
            _ => inserted.push(entry),
        }
    }
    Ok(AuthorityPlan { replaced, inserted })
}

/// The `EFI_SIGNATURE_DATA` of each entry, repeated entries once.
fn dedup(list: &[Authority]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for a in list {
        let d = a.signature_data();
        if !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// An authority measured after the change must be an entry of the db in force, not revoked by the
/// dbx in force.
fn check_authority(
    signature_data: &[u8],
    db: &[SignatureList],
    dbx: &[SignatureList],
) -> Result<()> {
    let (owner, data) = signature_data
        .split_first_chunk::<16>()
        .ok_or(Error::Malformed("db authority"))?;
    let owner = Guid::from_bytes_le(*owner);
    let list = db
        .iter()
        .find(|l| l.entries.iter().any(|e| e.owner == owner && e.data == data))
        .ok_or(Error::Inconsistent("an authority is not in db"))?;
    if trust::revoked(dbx, list.signature_type, data)? {
        return Err(Error::Inconsistent("an authority is revoked by dbx"));
    }
    Ok(())
}

fn authority_digest(signature_data: &[u8]) -> [u8; 32] {
    sha256(&[&variable_data(
        EFI_IMAGE_SECURITY_DATABASE,
        "db",
        signature_data,
    )])
}

pub(crate) fn check_digest_form(e: &Event, what: &'static str) -> Result<()> {
    if sha256(&[&e.data]) == e.sha256 {
        Ok(())
    } else {
        Err(Error::DigestForm(what))
    }
}
