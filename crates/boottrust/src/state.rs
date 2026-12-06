//! The Secure Boot state that a log's PCR 7 events describe: whether Secure Boot was on, the
//! contents of PK, KEK and db as the firmware measured them, and the db entries it measured as
//! having verified an image. For a verifier that judges that state against what it accepts.
//!
//! The events are those of the model of [`crate::predict`], checked the same way: every PCR 7
//! event must be one this crate knows (anything else is an error, never carried through
//! unexamined); SecureBoot, PK, KEK, db, dbx and the separator are each logged exactly once;
//! every variable event comes before the separator (the firmware measures its Secure Boot
//! configuration before it hands over; authority events may come on either side); and
//! every extended event is logged as the SHA-256 of its event data, so that what is read from the
//! data is what was extended. Whether the log is the TPM's is not checked here: the caller
//! compares [`crate::eventlog::Log::replay`] of PCR 7 with what the TPM vouches for, before it
//! trusts any of this.

use crate::efivar::{
    EFI_IMAGE_SECURITY_DATABASE, SignatureData, SignatureList, parse_esl, parse_variable_data,
};
use crate::eventlog::{
    EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_NO_ACTION, EV_SEPARATOR, Log,
};
use crate::predict::{ALLOWED_VARIABLES, check_digest_form};
use crate::{Error, Guid, Result};

/// What PCR 7 of a log says of Secure Boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureBootState {
    /// The SecureBoot variable was `1`.
    pub enabled: bool,
    /// The contents of PK, KEK and db as measured.
    pub pk: Vec<SignatureList>,
    pub kek: Vec<SignatureList>,
    pub db: Vec<SignatureList>,
    /// The db entries measured as having verified an image (boot loader, kernel image, option
    /// ROMs, drivers), in log order.
    pub authorities: Vec<SignatureData>,
}

/// The Secure Boot state of `log`'s PCR 7 events (see the module's documentation for what is
/// refused).
pub fn secure_boot_state(log: &Log) -> Result<SecureBootState> {
    let mut enabled = None;
    let mut separated = false;
    let mut lists: [Option<Vec<SignatureList>>; 3] = Default::default();
    let mut authorities = Vec::new();
    // How often SecureBoot, PK, KEK, db, dbx and the separator are logged: each exactly once.
    let mut once = [
        ("SecureBoot", 0u32),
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
                separated = true;
            }
            EV_EFI_VARIABLE_DRIVER_CONFIG => {
                if separated {
                    return Err(Error::Inconsistent(
                        "PCR 7: a Secure Boot variable logged after the separator",
                    ));
                }
                let v = parse_variable_data(&e.data)?;
                let Some(&(_, name)) = ALLOWED_VARIABLES
                    .iter()
                    .find(|(g, n)| *g == v.guid && *n == v.name)
                else {
                    return Err(Error::Unsupported("PCR 7 variable event"));
                };
                check_digest_form(e, name)?;
                count(name);
                match name {
                    "SecureBoot" => {
                        enabled = Some(match v.data {
                            [0] => false,
                            [1] => true,
                            _ => return Err(Error::Malformed("SecureBoot variable")),
                        });
                    }
                    "PK" => lists[0] = Some(parse_esl(v.data)?),
                    "KEK" => lists[1] = Some(parse_esl(v.data)?),
                    "db" => lists[2] = Some(parse_esl(v.data)?),
                    _ => {}
                }
            }
            EV_EFI_VARIABLE_AUTHORITY => {
                let v = parse_variable_data(&e.data)?;
                if v.guid != EFI_IMAGE_SECURITY_DATABASE || v.name != "db" {
                    return Err(Error::Unsupported("PCR 7 authority event not for db"));
                }
                check_digest_form(e, "db authority")?;
                let (owner, data) = v
                    .data
                    .split_first_chunk::<16>()
                    .ok_or(Error::Malformed("db authority"))?;
                authorities.push(SignatureData {
                    owner: Guid::from_bytes_le(*owner),
                    data: data.to_vec(),
                });
            }
            other => return Err(Error::UnsupportedEvent(other)),
        }
    }
    if once.iter().any(|&(_, n)| n != 1) {
        return Err(Error::Inconsistent(
            "PCR 7: SecureBoot, PK, KEK, db, dbx and the separator must each be logged once",
        ));
    }
    let [Some(pk), Some(kek), Some(db)] = lists else {
        return Err(Error::Inconsistent("PCR 7: PK, KEK or db not logged"));
    };
    Ok(SecureBootState {
        enabled: enabled.ok_or(Error::NoEvent("SecureBoot"))?,
        pk,
        kek,
        db,
        authorities,
    })
}
