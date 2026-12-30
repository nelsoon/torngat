//! The sealed challenge: what the server must know at the answer, carried by the client.
//!
//! A table of challenges could be filled by anybody, since a sign-in is asked for by nobody known. So
//! nothing is kept for a challenge: its end, what it is for and the library's state go out under an
//! HMAC-SHA-256 (RFC 2104), whose key is made when the program starts and is in its memory alone.
//! Only the ids of the challenges that were used are kept, until those end.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::hmac;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Passkey, Refused, base64url};

/// How long a challenge can be answered.
pub const LIFETIME: time::Duration = time::Duration::seconds(60);
/// Longest sealed challenge. One that names 8 passkeys with ids of the longest size fits.
const MAX_BYTES: usize = 32 * 1024;
/// So that no other use of such a code could hold here.
const DOMAIN: &[u8] = b"torngat/accounts/challenge/v1\0";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Purpose {
    Enrol,
    Confirm,
    SignIn,
    /// A passkey that the account has is to be shown, for another to be enrolled.
    Prove,
    /// A passkey is to sign a program in ([`Bound::program`]).
    Program,
    /// No challenge: the code that this program is given for it.
    Code,
}

/// What a challenge is for. The answer must be for the same.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bound {
    pub purpose: Purpose,
    pub organization: Uuid,
    pub account: Option<Uuid>,
    pub code: Option<String>,
    pub changes: Option<u64>,
    /// The generation of the local user who enrols.
    pub generation: Option<u64>,
    /// The hash of the secret that the program keeps, in hex.
    pub program: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    id: String,
    /// Unix seconds.
    end: i64,
    bound: Bound,
    /// The library's.
    state: Value,
    /// The passkey that a confirming sign-in is to prove.
    pending: Option<Passkey>,
}

/// A challenge whose seal held. To be given to [`Seal::spend`] once its answer held too.
pub(crate) struct Opened {
    id: String,
    end: i64,
}

pub(crate) struct Seal {
    /// Dies with the program, and every challenge with it, so what is sealed has no version. A key
    /// that programs share would need one.
    key: hmac::Key,
    /// The ids of the challenges that were used, and their ends.
    used: Mutex<HashMap<String, i64>>,
}

impl Seal {
    pub fn new() -> Result<Self, Refused> {
        let key = Zeroizing::new(torngat_pki::random::<32>().map_err(|_| Refused::Unusable)?);
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &*key),
            used: Mutex::default(),
        })
    }

    pub fn close(
        &self,
        bound: Bound,
        state: Value,
        pending: Option<Passkey>,
        now: OffsetDateTime,
    ) -> Result<String, Refused> {
        let id = torngat_pki::random::<16>().map_err(|_| Refused::Unusable)?;
        let body = Body {
            id: torngat_pki::hex(&id),
            end: (now + LIFETIME).unix_timestamp(),
            bound,
            state,
            pending,
        };
        let body = serde_json::to_vec(&body).map_err(|_| Refused::Unusable)?;
        Ok(self.sealed(&body))
    }

    pub(crate) fn sealed(&self, body: &[u8]) -> String {
        let tag = hmac::sign(&self.key, &[DOMAIN, body].concat());
        [base64url::encode(body), base64url::encode(tag)].join(".")
    }

    pub fn open(
        &self,
        text: &str,
        bound: &Bound,
        now: OffsetDateTime,
    ) -> Result<(Opened, Value, Option<Passkey>), Refused> {
        let body = self.read(text, now)?;
        if body.bound != *bound {
            return Err(Refused::Challenge);
        }
        let opened = Opened {
            id: body.id,
            end: body.end,
        };
        Ok((opened, body.state, body.pending))
    }

    /// What it is for, if it was given by this program and is not over.
    pub fn bound(&self, text: &str, now: OffsetDateTime) -> Result<Bound, Refused> {
        self.read(text, now).map(|body| body.bound)
    }

    /// Nothing of the text is read before its code held.
    fn read(&self, text: &str, now: OffsetDateTime) -> Result<Body, Refused> {
        if text.len() > MAX_BYTES {
            return Err(Refused::Malformed);
        }
        let (body, tag) = text.split_once('.').ok_or(Refused::Malformed)?;
        let decode = |part| base64url::decode(part).ok_or(Refused::Malformed);
        let (body, tag) = (decode(body)?, decode(tag)?);
        hmac::verify(&self.key, &[DOMAIN, &body].concat(), &tag).map_err(|_| Refused::AskAgain)?;
        let body: Body = serde_json::from_slice(&body).map_err(|_| Refused::AskAgain)?;
        if body.end <= now.unix_timestamp() {
            return Err(Refused::AskAgain);
        }
        Ok(body)
    }

    /// Marks a challenge as used. Last of all checks: of two answers to one challenge, one passes.
    ///
    /// An id is kept for one [`LIFETIME`] after its challenge's end: another request may have read a
    /// later time than one that is still being checked, and a clock can be set back.
    pub fn spend(&self, opened: Opened, now: OffsetDateTime) -> Result<(), Refused> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let ended = (now - LIFETIME).unix_timestamp();
        used.retain(|_, end| *end > ended);
        match used.insert(opened.id, opened.end) {
            None => Ok(()),
            Some(_) => Err(Refused::Challenge),
        }
    }

    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.used
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}
