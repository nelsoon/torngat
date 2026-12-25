//! The library that checks a passkey, `webauthn-rs`: this file alone names it, and none of its types
//! leaves it.
//!
//! Which steps it checks and which we do is in docs/SECURITY-NOTES.md ("sign-in with a passkey"). It
//! logs the bytes of an answer it cannot read, as an error, so it is only ever called with no log to
//! write to ([`quietly`]).

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use uuid::Uuid;
use webauthn_rs::prelude::*;
use webauthn_rs_core::proto::{
    AuthenticatorAssertionResponseRaw, AuthenticatorAttestationResponseRaw, RegisteredExtensions,
    ResidentKeyRequirement, UserVerificationPolicy,
};

use crate::answer::{EnrolmentAnswer, SignInAnswer};
use crate::stored::{Key, VERSION};
use crate::{LIFETIME, Passkey as Stored, Refused};

/// The library's state of a ceremony, as it writes it. That form is no promise of the library's: it
/// has a version of ours, and one that cannot be read means "ask again".
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub form: u32,
    pub library: Value,
}

/// Raised with every version of the library that writes its state in another form.
const FORM: u32 = 1;

impl State {
    fn of(state: &impl Serialize) -> Result<Self, Refused> {
        let library = to_json(state)?;
        Ok(Self {
            form: FORM,
            library,
        })
    }

    fn read<T: DeserializeOwned>(self) -> Result<T, Refused> {
        match self.form {
            FORM => serde_json::from_value(self.library).map_err(|_| Refused::AskAgain),
            _ => Err(Refused::AskAgain),
        }
    }
}

/// The two algorithms we take: ES256, and RS256 for Windows Hello.
const ACCEPTED: [COSEAlgorithm; 2] = [COSEAlgorithm::ES256, COSEAlgorithm::RS256];

/// The Web Authentication text's own bound.
const MAX_CREDENTIAL_ID: usize = 1023;

const TIMEOUT_MS: u32 = LIFETIME.whole_seconds() as u32 * 1000;

pub(crate) struct Library {
    webauthn: Webauthn,
    origin: String,
}

/// Calls the library with nothing it could log to, whatever the program's filter lets through.
fn quietly<T>(call: impl FnOnce() -> Result<T, WebauthnError>) -> Result<T, Refused> {
    let none = tracing::subscriber::NoSubscriber::default();
    tracing::subscriber::with_default(none, call).map_err(|e| refused(&e))
}

/// The library's error, which can quote what was sent, goes no further.
fn refused(e: &WebauthnError) -> Refused {
    use WebauthnError as E;
    match e {
        E::Configuration => Refused::Unusable,
        E::InvalidClientDataType | E::MismatchedChallenge => Refused::Challenge,
        E::InvalidRPOrigin | E::InvalidRPIDHash => Refused::Origin,
        E::CredentialCrossOrigin => Refused::Framed,
        E::UserNotPresent | E::UserNotVerified => Refused::NotVerified,
        // Also what the library says of a passkey in the list of those the account has.
        E::CredentialAlteredAlgFromRequest => Refused::NotAsked,
        E::CredentialMayNotBeHardwareBound | E::CredentialBackupEligibilityInconsistent => {
            Refused::Backup
        }
        E::CredentialPossibleCompromise => Refused::CounterBack,
        E::AuthenticationFailure => Refused::Signature,
        _ => Refused::Malformed,
    }
}

fn to_json(value: &impl Serialize) -> Result<Value, Refused> {
    serde_json::to_value(value).map_err(|_| Refused::Unusable)
}

impl Library {
    /// The site is its name (a domain name) and that one origin, `https`, written as a browser does.
    pub fn new(name: &str, origin: &str) -> Result<Self, Refused> {
        let url = Url::parse(origin).map_err(|_| Refused::Unusable)?;
        let exact = url.scheme() == "https"
            && url.domain() == Some(name)
            && url.origin().ascii_serialization() == origin;
        if !exact {
            return Err(Refused::Unusable);
        }
        Ok(Self {
            webauthn: quietly(|| WebauthnBuilder::new(name, &url)?.build())?,
            origin: origin.to_owned(),
        })
    }

    /// What the page hands to the browser, and the state for [`Library::finish_enrolment`].
    pub fn begin_enrolment(
        &self,
        account: Uuid,
        label: &str,
        has: &[Stored],
    ) -> Result<(Value, State), Refused> {
        let has = has.iter().map(|p| p.credential_id.clone()).collect();
        let (mut asked, state) = quietly(|| {
            self.webauthn
                .start_passkey_registration(account, label, label, Some(has))
        })?;
        let options = &mut asked.public_key;
        // The library discourages a passkey that is found without a list; we need one.
        if let Some(s) = options.authenticator_selection.as_mut() {
            s.resident_key = Some(ResidentKeyRequirement::Required);
            s.require_resident_key = true;
        }
        options
            .pub_key_cred_params
            .retain(|p| ACCEPTED.iter().any(|a| *a as i64 == p.alg));
        options.extensions = None;
        options.timeout = Some(TIMEOUT_MS);
        Ok((to_json(&asked)?, State::of(&state)?))
    }

    /// The new passkey. It is not known yet whether a sign-in can find it.
    pub fn finish_enrolment(
        &self,
        answer: &EnrolmentAnswer,
        state: State,
    ) -> Result<Stored, Refused> {
        let state: PasskeyRegistration = state.read()?;
        let answer = RegisterPublicKeyCredential {
            // The library does not read these two: the id is the one in the authenticator data.
            id: String::new(),
            raw_id: Vec::new(),
            response: AuthenticatorAttestationResponseRaw {
                attestation_object: answer.unattested(&self.origin)?,
                client_data_json: answer.client_data_json.clone(),
                transports: None,
            },
            type_: "public-key".into(),
            extensions: Default::default(),
        };
        let new = quietly(|| self.webauthn.finish_passkey_registration(&answer, &state))?;
        stored(new.into())
    }

    /// A challenge that lists no credential: it says nothing of who has an account.
    pub fn begin_sign_in(&self) -> Result<(Value, State), Refused> {
        let (mut asked, state) = quietly(|| self.webauthn.start_discoverable_authentication())?;
        // A sign-in somebody asked for, not the browser's filling in of a form.
        asked.mediation = None;
        asked.public_key.extensions = None;
        asked.public_key.timeout = Some(TIMEOUT_MS);
        Ok((to_json(&asked)?, State::of(&state)?))
    }

    /// `passkey` as it is after the sign-in, with its new counter.
    pub fn finish_sign_in(
        &self,
        answer: &SignInAnswer,
        state: State,
        passkey: &Stored,
    ) -> Result<Stored, Refused> {
        let state: DiscoverableAuthentication = state.read()?;
        answer.check(&self.origin)?;
        let answer = PublicKeyCredential {
            id: String::new(),
            raw_id: answer.credential_id.clone(),
            response: AuthenticatorAssertionResponseRaw {
                authenticator_data: answer.authenticator_data.clone(),
                client_data_json: answer.client_data_json.clone(),
                signature: answer.signature.clone(),
                user_handle: Some(answer.user_handle.clone()),
            },
            extensions: Default::default(),
            type_: "public-key".into(),
        };
        let done = quietly(|| {
            self.webauthn
                .finish_discoverable_authentication_v2(&answer, state, credential(passkey))
        })?;
        let mut passkey = passkey.clone();
        passkey.counter = done.counter();
        passkey.backed_up = done.backup_state();
        Ok(passkey)
    }
}

/// What we keep of the library's record. The library cannot be told to take fewer algorithms, so one
/// we did not ask for is refused here.
fn stored(c: Credential) -> Result<Stored, Refused> {
    let key = match (c.cred.type_, c.cred.key) {
        (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(k)) if k.curve == ECDSACurve::SECP256R1 => {
            Key::Es256 { x: k.x, y: k.y }
        }
        (COSEAlgorithm::RS256, COSEKeyType::RSA(k)) => Key::Rs256 {
            n: k.n,
            e: k.e.to_vec(),
        },
        _ => return Err(Refused::NotAsked),
    };
    if !key.is_whole() || !(1..=MAX_CREDENTIAL_ID).contains(&c.cred_id.len()) {
        return Err(Refused::Malformed);
    }
    Ok(Stored {
        version: VERSION,
        credential_id: c.cred_id,
        key,
        counter: c.counter,
        backup_eligible: c.backup_eligible,
        backed_up: c.backup_state,
    })
}

/// The library's record, made again from ours.
fn credential(p: &Stored) -> Credential {
    let cred = match p.key.clone() {
        Key::Es256 { x, y } => COSEKey {
            type_: COSEAlgorithm::ES256,
            key: COSEKeyType::EC_EC2(COSEEC2Key {
                curve: ECDSACurve::SECP256R1,
                x,
                y,
            }),
        },
        Key::Rs256 { n, e } => COSEKey {
            type_: COSEAlgorithm::RS256,
            key: COSEKeyType::RSA(COSERSAKey {
                n,
                // Three bytes (`Key::is_whole`). Zeros in their place would verify nothing.
                e: e.try_into().unwrap_or_default(),
            }),
        },
    };
    Credential {
        cred_id: p.credential_id.clone(),
        cred,
        counter: p.counter,
        transports: None,
        user_verified: true,
        backup_eligible: p.backup_eligible,
        backup_state: p.backed_up,
        registration_policy: UserVerificationPolicy::Required,
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation::default(),
        attestation_format: AttestationFormat::None,
    }
}
