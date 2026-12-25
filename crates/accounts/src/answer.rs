//! What a browser sends back, and what of it we check before the library does: its size, the page it
//! was made in, and that no attestation reaches the library.

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_cbor_2::Value;

use crate::Refused;

/// The answer to an enrolment's challenge.
pub struct EnrolmentAnswer {
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// The answer to a sign-in's challenge.
pub struct SignInAnswer {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// The account the device says the passkey is of. Nothing is proved by it.
    pub user_handle: Vec<u8>,
}

shows_nothing!(EnrolmentAnswer, SignInAnswer);

const MAX_CLIENT_DATA: usize = 1024;
const MAX_ATTESTATION: usize = 4096;
const MAX_AUTH_DATA: usize = 512;
const MAX_SIGNATURE: usize = 1024;

impl EnrolmentAnswer {
    /// The attestation object for the library: the device's authenticator data and no attestation.
    ///
    /// A browser may leave one in although none is asked. It would prove nothing to us, and the
    /// library would parse its certificates and refuse the kinds it does not know.
    pub(crate) fn unattested(&self, origin: &str) -> Result<Vec<u8>, Refused> {
        #[derive(Deserialize)]
        struct Object<'a> {
            #[serde(rename = "authData")]
            auth_data: &'a [u8],
        }
        client_data(&self.client_data_json, origin)?;
        if self.attestation_object.len() > MAX_ATTESTATION {
            return Err(Refused::Malformed);
        }
        let object: Object<'_> =
            serde_cbor_2::from_slice(&self.attestation_object).map_err(|_| Refused::Malformed)?;
        let object = [
            ("fmt", Value::Text("none".into())),
            ("attStmt", Value::Map(Default::default())),
            ("authData", Value::Bytes(object.auth_data.to_vec())),
        ];
        let object = object.map(|(name, value)| (Value::Text(name.into()), value));
        serde_cbor_2::to_vec(&Value::Map(object.into())).map_err(|_| Refused::Malformed)
    }
}

impl SignInAnswer {
    pub(crate) fn check(&self, origin: &str) -> Result<(), Refused> {
        if self.authenticator_data.len() > MAX_AUTH_DATA || self.signature.len() > MAX_SIGNATURE {
            return Err(Refused::Malformed);
        }
        client_data(&self.client_data_json, origin)
    }
}

/// Checks what the browser says of the page that asked: exactly our origin, and in no frame. The
/// library compares origins as addresses, and looks for a frame at an enrolment only. The `type` and
/// the `challenge` are its to check.
fn client_data(json: &[u8], origin: &str) -> Result<(), Refused> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Client {
        origin: String,
        cross_origin: Option<bool>,
        top_origin: Option<IgnoredAny>,
    }
    if json.len() > MAX_CLIENT_DATA {
        return Err(Refused::Malformed);
    }
    let client: Client = serde_json::from_slice(json).map_err(|_| Refused::Malformed)?;
    if client.cross_origin == Some(true) || client.top_origin.is_some() {
        return Err(Refused::Framed);
    }
    match client.origin == origin {
        true => Ok(()),
        false => Err(Refused::Origin),
    }
}
