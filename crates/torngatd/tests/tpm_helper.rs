//! The node key through `torngatd tpm-helper`, against a real (software) TPM. Skipped unless
//! `TORNGAT_TEST_TCTI` is set (`eval "$(scripts/swtpm.sh start)"`).

#![cfg(feature = "tpm")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use torngat_agent::tpm::TpmKey;
use torngat_agent::tpm_helper::TpmHelper;

#[test]
fn the_helper_signs_with_the_node_key() {
    let Ok(tcti) = std::env::var("TORNGAT_TEST_TCTI") else {
        eprintln!("TORNGAT_TEST_TCTI not set: skipping TPM test");
        return;
    };
    let (key, blob) = TpmKey::create(&tcti).unwrap();
    let public = key.public_marshalled().unwrap();
    // Not open here while the helper uses the TPM (a TPM without a resource manager).
    drop(key);

    let exe = Path::new(env!("CARGO_BIN_EXE_torngatd"));
    let helper = TpmHelper::start(exe, &tcti, &blob).unwrap();
    assert_eq!(helper.public_marshalled(), public.as_slice());
    // A CSR signed through the helper is the key's: the CA accepts it.
    let csr = helper.csr().unwrap();
    let ca = torngat_pki::Ca::generate().unwrap();
    let issued = ca
        .sign_node_csr(&csr, &torngat_api::Name::new("n1").unwrap())
        .unwrap();
    assert_eq!(
        torngat_pki::spki_sha256(&issued.cert_der).unwrap(),
        torngat_pki::ca::csr_spki_sha256(&csr).unwrap()
    );
    // As rustls signs with it (a member's peer key, `torngat_pki::PeerCert`), it reports the
    // public key of its CSR, against which a certificate is checked before it is presented.
    let helper = std::sync::Arc::new(helper);
    let tls = torngat_agent::tpm::TlsKey(helper.clone());
    let spki = rustls::sign::SigningKey::public_key(&tls).unwrap();
    assert_eq!(
        torngat_pki::hex_sha256(spki.as_ref()),
        torngat_pki::ca::csr_spki_sha256(&csr).unwrap()
    );
    drop(tls);

    // A helper that dies is started again at the next signature, with the same key.
    let pid = helper.helper_pid().unwrap();
    assert!(
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
    let again = helper.csr().unwrap();
    assert_eq!(
        torngat_pki::ca::csr_spki_sha256(&again).unwrap(),
        torngat_pki::ca::csr_spki_sha256(&csr).unwrap()
    );
    assert_ne!(helper.helper_pid(), Some(pid));
    drop(helper);

    // A blob it cannot load: refused, and told as such.
    let mut bad = blob.clone();
    bad.truncate(3);
    assert!(matches!(
        TpmHelper::start(exe, &tcti, &bad),
        Err(torngat_agent::tpm::TpmError::BadBlob)
    ));
}
