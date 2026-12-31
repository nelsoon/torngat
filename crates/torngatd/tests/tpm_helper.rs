//! The node key through `torngatd tpm-helper`, against a real (software) TPM. Skipped unless
//! `TORNGAT_TEST_TCTI` is set (`out=$(scripts/swtpm.sh start) && eval "$out"`); fails instead
//! where `TORNGAT_REQUIRE_TPM=1` or `CI` is set.

#![cfg(feature = "tpm")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agent/tests/support/tpm_env.rs"]
mod tpm_env;

use std::path::Path;

use torngat_agent::tpm::TpmKey;
use torngat_agent::tpm_helper::TpmHelper;

#[test]
fn the_helper_signs_with_the_node_key() {
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (key, blob) = TpmKey::create(&tcti).unwrap();
    let public = key.public_marshalled().unwrap();
    // The attestation key a join makes and keeps, for boot attestation.
    let att = key.attest().unwrap();
    let (ak_public, ak_blob) = (att.ak_public.clone(), att.ak_blob.clone());
    drop(att);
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

    // Boot attestation through the helper: it quotes with the attestation key it was given. The quote
    // passes the controller's checks of a quote (structure, signature by that key, nonce): it is
    // refused only at the boot log, which this software TPM has none of.
    assert!(
        helper.quote(&[1; 32]).is_err(),
        "no attestation key given yet"
    );
    helper.load_ak(&ak_blob).unwrap();
    let ak = torngat_attest::wire::EccPublic::parse(&ak_public).unwrap();
    let quoted = |nonce: &[u8]| {
        let q = helper.quote(nonce).unwrap();
        assert_eq!(q.ak_public, ak_public);
        let ev = torngat_attest::boot::Evidence {
            quote: &q.quote,
            signature: &q.signature,
            pcr7: &q.pcr7,
            pcr11: &q.pcr11,
            log: &[],
        };
        let policy = torngat_pki::BootPolicy::missing(&torngat_pki::TpmPolicy { required: true });
        torngat_attest::boot::check(&ak, nonce, &ev, &policy)
            .unwrap_err()
            .reason
    };
    assert_eq!(quoted(&[2; 32]), torngat_api::node::BootReason::NoLog);

    // A helper that dies is started again at the next signature, with the same key.
    let pid = helper.helper_pid().unwrap();
    assert!(
        std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
    // What the kernel's resource manager does on a node when a process holding the TPM dies: the
    // software TPM has none, and room for three objects (the node key and the attestation key
    // stay loaded in the killed helper).
    // (A killed process's connection is closed at once; it stays a zombie until reaped.)
    assert_eq!(
        torngat_agent::tpm::test_util::flush_transient_objects(&tcti).unwrap(),
        2
    );
    let again = helper.csr().unwrap();
    assert_eq!(
        torngat_pki::ca::csr_spki_sha256(&again).unwrap(),
        torngat_pki::ca::csr_spki_sha256(&csr).unwrap()
    );
    assert_ne!(helper.helper_pid(), Some(pid));
    // And with the attestation key.
    assert_eq!(quoted(&[3; 32]), torngat_api::node::BootReason::NoLog);
    // Dropping it kills the helper (and waits for it): its objects are flushed as above, so that
    // the software TPM is left as it was found.
    drop(helper);
    assert_eq!(
        torngat_agent::tpm::test_util::flush_transient_objects(&tcti).unwrap(),
        2
    );

    // A blob it cannot load: refused, and told as such.
    let mut bad = blob.clone();
    bad.truncate(3);
    assert!(matches!(
        TpmHelper::start(exe, &tcti, &bad),
        Err(torngat_agent::tpm::TpmError::BadBlob)
    ));
}
