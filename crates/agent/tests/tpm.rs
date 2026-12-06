//! TPM tests against a real (software) TPM. Skipped unless `TORNGAT_TEST_TCTI` is set; start one
//! with `eval "$(scripts/swtpm.sh start)"`. `TORNGAT_TEST_EK_CA` names the EK issuer (PEM).

#![cfg(feature = "tpm")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use torngat_agent::tpm::TpmKey;

/// A TPM without a resource manager has room for very few loaded objects: one test at a time.
static TPM: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn tcti() -> Option<String> {
    let t = std::env::var("TORNGAT_TEST_TCTI").ok();
    if t.is_none() {
        eprintln!("TORNGAT_TEST_TCTI not set: skipping TPM test");
    }
    t
}

fn anchors() -> Vec<Vec<u8>> {
    let path = std::env::var("TORNGAT_TEST_EK_CA").expect("TORNGAT_TEST_EK_CA");
    torngat_pki::pem_certs(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn key_survives_reload_and_signs_csrs() {
    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    let (key, blob) = TpmKey::create(&tcti).unwrap();
    let csr = key.csr().unwrap();
    // The CSR is properly self-signed by the TPM key and accepted by the CA.
    let ca = torngat_pki::Ca::generate().unwrap();
    let issued = ca
        .sign_node_csr(&csr, &torngat_api::Name::new("n1").unwrap())
        .unwrap();
    let spki = torngat_pki::spki_sha256(&issued.cert_der).unwrap();
    assert_eq!(spki, torngat_pki::ca::csr_spki_sha256(&csr).unwrap());
    drop(key);

    // Same key after a reload from the blob.
    let again = TpmKey::load(&tcti, &blob).unwrap();
    let csr2 = again.csr().unwrap();
    assert_eq!(torngat_pki::ca::csr_spki_sha256(&csr2).unwrap(), spki);
    // A damaged blob is refused.
    let mut bad = blob.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(TpmKey::load(&tcti, &bad).is_err());
}

#[test]
fn attestation_verifies_with_the_controller_side_code() {
    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    let (key, _) = TpmKey::create(&tcti).unwrap();
    let csr = key.csr().unwrap();
    let csr_spki = torngat_pki::ca::csr_spki_sha256(&csr).unwrap();
    let att = key.attest().unwrap();

    let ek = torngat_attest::verify_endorsement(&att.ek_cert, &anchors(), None).unwrap();
    let node_public = key.public_marshalled().unwrap();
    let (pending, ch) =
        torngat_attest::begin(&ek, &att.ak_public, &node_public, &csr_spki).unwrap();
    let ans = att
        .answer(&ch.id_object, &ch.encrypted_secret, &ch.nonce)
        .unwrap();
    pending
        .finish(
            &ans.activated_secret,
            &ans.certify_attest,
            &ans.certify_signature,
        )
        .unwrap();

    // A credential made for another AK name cannot be activated by this TPM.
    let (_, wrong) = torngat_attest::begin(&ek, &att.ak_public, &node_public, &csr_spki).unwrap();
    let mut tampered = wrong.id_object.clone();
    tampered[5] ^= 1;
    assert!(
        att.answer(&tampered, &wrong.encrypted_secret, &wrong.nonce)
            .is_err()
    );
}

/// A TPM key presents a member's peer certificate as a TLS server: a dialer that pins the member's
/// name and recorded key connects over a real socket, the TPM signs the full handshake, and a
/// resumed connection needs no signature (the TPM signs about ten a second). Every connection
/// settles on the hybrid key exchange (`torngat_pki::tls`), the resumed ones too.
#[test]
fn a_tpm_key_serves_a_peer_certificate_and_signs_only_full_handshakes() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use torngat_agent::tpm::{Sign, TlsKey, TpmError};

    /// The TPM key, counting its signatures.
    #[derive(Debug)]
    struct Counting(TpmKey, Arc<AtomicUsize>);
    impl rcgen::PublicKeyData for Counting {
        fn der_bytes(&self) -> &[u8] {
            self.0.der_bytes()
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            rcgen::PublicKeyData::algorithm(&self.0)
        }
    }
    impl Sign for Counting {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, TpmError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Sign::sign(&self.0, msg)
        }
    }

    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    let (key, _) = TpmKey::create(&tcti).unwrap();
    let ca = torngat_pki::Ca::generate().unwrap();
    let now = time::OffsetDateTime::now_utc();
    let chain = |issued: &torngat_pki::Issued| -> Vec<rustls::pki_types::CertificateDer<'static>> {
        vec![
            issued.cert_der.clone().into(),
            ca.cert_der().to_vec().into(),
        ]
    };
    // m1's peer certificate, for its TPM key.
    let m1 = torngat_api::Name::new("m1").unwrap();
    let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
    let peer = ca.sign_peer(&m1, &spki, now).unwrap();
    let signed = Arc::new(AtomicUsize::new(0));
    let tls_key = Arc::new(TlsKey(Arc::new(Counting(key, signed.clone()))));
    let server_cert = Arc::new(torngat_pki::PeerCert::new(chain(&peer), tls_key.clone()).unwrap());
    let server = torngat_pki::member::peer_server_config(ca.cert_der(), server_cert).unwrap();
    // A certificate that is not the TPM key's is refused for it.
    let other = torngat_pki::ca::node_key().unwrap();
    let not_its = ca
        .sign_peer(
            &m1,
            &rcgen::PublicKeyData::subject_public_key_info(&other),
            now,
        )
        .unwrap();
    assert!(torngat_pki::PeerCert::new(chain(&not_its), tls_key).is_err());

    // m2 dials m1 with a file key.
    let m2_key = torngat_pki::ca::node_key().unwrap();
    let m2 = ca
        .sign_peer(
            &torngat_api::Name::new("m2").unwrap(),
            &rcgen::PublicKeyData::subject_public_key_info(&m2_key),
            now,
        )
        .unwrap();
    let m2_cert = Arc::new(
        torngat_pki::PeerCert::new(
            chain(&m2),
            torngat_agent::NodeKey::File(m2_key.serialize_pem().into_bytes())
                .tls_key(&torngat_pki::tls::provider())
                .unwrap(),
        )
        .unwrap(),
    );
    let client = torngat_pki::member::peer_client_config(
        ca.cert_der(),
        m2_cert,
        &m1,
        &torngat_pki::spki_sha256(&peer.cert_der).unwrap(),
    )
    .unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                tls.write_all(b"ok").await.unwrap();
                tls.flush().await.unwrap();
            }
        });
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (mut kinds, mut groups) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("m1.peer.torngat").unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            let mut b = [0u8; 2];
            // Reading also takes the session tickets the server sent after the handshake.
            tls.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ok");
            kinds.push(tls.get_ref().1.handshake_kind());
            groups.push(
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
            );
        }
        use rustls::HandshakeKind::{Full, Resumed};
        assert_eq!(kinds, [Some(Full), Some(Resumed), Some(Resumed)]);
        // The key exchange does not depend on the key that signs: the hybrid, also when resumed.
        let hybrid = Some(rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(groups, [hybrid; 3]);
    });
    assert_eq!(signed.load(Ordering::SeqCst), 1, "the TPM signed only once");
}

/// A quote of a real (software) TPM, by the attestation key of a join, over PCR 7 (extended with a
/// real boot's events, `TpmKey::test_boot_log`) and PCR 11, verifies with the controller's check
/// against the boot's own signers; another nonce does not. The key's blob loads again (as `run`
/// does) and quotes with the same key; a key without one cannot quote.
#[cfg(feature = "tpm-test-util")]
#[test]
fn a_real_quote_verifies_with_the_controller_side_code() {
    use torngat_attest::boot::{Evidence, check, signers_of};
    use torngat_attest::wire::EccPublic;
    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    let (key, node_blob) = TpmKey::create(&tcti).unwrap();
    assert!(key.quote(&[1; 32]).is_err(), "no attestation key yet");
    let att = key.attest().unwrap();
    let (ak_public, ak_blob) = (att.ak_public.clone(), att.ak_blob.clone());
    drop(att);
    let log = key.test_boot_log().unwrap();
    let signers = signers_of(&log).unwrap();
    let policy = torngat_pki::BootPolicy {
        version: torngat_pki::BOOT_POLICY_VERSION,
        required: true,
        pk: signers.pk,
        kek: signers.kek,
        db: signers.db,
        boot: signers.boot,
    };
    let ak = EccPublic::parse(&ak_public).unwrap();
    let verify = |q: &torngat_agent::tpm::BootQuote, nonce: &[u8]| {
        check(
            &ak,
            nonce,
            &Evidence {
                quote: &q.quote,
                signature: &q.signature,
                pcr7: &q.pcr7,
                pcr11: &q.pcr11,
                log: &log,
            },
            &policy,
        )
    };
    let nonce = torngat_pki::random::<32>().unwrap();
    let q = key.quote(&nonce).unwrap();
    assert_eq!(q.ak_public, ak_public);
    let quoted = verify(&q, &nonce).unwrap();
    assert_eq!((quoted.pcr7, quoted.pcr11), (q.pcr7, q.pcr11));
    assert_eq!(
        verify(&q, &[0; 32]).unwrap_err().reason,
        torngat_api::node::BootReason::Nonce
    );
    drop(key);

    // As `torngatd run` loads it: the node key's blob, then the attestation key's.
    let again = TpmKey::load(&tcti, &node_blob).unwrap();
    again.load_ak(&ak_blob).unwrap();
    let nonce = torngat_pki::random::<32>().unwrap();
    let q = again.quote(&nonce).unwrap();
    assert_eq!(q.ak_public, ak_public);
    verify(&q, &nonce).unwrap();
    // A damaged attestation key blob is refused.
    let mut bad = ak_blob.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(again.load_ak(&bad).is_err());
}
