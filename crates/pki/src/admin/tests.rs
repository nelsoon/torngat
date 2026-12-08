#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ClientConnection, ServerConnection, SignatureAlgorithm};

use super::*;
use crate::{API_NAME, Ca, ServerRole};

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// The API's server configuration as the controller builds it ([`api_server_config`]), with an API
/// certificate of `ca`. It takes TLS 1.2 and 1.3: each test's client picks the version.
fn server(ca: &Ca) -> Arc<rustls::ServerConfig> {
    let issued = ca.issue_server(ServerRole::Api).unwrap();
    let chain = CertificateDer::pem_slice_iter(issued.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(issued.key_pem.unwrap().as_bytes()).unwrap();
    let certified = CertifiedKey::from_der(chain, key, &crate::tls::provider()).unwrap();
    Arc::new(api_server_config(Arc::new(rustls::sign::SingleCertAndKey::from(certified))).unwrap())
}

/// The production configuration takes no early data (a replayable request), speaks HTTP/1.1 and
/// asks for a client certificate without requiring one: the handshakes of the tests below are made
/// with it.
#[test]
fn the_api_server_config_takes_no_early_data() {
    let s = server(&Ca::generate().unwrap());
    assert_eq!(s.max_early_data_size, 0);
    assert_eq!(s.alpn_protocols, vec![b"http/1.1".to_vec()]);
    let v = AdminVerifier::new();
    assert!(v.offer_client_auth() && !v.client_auth_mandatory());
}

/// Presents `cert` and signs with `key`, whatever they are.
#[derive(Debug)]
struct Presents(Arc<CertifiedKey>);

impl ResolvesClientCert for Presents {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

fn signing_key(key_pem: &str) -> Arc<dyn SigningKey> {
    crate::tls::provider()
        .key_provider
        .load_private_key(PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap())
        .unwrap()
}

/// The certificate and key of an administrator key file.
fn parts(file: &str) -> (CertificateDer<'static>, String) {
    let cert = CertificateDer::from_pem_slice(file.as_bytes()).unwrap();
    let key = pem::parse_many(file)
        .unwrap()
        .into_iter()
        .find(|b| b.tag() == "PRIVATE KEY")
        .map(|b| pem::encode(&b))
        .unwrap();
    (cert, key)
}

/// A client trusting `ca` that presents `chain` and signs with `key`, or presents nothing.
fn client(
    ca: &Ca,
    versions: &[&'static rustls::SupportedProtocolVersion],
    presents: Option<(Vec<CertificateDer<'static>>, Arc<dyn SigningKey>)>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    let b = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
    Arc::new(match presents {
        Some((chain, key)) => {
            b.with_client_cert_resolver(Arc::new(Presents(Arc::new(CertifiedKey::new(chain, key)))))
        }
        None => b.with_no_client_auth(),
    })
}

/// A handshake in memory: the client certificate the server holds once it is done, or the
/// server's error.
fn handshake(
    c: &Arc<rustls::ClientConfig>,
    s: &Arc<rustls::ServerConfig>,
) -> Result<Option<Vec<CertificateDer<'static>>>, rustls::Error> {
    let mut c = ClientConnection::new(c.clone(), ServerName::try_from(API_NAME).unwrap()).unwrap();
    let mut s = ServerConnection::new(s.clone()).unwrap();
    for _ in 0..8 {
        let mut buf = Vec::new();
        c.write_tls(&mut buf).unwrap();
        s.read_tls(&mut buf.as_slice()).unwrap();
        s.process_new_packets()?;
        let mut buf = Vec::new();
        s.write_tls(&mut buf).unwrap();
        c.read_tls(&mut buf.as_slice()).unwrap();
        // The client's own view does not matter: the server decides.
        let _ = c.process_new_packets();
        if !s.is_handshaking() {
            // TLS 1.3: the client's certificate flight comes after the server's; one more round.
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            if !buf.is_empty() {
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets()?;
            }
            return Ok(s.peer_certificates().map(<[_]>::to_vec));
        }
    }
    panic!("the handshake did not end");
}

/// The gate of PR A: rustls verifies the proof of the key (CertificateVerify) with the provider's
/// algorithms, for a certificate of no known issuer; no signature code of ours.
#[test]
fn the_handshake_takes_a_proved_key_of_no_known_issuer() {
    let ca = Ca::generate().unwrap();
    let (file, fp) = new_admin_key("admin").unwrap();
    let (cert, key) = parts(&file);
    assert_eq!(AdminFingerprint::of_cert(&cert).unwrap(), fp);
    for versions in [TLS13, TLS12] {
        let s = server(&ca);
        let got = handshake(
            &client(&ca, versions, Some((vec![cert.clone()], signing_key(&key)))),
            &s,
        )
        .unwrap()
        .unwrap();
        assert_eq!(got, vec![cert.clone()]);
        assert_eq!(AdminFingerprint::of_cert(&got[0]).unwrap(), fp);
    }
}

/// Signs with a fixed answer: a CertificateVerify that proves nothing.
#[derive(Debug)]
struct Garbage(Vec<u8>);

impl SigningKey for Garbage {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(Garbage(self.0.clone())) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for Garbage {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.clone())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// Case 2 of the spec: a certificate whose key the client does not hold proves nothing. Signed
/// with another key, or with bytes that are no signature: the handshake fails, in TLS 1.3 and 1.2.
#[test]
fn a_copied_certificate_proves_nothing() {
    let ca = Ca::generate().unwrap();
    let (victim, _) = new_admin_key("admin").unwrap();
    let (cert, _) = parts(&victim);
    let (other, _) = new_admin_key("thief").unwrap();
    let (_, other_key) = parts(&other);
    let good = signing_key(&parts(&victim).1);
    // A real signature, for the record: the same signature bytes over another handshake are
    // refused too.
    let sig = good
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap()
        .sign(b"another handshake")
        .unwrap();
    for versions in [TLS13, TLS12] {
        let s = server(&ca);
        let keys: [Arc<dyn SigningKey>; 3] = [
            signing_key(&other_key),
            Arc::new(Garbage(Vec::new())),
            Arc::new(Garbage(sig.clone())),
        ];
        for key in keys {
            let e = handshake(&client(&ca, versions, Some((vec![cert.clone()], key))), &s)
                .expect_err("a key not held is refused");
            assert_eq!(
                e,
                rustls::Error::InvalidCertificate(CertificateError::BadSignature)
            );
        }
    }
}

/// No certificate: the handshake passes, and the server holds none (the API answers `401`).
#[test]
fn a_client_without_a_certificate_completes_the_handshake_with_none() {
    let ca = Ca::generate().unwrap();
    for versions in [TLS13, TLS12] {
        assert_eq!(
            handshake(&client(&ca, versions, None), &server(&ca)).unwrap(),
            None
        );
    }
}

/// A chain, or a key that is not P-256, is refused in the handshake; a certificate of the
/// cluster CA with a P-256 key (a node's) passes it, and is no administrator by that (the API
/// checks the fingerprint).
#[test]
fn only_a_single_p256_certificate_passes_the_handshake() {
    let ca = Ca::generate().unwrap();
    let node = ca
        .issue_node(&torngat_api::Name::new("n1").unwrap())
        .unwrap();
    let node_chain = CertificateDer::pem_slice_iter(node.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let node_key = signing_key(node.key_pem.as_ref().unwrap());
    let s = server(&ca);
    // The node's certificate alone: passes.
    let one = vec![node_chain[0].clone()];
    assert_eq!(
        handshake(
            &client(&ca, TLS13, Some((one.clone(), node_key.clone()))),
            &s
        )
        .unwrap(),
        Some(one)
    );
    // With the CA after it: refused.
    let mut chain = node_chain.clone();
    chain.push(CertificateDer::from(ca.cert_der().to_vec()));
    assert!(handshake(&client(&ca, TLS13, Some((chain, node_key))), &s).is_err());
    // A P-384 key.
    let k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let c = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&k)
        .unwrap();
    assert!(matches!(
        AdminFingerprint::of_cert(c.der()),
        Err(PkiError::UnsupportedKey)
    ));
    assert!(
        AdminVerifier::new()
            .verify_client_cert(c.der(), &[], UnixTime::now())
            .is_err()
    );
    // A client holding only that key has nothing to sign the one scheme asked for with: it sends
    // no certificate.
    let k = signing_key(&k.serialize_pem());
    assert_eq!(
        handshake(&client(&ca, TLS13, Some((vec![c.der().clone()], k))), &s).unwrap(),
        None
    );
}

/// Case 5: the same key in a new certificate (another name, other dates) has the same fingerprint.
#[test]
fn a_renewed_certificate_of_the_same_key_has_the_same_fingerprint() {
    let (file, fp) = new_admin_key("first").unwrap();
    let (_, key) = parts(&file);
    let k = KeyPair::from_pem(&key).unwrap();
    let mut p = CertificateParams::new(vec!["other.example".into()]).unwrap();
    p.not_before = rcgen::date_time_ymd(2030, 1, 1);
    p.not_after = rcgen::date_time_ymd(2031, 1, 1);
    let again = p.self_signed(&k).unwrap();
    assert_eq!(AdminFingerprint::of_cert(again.der()).unwrap(), fp);
    assert_ne!(
        new_admin_key("first").unwrap().1,
        fp,
        "a new key, a new fingerprint"
    );
}

#[test]
fn fingerprints_are_written_in_one_form() {
    let fp = AdminFingerprint([0xab; 32]);
    let text = format!("torngatk1-sha256:{}", "ab".repeat(32));
    assert_eq!(fp.to_string(), text);
    assert_eq!(AdminFingerprint::parse(&text), Ok(fp));
    for bad in [
        "ab".repeat(32),
        format!("torngatk1-sha256:{}", "AB".repeat(32)),
        format!("torngatk1-sha256:{}", "ab".repeat(31)),
        format!("torngatk1-sha256:{}ab", "ab".repeat(32)),
        format!("torngatk2-sha256:{}", "ab".repeat(32)),
        format!("sha256:{}", "ab".repeat(32)),
        format!(" torngatk1-sha256:{}", "ab".repeat(32)),
        String::new(),
    ] {
        assert!(AdminFingerprint::parse(&bad).is_err(), "{bad}");
    }
}
