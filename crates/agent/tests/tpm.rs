//! TPM tests against a real (software) TPM. Skipped unless `TORNGAT_TEST_TCTI` is set (it fails instead where `TORNGAT_REQUIRE_TPM=1` or `CI`
//! is set); start one with `out=$(scripts/swtpm.sh start) && eval "$out"`. `TORNGAT_TEST_EK_CA` names the EK issuer (PEM).

#![cfg(feature = "tpm")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/tpm_env.rs"]
mod tpm_env;

use torngat_agent::tpm::TpmKey;

/// A TPM without a resource manager has room for very few loaded objects: one test at a time.
static TPM: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn tcti() -> Option<String> {
    tpm_env::tcti_or_skip()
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

/// #441, the path of a TPM that has no endorsement certificate: the attestation key
/// `TpmKey::make_ak` makes (what `torngatd init` and `restore` record on the operator's word) has
/// the shape the join checks (`torngat_attest::check_keys`, with the node key and its CSR); its
/// blob, saved and loaded again after the node key's as `torngatd run` loads it, quotes the boot
/// over a fresh nonce; and the answer passes the checks `torngat_controller::boot::check_answer`
/// makes, done here with the same calls (this crate cannot depend on the controller's): the
/// SHA-256 of the answer's AK compared in constant time with the one recorded, the AK parsed, and
/// `torngat_attest::boot::check` against the boot's own signers. Another nonce does not pass.
#[cfg(feature = "tpm-test-util")]
#[test]
fn no_endorsement_certificate_read_make_ak_quotes_and_the_controller_s_check_passes() {
    use torngat_attest::boot::{Evidence, ak_sha256, check, signers_of};
    use torngat_attest::wire::EccPublic;
    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    let (key, node_blob) = TpmKey::create(&tcti).unwrap();
    let (ak_public, ak_blob) = key.make_ak().unwrap();
    // The shape a join checks, and the node key the CSR's.
    let csr_spki = torngat_pki::ca::csr_spki_sha256(&key.csr().unwrap()).unwrap();
    torngat_attest::check_keys(&ak_public, &key.public_marshalled().unwrap(), &csr_spki).unwrap();
    let recorded = ak_sha256(&ak_public);
    let log = key.test_boot_log().unwrap();
    drop(key);
    // Saved beside the node key, as `init` saves it, then loaded as `run` loads it.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ak.tpmkey"), &ak_blob).unwrap();
    let again = TpmKey::load(&tcti, &node_blob).unwrap();
    again
        .load_ak(&std::fs::read(dir.path().join("ak.tpmkey")).unwrap())
        .unwrap();
    let nonce = torngat_pki::random::<32>().unwrap();
    let q = again.quote(&nonce).unwrap();
    drop(again);
    let signers = signers_of(&log).unwrap();
    let policy = torngat_pki::BootPolicy {
        version: torngat_pki::BOOT_POLICY_VERSION,
        required: true,
        pk: signers.pk,
        kek: signers.kek,
        db: signers.db,
        boot: signers.boot,
    };
    // `check_answer`'s steps.
    assert!(torngat_pki::digest_eq(&ak_sha256(&q.ak_public), &recorded));
    let ak = EccPublic::parse(&q.ak_public).unwrap();
    let ev = Evidence {
        quote: &q.quote,
        signature: &q.signature,
        pcr7: &q.pcr7,
        pcr11: &q.pcr11,
        log: &log,
    };
    let quoted = check(&ak, &nonce, &ev, &policy).unwrap();
    assert_eq!((quoted.pcr7, quoted.pcr11), (q.pcr7, q.pcr11));
    assert_eq!(
        check(&ak, &[0; 32], &ev, &policy).unwrap_err().reason,
        torngat_api::node::BootReason::Nonce
    );
}

/// What the join's proof rests on (`docs/SECURITY-NOTES.md`, node identity / join): a credential
/// made for an attestation key's name is given back only by a TPM that holds that key's private
/// part. A key whose public part alone is loaded (`TPM2_LoadExternal`, as someone would load an
/// attestation key that lives in another TPM or in software, to activate its credential with this
/// TPM's EK) is refused, with the attributes `begin` checks, in the null and the owner hierarchy,
/// whatever authorization the caller uses: the empty password, an HMAC session, or a policy
/// session for the policy the caller chose for that key (`begin` refuses such keys too, but the
/// proof does not rest on that), each with its own response code. Nor can its private part be
/// brought in: a sensitive area for a key fixed to its TPM and parent is refused. With the private
/// part loaded, the same flows (password, HMAC, policy) give the secret back.
#[cfg(feature = "tpm-test-util")]
#[test]
fn a_key_whose_private_part_is_not_in_this_tpm_cannot_activate_a_credential() {
    use std::str::FromStr;
    use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
    use tss_esapi::constants::{CommandCode, SessionType, Tss2ResponseCodeKind};
    use tss_esapi::handles::{AuthHandle, KeyHandle, SessionHandle};
    use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::Hierarchy;
    use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
    use tss_esapi::structures::{
        Digest, EccParameter, EccPoint, EccScheme, EncryptedSecret, HashScheme, IdObject,
        KeyDerivationFunctionScheme, Public, PublicBuilder, PublicEccParametersBuilder, Sensitive,
        SymmetricDefinition, SymmetricDefinitionObject,
    };
    use tss_esapi::traits::Marshall;

    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    // The node key and EK the challenge is made for, as `begin` takes them.
    let (key, _) = TpmKey::create(&tcti).unwrap();
    let node_public = key.public_marshalled().unwrap();
    let csr_spki = torngat_pki::ca::csr_spki_sha256(&key.csr().unwrap()).unwrap();
    drop(key);
    let ek_cert = torngat_agent::tpm::ek_certificate(&tcti).unwrap();
    let ek = torngat_attest::verify_endorsement(&ek_cert, &anchors(), None).unwrap();

    // PolicyCommandCode(ActivateCredential): SHA-256(0^32 || TPM_CC_PolicyCommandCode || code).
    let pcc = {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update([0u8; 32]);
        h.update(0x0000_016Cu32.to_be_bytes());
        h.update(0x0000_0147u32.to_be_bytes());
        Digest::try_from(h.finalize().to_vec()).unwrap()
    };
    // (name, admin with policy, user with auth, policy): our template, then policies the caller
    // could choose (`begin` does not look at them).
    let variants = [
        ("our template", false, true, None),
        ("policy, adminWithPolicy", true, true, Some(pcc.clone())),
        ("policy, no adminWithPolicy", false, true, Some(pcc.clone())),
        ("policy only", true, false, Some(pcc.clone())),
    ];
    let template = |admin: bool, user: bool, policy: &Option<Digest>, point: EccPoint| -> Public {
        let attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(user)
            .with_admin_with_policy(admin)
            .with_no_da(true)
            .with_restricted(true)
            .with_sign_encrypt(true)
            .build()
            .unwrap();
        let mut b = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_ecc_parameters(
                PublicEccParametersBuilder::new()
                    .with_symmetric(SymmetricDefinitionObject::Null)
                    .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
                    .with_curve(EccCurve::NistP256)
                    .with_is_signing_key(true)
                    .with_restricted(true)
                    .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
                    .build()
                    .unwrap(),
            )
            .with_ecc_unique_identifier(point);
        if let Some(p) = policy {
            b = b.with_auth_policy(p.clone());
        }
        b.build().unwrap()
    };

    let mut ctx =
        tss_esapi::Context::new(tss_esapi::tcti_ldr::TctiNameConf::from_str(&tcti).unwrap())
            .unwrap();
    let (attrs, mask) = SessionAttributesBuilder::new().build();
    let start = |ctx: &mut tss_esapi::Context, kind| {
        let s = ctx
            .start_auth_session(
                None,
                None,
                None,
                kind,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .unwrap()
            .unwrap();
        ctx.tr_sess_set_attributes(s, attrs, mask).unwrap();
        s
    };
    // Activates `challenge` for the object `ak` with the EK `ekh`, authorizing `ak` as `how`.
    let activate = |ctx: &mut tss_esapi::Context,
                    ak: KeyHandle,
                    ekh: KeyHandle,
                    how: &str,
                    c: &torngat_attest::Challenge|
     -> Result<Vec<u8>, tss_esapi::Error> {
        let ak_session = match how {
            "password" => AuthSession::Password,
            "hmac" => start(ctx, SessionType::Hmac),
            _ => {
                let s = start(ctx, SessionType::Policy);
                ctx.policy_command_code(
                    PolicySession::try_from(s).unwrap(),
                    CommandCode::ActivateCredential,
                )
                .unwrap();
                s
            }
        };
        let hmac = start(ctx, SessionType::Hmac);
        let ek_policy = start(ctx, SessionType::Policy);
        ctx.execute_with_session(Some(hmac), |c| {
            c.policy_secret(
                PolicySession::try_from(ek_policy).unwrap(),
                AuthHandle::Endorsement,
                Default::default(),
                Default::default(),
                Default::default(),
                None,
            )
        })
        .unwrap();
        ctx.set_sessions((Some(ak_session), Some(ek_policy), None));
        let r = ctx.activate_credential(
            ak,
            ekh,
            IdObject::try_from(c.id_object.clone()).unwrap(),
            EncryptedSecret::try_from(c.encrypted_secret.clone()).unwrap(),
        );
        ctx.clear_sessions();
        for s in [
            Some(hmac),
            Some(ek_policy),
            (how != "password").then_some(ak_session),
        ]
        .into_iter()
        .flatten()
        {
            let _ = ctx.flush_context(SessionHandle::from(s).into());
        }
        r.map(|d| d.value().to_vec())
    };

    // The TPM's response code of a refusal; `None` for a success or another kind of error.
    let kind = |r: Result<(), tss_esapi::Error>| match r {
        Err(tss_esapi::Error::Tss2Error(rc)) => rc.kind(),
        _ => None,
    };
    let ekh = tss_esapi::abstraction::ek::create_ek_object(
        &mut ctx,
        tss_esapi::interface_types::algorithm::AsymmetricAlgorithm::Rsa,
        None,
    )
    .unwrap();
    for (name, admin, user, policy) in &variants {
        // An attestation key made outside this TPM: only its public part comes here.
        let soft = torngat_pki::ca::node_key().unwrap();
        let raw = soft.public_key_raw();
        let point = EccPoint::new(
            EccParameter::try_from(raw[1..33].to_vec()).unwrap(),
            EccParameter::try_from(raw[33..65].to_vec()).unwrap(),
        );
        let public = template(*admin, *user, policy, point);
        let ak_public = public.marshall().unwrap();
        // The controller's own credential code, for this key's name (`begin` passes our template
        // and refuses the others).
        let ak_name = torngat_attest::wire::EccPublic::parse(&ak_public)
            .unwrap()
            .name;
        let (_, challenge) = torngat_attest::testing::credential_for(&ek, &ak_name);
        assert_eq!(
            torngat_attest::begin(&ek, &ak_public, &node_public, &csr_spki).is_ok(),
            *name == "our template"
        );
        for hierarchy in [Hierarchy::Null, Hierarchy::Owner] {
            // Its private part cannot be brought in with it (Part 3, TPM2_LoadExternal): in the
            // null hierarchy, a sensitive area for a key fixed to its TPM and parent is refused
            // (TPM_RC_ATTRIBUTES); in another, any sensitive area is (TPM_RC_HIERARCHY).
            let sensitive = Sensitive::Ecc {
                auth_value: Default::default(),
                seed_value: Default::default(),
                sensitive: EccParameter::try_from(vec![7u8; 32]).unwrap(),
            };
            let with_private = ctx.load_external(sensitive, public.clone(), hierarchy);
            assert_eq!(
                kind(with_private.map(|_| ())),
                Some(if hierarchy == Hierarchy::Null {
                    Tss2ResponseCodeKind::Attributes
                } else {
                    Tss2ResponseCodeKind::Hierarchy
                }),
                "{name}, {hierarchy:?}: loaded with a private part"
            );
            // The public part alone loads, in the null and the owner hierarchy.
            let ext = ctx.load_external_public(public.clone(), hierarchy).unwrap();
            for how in ["password", "hmac", "policy"] {
                let r = activate(&mut ctx, ext, ekh, how, &challenge);
                // TPM_RC_AUTH_TYPE (0x124) where the key asks for a policy and gets none;
                // TPM_RC_AUTH_UNAVAILABLE (0x12F) otherwise: a public-only object has no
                // authorization value, and no policy either.
                let want = if how != "policy" && *admin {
                    Tss2ResponseCodeKind::AuthType
                } else {
                    Tss2ResponseCodeKind::AuthUnavailable
                };
                assert_eq!(
                    kind(r.map(|_| ())),
                    Some(want),
                    "{name}, {hierarchy:?}, {how}"
                );
            }
            ctx.flush_context(ext.into()).unwrap();
        }
    }

    // Control: the same flows with the private part loaded give the secret back, so the refusals
    // above are the TPM's rule, not a fault of this test.
    let srk = ctx
        .execute_with_nullauth_session(|c| {
            let attrs = ObjectAttributesBuilder::new()
                .with_fixed_tpm(true)
                .with_fixed_parent(true)
                .with_sensitive_data_origin(true)
                .with_user_with_auth(true)
                .with_no_da(true)
                .with_restricted(true)
                .with_decrypt(true)
                .build()?;
            let public = PublicBuilder::new()
                .with_public_algorithm(PublicAlgorithm::Ecc)
                .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
                .with_object_attributes(attrs)
                .with_ecc_parameters(
                    PublicEccParametersBuilder::new_restricted_decryption_key(
                        SymmetricDefinitionObject::AES_128_CFB,
                        EccCurve::NistP256,
                    )
                    .build()?,
                )
                .with_ecc_unique_identifier(EccPoint::default())
                .build()?;
            c.create_primary(Hierarchy::Owner, public, None, None, None, None)
        })
        .unwrap()
        .key_handle;
    for ((name, admin, user, policy), how) in [
        (&variants[0], "password"),
        (&variants[0], "hmac"),
        (&variants[1], "policy"),
    ] {
        let created = ctx
            .execute_with_nullauth_session(|c| {
                c.create(
                    srk,
                    template(*admin, *user, policy, EccPoint::default()),
                    None,
                    None,
                    None,
                    None,
                )
            })
            .unwrap();
        let ak = ctx
            .execute_with_nullauth_session(|c| {
                c.load(srk, created.out_private, created.out_public.clone())
            })
            .unwrap();
        let ak_public = created.out_public.marshall().unwrap();
        let ak_name = torngat_attest::wire::EccPublic::parse(&ak_public)
            .unwrap()
            .name;
        let (secret, challenge) = torngat_attest::testing::credential_for(&ek, &ak_name);
        let r = activate(&mut ctx, ak, ekh, how, &challenge);
        assert_eq!(
            r.ok().as_deref(),
            Some(&secret[..]),
            "control {name}, {how}"
        );
        ctx.flush_context(ak.into()).unwrap();
    }
    ctx.flush_context(srk.into()).unwrap();
    ctx.flush_context(ekh.into()).unwrap();
}

/// Q348 b, Q354 a: an endorsement certificate the TPM has is read; one it has not (its NV index
/// not defined) is `None`; an index the TPM defines but that cannot be read is an error, never
/// `None`. Against the software TPM: its endorsement certificate, and owner indexes this test
/// defines (one never written, which the TPM refuses to read) and removes.
#[cfg(feature = "tpm-test-util")]
#[test]
fn a_defined_index_that_cannot_be_read_is_an_error_not_an_absence() {
    use std::str::FromStr;
    use torngat_agent::tpm::{ek_certificate, ek_certificate_if_any, test_util::nv_if_defined};
    use tss_esapi::Context;
    use tss_esapi::attributes::NvIndexAttributesBuilder;
    use tss_esapi::handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle};
    use tss_esapi::interface_types::algorithm::HashingAlgorithm;
    use tss_esapi::interface_types::resource_handles::{NvAuth, Provision};
    use tss_esapi::structures::{MaxNvBuffer, NvPublicBuilder};

    let _one = TPM
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(tcti) = tcti() else { return };
    assert_eq!(
        ek_certificate_if_any(&tcti).unwrap(),
        Some(ek_certificate(&tcti).unwrap())
    );
    // Owner indexes (TCG: 0x01000000-0x013FFFFF) of this test only.
    let (unwritten, written, absent) = (0x0100_7e51, 0x0100_7e52, 0x0100_7e53);
    let open =
        || Context::new(tss_esapi::tcti_ldr::TctiNameConf::from_str(&tcti).unwrap()).unwrap();
    let handle = |ctx: &mut Context, index: u32| {
        let tpm = TpmHandle::NvIndex(NvIndexTpmHandle::new(index).unwrap());
        ctx.execute_without_session(|c| c.tr_from_tpm_public(tpm))
            .map(NvIndexHandle::from)
    };
    let undefine = |ctx: &mut Context, index: u32| {
        if let Ok(h) = handle(ctx, index) {
            ctx.execute_with_nullauth_session(|c| c.nv_undefine_space(Provision::Owner, h))
                .unwrap();
        }
    };
    {
        let mut ctx = open();
        // Left by an earlier run cut short: removed first.
        for index in [unwritten, written, absent] {
            undefine(&mut ctx, index);
        }
        for index in [unwritten, written] {
            let public = NvPublicBuilder::new()
                .with_nv_index(NvIndexTpmHandle::new(index).unwrap())
                .with_index_name_algorithm(HashingAlgorithm::Sha256)
                .with_index_attributes(
                    NvIndexAttributesBuilder::new()
                        .with_owner_read(true)
                        .with_owner_write(true)
                        .with_auth_read(true)
                        .with_auth_write(true)
                        .with_no_da(true)
                        .build()
                        .unwrap(),
                )
                .with_data_area_size(4)
                .build()
                .unwrap();
            ctx.execute_with_nullauth_session(|c| {
                c.nv_define_space(Provision::Owner, None, public)
            })
            .unwrap();
        }
        let h = handle(&mut ctx, written).unwrap();
        ctx.execute_with_nullauth_session(|c| {
            c.nv_write(
                NvAuth::Owner,
                h,
                MaxNvBuffer::try_from(vec![1, 2, 3, 4]).unwrap(),
                0,
            )
        })
        .unwrap();
    }
    let read = nv_if_defined(&tcti, unwritten);
    let read_written = nv_if_defined(&tcti, written);
    let read_absent = nv_if_defined(&tcti, absent);
    {
        let mut ctx = open();
        for index in [unwritten, written] {
            undefine(&mut ctx, index);
        }
    }
    assert!(read.is_err(), "{read:?}");
    assert_eq!(read_written.unwrap(), Some(vec![1, 2, 3, 4]));
    assert_eq!(read_absent.unwrap(), None);
}
