//! Known answers of version 1 (only ever added, never edited), and the checks on what is read.

use torngat_api::Name;
use torngat_api::node::{ControllerKeys, MemberKind, MemberLeader};
use torngat_local::message::*;

type Res = Result<(), Box<dyn std::error::Error>>;

const CERT: &str = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
const CERT_JSON: &str = r#""-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n""#;
const CSR: &str = "-----BEGIN CERTIFICATE REQUEST-----\nBAUG\n-----END CERTIFICATE REQUEST-----\n";
const CSR_JSON: &str =
    r#""-----BEGIN CERTIFICATE REQUEST-----\nBAUG\n-----END CERTIFICATE REQUEST-----\n""#;
const KEY: &str = "-----BEGIN PRIVATE KEY-----\nBwgJ\n-----END PRIVATE KEY-----\n";
const UID: &str = "0123456789abcdef0123456789abcdef";
const SPKI: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn chain() -> Chain {
    Chain::try_from(CERT.to_owned()).unwrap_or_else(|e| unreachable!("{e}"))
}

fn cert() -> Certificate {
    Certificate::try_from(CERT.to_owned()).unwrap_or_else(|e| unreachable!("{e}"))
}

fn csr() -> Csr {
    Csr::try_from(CSR.to_owned()).unwrap_or_else(|e| unreachable!("{e}"))
}

/// `r` encodes to `kind` and exactly `json`, and decodes back from them.
fn request(r: Request, kind: u8, json: &str) -> Res {
    assert_eq!(r.encode(), (kind, json.as_bytes().to_vec()));
    assert_eq!(Request::decode(kind, json.as_bytes())?, r);
    Ok(())
}

fn answer(a: Answer, kind: u8, json: &str) -> Res {
    assert_eq!(a.encode(), (kind, json.as_bytes().to_vec()));
    assert_eq!(Answer::decode(kind, json.as_bytes())?, a);
    Ok(())
}

#[tokio::test]
async fn the_hello_frame_known_answer() -> Res {
    let (k, b) = Request::Hello(Hello {
        protocol: 1,
        release: "2026.1.0".into(),
    })
    .encode();
    let mut out = Vec::new();
    torngat_local::frame::write_frame(&mut out, k, &b).await?;
    assert_eq!(
        out,
        b"H\x00\x00\x00\x23{\"protocol\":1,\"release\":\"2026.1.0\"}"
    );
    Ok(())
}

#[test]
fn request_known_answers() -> Res {
    request(
        Request::Hello(Hello {
            protocol: 1,
            release: "2026.1.0".into(),
        }),
        b'H',
        r#"{"protocol":1,"release":"2026.1.0"}"#,
    )?;
    request(
        Request::PeerCertificate(PeerCertificate { id: 3, csr: csr() }),
        b'P',
        &format!(r#"{{"id":3,"csr":{CSR_JSON}}}"#),
    )?;
    request(
        Request::ControllerCertificate(ControllerCertificate {
            csr: csr(),
            peer_csr: csr(),
        }),
        b'C',
        &format!(r#"{{"csr":{CSR_JSON},"peer_csr":{CSR_JSON}}}"#),
    )?;
    request(Request::NodeCsr, b'N', "{}")?;
    request(Request::NodeChain, b'K', "{}")?;
    request(
        Request::NodeCertificate(NodeCertificate { chain: chain() }),
        b'T',
        &format!(r#"{{"chain":{CERT_JSON}}}"#),
    )?;
    request(Request::Report(Report::default()), b'R', "{}")?;
    request(
        Request::Report(Report {
            services: Some(true),
            peer_protocol: Some(1),
            controller_keys: Some(ControllerKeys {
                ca_sha256: SPKI.into(),
                platform_key_id: UID.into(),
            }),
            ..Report::default()
        }),
        b'R',
        &format!(
            r#"{{"services":true,"peer_protocol":1,"controller_keys":{{"ca_sha256":"{SPKI}","platform_key_id":"{UID}"}}}}"#
        ),
    )?;
    request(
        Request::Report(Report {
            keys_held: true,
            ..Report::default()
        }),
        b'R',
        r#"{"keys_held":true}"#,
    )?;
    request(
        Request::Report(Report {
            voters_known: Some(4),
            leave_allowed: Some(4),
            left: Some(4),
            ..Report::default()
        }),
        b'R',
        r#"{"voters_known":4,"leave_allowed":4,"left":4}"#,
    )?;
    request(
        Request::Report(Report {
            member_fault: Some("cannot_catch_up".into()),
            ..Report::default()
        }),
        b'R',
        r#"{"member_fault":"cannot_catch_up"}"#,
    )?;
    Ok(())
}

#[test]
fn answer_known_answers() -> Res {
    answer(Answer::Hello(None), b'h', "null")?;
    answer(
        Answer::Hello(Some(Membership {
            node: Name::new("n1")?,
            ca: cert(),
            member: None,
            services: false,
            end: true,
        })),
        b'h',
        &format!(r#"{{"node":"n1","ca":{CERT_JSON},"services":false,"end":true}}"#),
    )?;
    answer(
        Answer::Hello(Some(Membership {
            node: Name::new("n2")?,
            ca: cert(),
            member: Some(Member {
                id: 4,
                cluster: UID.into(),
                kind: MemberKind::NonVoting,
                address: Some("192.0.2.4:7445".parse()?),
                bootstrap: Some(MemberLeader {
                    id: 1,
                    node: Name::new("n1")?,
                    address: "192.0.2.1:7445".parse()?,
                    spki_sha256: SPKI.into(),
                }),
            }),
            services: false,
            end: false,
        })),
        b'h',
        &format!(
            r#"{{"node":"n2","ca":{CERT_JSON},"member":{{"id":4,"cluster":"{UID}","kind":"non_voting","address":"192.0.2.4:7445","bootstrap":{{"id":1,"node":"n1","address":"192.0.2.1:7445","spki_sha256":"{SPKI}"}}}},"services":false,"end":false}}"#
        ),
    )?;
    answer(
        Answer::Hello(Some(Membership {
            node: Name::new("n1")?,
            ca: cert(),
            member: Some(Member {
                id: 1,
                cluster: UID.into(),
                kind: MemberKind::Controller,
                address: None,
                bootstrap: None,
            }),
            services: true,
            end: false,
        })),
        b'h',
        &format!(
            r#"{{"node":"n1","ca":{CERT_JSON},"member":{{"id":1,"cluster":"{UID}","kind":"controller"}},"services":true,"end":false}}"#
        ),
    )?;
    answer(
        Answer::PeerCertificate(Issued { chain: chain() }),
        b'p',
        &format!(r#"{{"chain":{CERT_JSON}}}"#),
    )?;
    answer(
        Answer::ControllerCertificate(Issued { chain: chain() }),
        b'c',
        &format!(r#"{{"chain":{CERT_JSON}}}"#),
    )?;
    answer(
        Answer::NodeCsr(NodeCsr {
            csr: csr(),
            chain: chain(),
        }),
        b'n',
        &format!(r#"{{"csr":{CSR_JSON},"chain":{CERT_JSON}}}"#),
    )?;
    answer(
        Answer::NodeChain(Issued { chain: chain() }),
        b'k',
        &format!(r#"{{"chain":{CERT_JSON}}}"#),
    )?;
    answer(Answer::NodeCertificate(Outcome::Taken), b't', r#""taken""#)?;
    answer(Answer::NodeCertificate(Outcome::Kept), b't', r#""kept""#)?;
    answer(Answer::Report, b'r', "{}")?;
    for (code, name) in [
        (Code::Protocol, "protocol"),
        (Code::HelloFirst, "hello_first"),
        (Code::Malformed, "malformed"),
        (Code::NotMember, "not_member"),
        (Code::TooSoon, "too_soon"),
        (Code::Unavailable, "unavailable"),
        (Code::Failed, "failed"),
    ] {
        answer(
            Answer::Refused(Refusal::new(code, "why")),
            b'E',
            &format!(r#"{{"code":"{name}","detail":"why"}}"#),
        )?;
    }
    Ok(())
}

#[test]
fn no_pem_field_takes_a_key() {
    let key = serde_json::to_string(KEY).unwrap_or_default();
    let both = serde_json::to_string(&format!("{CERT}{KEY}")).unwrap_or_default();
    for pem in [&key, &both] {
        for (k, b) in [
            (b'P', format!(r#"{{"id":3,"csr":{pem}}}"#)),
            (b'C', format!(r#"{{"csr":{pem}}}"#)),
            (b'T', format!(r#"{{"chain":{pem}}}"#)),
        ] {
            assert!(Request::decode(k, b.as_bytes()).is_err(), "{b}");
        }
        for (k, b) in [
            (
                b'h',
                format!(r#"{{"node":"n1","ca":{pem},"services":false,"end":false}}"#),
            ),
            (b'p', format!(r#"{{"chain":{pem}}}"#)),
            (b'c', format!(r#"{{"chain":{pem}}}"#)),
            (b'n', format!(r#"{{"csr":{pem},"chain":{CERT_JSON}}}"#)),
            (b'n', format!(r#"{{"csr":{CSR_JSON},"chain":{pem}}}"#)),
        ] {
            assert!(Answer::decode(k, b.as_bytes()).is_err(), "{b}");
        }
    }
}

#[test]
fn pem_fields_take_their_own_blocks_only() {
    // A request where a chain is wanted, a certificate where a request is.
    assert!(Chain::try_from(CSR.to_owned()).is_err());
    assert!(Csr::try_from(CERT.to_owned()).is_err());
    // Text outside the blocks, a block cut short, an empty one, two requests, none.
    assert!(Chain::try_from(format!("junk\n{CERT}")).is_err());
    assert!(Chain::try_from(format!("{CERT}junk")).is_err());
    assert!(Chain::try_from(format!("{CERT}-----BEGIN CERTIFICATE-----\nAQID\n")).is_err());
    assert!(
        Chain::try_from(format!(
            "{CERT}-----BEGIN PRIVATE KEY-----\n-----END CERTIFICATE-----\n"
        ))
        .is_err()
    );
    assert!(
        Chain::try_from("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_owned())
            .is_err()
    );
    assert!(Csr::try_from(format!("{CSR}{CSR}")).is_err());
    assert!(Chain::try_from(String::new()).is_err());
    // Too many certificates.
    assert!(Chain::try_from(CERT.repeat(MAX_CHAIN + 1)).is_err());
    // What is accepted: white space around and between blocks, up to the bound.
    assert!(Chain::try_from(format!("\n{CERT}\n{CERT}\n")).is_ok());
    assert!(Chain::try_from(CERT.repeat(MAX_CHAIN)).is_ok());
    assert!(Csr::try_from(format!("  {CSR}")).is_ok());
}

#[test]
fn chains_compare_by_their_certificates() -> Res {
    let a = Chain::try_from(CERT.to_owned())?;
    let b = Chain::try_from(format!("\n{}", CERT.replace('\n', "\r\n")))?;
    let c = Chain::try_from(
        "-----BEGIN CERTIFICATE-----\nAQIE\n-----END CERTIFICATE-----\n".to_owned(),
    )?;
    assert!(a.same_as(&b));
    assert!(!a.same_as(&c));
    assert_eq!(a.der(), vec![vec![1, 2, 3]]);
    Ok(())
}

#[test]
fn unknown_fields_and_kinds_are_refused() {
    assert!(Request::decode(b'H', br#"{"protocol":1,"release":"r","x":1}"#).is_err());
    assert!(Request::decode(b'N', br#"{"x":1}"#).is_err());
    // A name no version will use as a field.
    assert!(Request::decode(b'R', br#"{"x":true}"#).is_err());
    assert!(Answer::decode(b'r', br#"{"x":1}"#).is_err());
    assert!(matches!(
        Request::decode(b'S', b"{}"),
        Err(MessageError::Kind(b'S'))
    ));
    // An answer's kind is not a request's, and the other way round.
    assert!(Request::decode(b'h', b"null").is_err());
    assert!(Answer::decode(b'H', br#"{"protocol":1,"release":"r"}"#).is_err());
}

/// The form of a controller certificate request before `peer_csr` was required (local protocol
/// v1 before #144 step 1, S1-6a, round 1), its exact bytes kept as a vector: refused.
#[test]
fn a_controller_certificate_without_peer_csr_is_refused_known_answer() {
    let old = format!(r#"{{"csr":{CSR_JSON}}}"#);
    assert!(Request::decode(b'C', old.as_bytes()).is_err());
}

#[test]
fn values_of_the_wrong_form_are_refused() {
    let hello = |release: &str| {
        Request::decode(
            b'H',
            format!(
                r#"{{"protocol":1,"release":{}}}"#,
                serde_json::json!(release)
            )
            .as_bytes(),
        )
    };
    assert!(hello("2026.1.0-dev+abc_1").is_ok());
    assert!(hello("").is_err());
    assert!(hello("a b").is_err());
    assert!(hello("a\nb").is_err());
    assert!(hello(&"a".repeat(MAX_RELEASE + 1)).is_err());
    assert!(hello(&"a".repeat(MAX_RELEASE)).is_ok());
    assert!(Request::decode(b'P', format!(r#"{{"id":0,"csr":{CSR_JSON}}}"#).as_bytes()).is_err());
    // A controller certificate is asked with a request of the member key, always.
    assert!(Request::decode(b'C', format!(r#"{{"csr":{CSR_JSON}}}"#).as_bytes()).is_err());
    for field in ["voters_known", "leave_allowed", "left"] {
        let zero = format!(r#"{{"{field}":0}}"#);
        assert!(Request::decode(b'R', zero.as_bytes()).is_err(), "{field}");
        let one = format!(r#"{{"{field}":1}}"#);
        assert!(Request::decode(b'R', one.as_bytes()).is_ok(), "{field}");
    }
    assert!(
        Request::decode(
            b'R',
            br#"{"controller_keys":{"ca_sha256":"x","platform_key_id":"y"}}"#
        )
        .is_err()
    );
    // #141: the member fault is a token as the node's status takes it (a later one passes).
    let fault = |f: &str| {
        let body = format!(r#"{{"member_fault":{}}}"#, serde_json::json!(f));
        Request::decode(b'R', body.as_bytes())
    };
    assert!(fault("cannot_catch_up").is_ok());
    assert!(fault("a_later_fault2").is_ok());
    for bad in [
        "",
        "Cannot",
        "cannot catch up",
        "x\u{1b}[2J",
        &"f".repeat(torngat_api::node::MAX_REASON_LEN + 1),
    ] {
        assert!(fault(bad).is_err(), "{bad:?}");
    }
    let member = |m: &str| {
        Answer::decode(
            b'h',
            format!(
                r#"{{"node":"n1","ca":{CERT_JSON},"member":{m},"services":false,"end":false}}"#
            )
            .as_bytes(),
        )
    };
    assert!(
        member(&format!(
            r#"{{"id":2,"cluster":"{UID}","kind":"controller"}}"#
        ))
        .is_ok()
    );
    assert!(
        member(&format!(
            r#"{{"id":0,"cluster":"{UID}","kind":"controller"}}"#
        ))
        .is_err()
    );
    assert!(member(r#"{"id":2,"cluster":"ABC","kind":"controller"}"#).is_err());
    assert!(
        member(&format!(
            r#"{{"id":2,"cluster":"{UID}","kind":"controller","bootstrap":{{"id":2,"node":"n1","address":"192.0.2.1:7445","spki_sha256":"{SPKI}"}}}}"#
        ))
        .is_err()
    );
    assert!(
        Answer::decode(
            b'h',
            format!(r#"{{"node":"N!","ca":{CERT_JSON},"services":false,"end":false}}"#).as_bytes()
        )
        .is_err()
    );
    assert!(
        Answer::decode(
            b'E',
            format!(
                r#"{{"code":"failed","detail":"{}"}}"#,
                "x".repeat(MAX_DETAIL + 1)
            )
            .as_bytes()
        )
        .is_err()
    );
}

#[test]
fn a_refusal_detail_is_cut_to_its_bound_on_a_character() {
    let r = Refusal::new(Code::Failed, "é".repeat(MAX_DETAIL));
    assert!(r.detail.len() <= MAX_DETAIL);
    assert!(r.detail.len() >= MAX_DETAIL - 1);
    assert!(Refusal::new(Code::Protocol, "").closes());
    assert!(!Refusal::new(Code::TooSoon, "").closes());
}

// A refusal names what was wrong, never what was sent: a key put in a field of the wrong type
// is not echoed back in the error's text (which the program may log).
#[test]
fn a_decoding_error_does_not_quote_what_was_sent() {
    for (k, b) in [
        (b'P', r#"{"id":"SECRET-KEY-BYTES","csr":"x"}"#),
        (b'H', r#"{"protocol":1,"release":"r","SECRET-KEY-BYTES":1}"#),
        (b'R', r#"{"services":"SECRET-KEY-BYTES"}"#),
        (
            b'T',
            r#"{"chain":"-----BEGIN PRIVATE KEY-----\nSECRET-KEY-BYTES\n-----END PRIVATE KEY-----\n"}"#,
        ),
        (b'H', r#"SECRET-KEY-BYTES"#),
    ] {
        let e = Request::decode(k, b.as_bytes())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!e.is_empty(), "{b}");
        assert!(!e.contains("SECRET"), "{e}");
    }
}

// Strict PEM: only BEGIN, base64 lines and END, with only white space between blocks.
#[test]
fn pem_is_read_strictly() {
    let cases = [
        // Text between blocks.
        format!("{CERT}junk\n{CERT}"),
        // Header lines inside a block.
        "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\nAQID\n-----END CERTIFICATE-----\n"
            .to_owned(),
        // Trailing text that ends in five dashes.
        format!("{CERT}junk-----"),
        // A blank line inside a block.
        "-----BEGIN CERTIFICATE-----\nAQ\n\nID\n-----END CERTIFICATE-----\n".to_owned(),
        // A character outside base64.
        "-----BEGIN CERTIFICATE-----\nAQ*D\n-----END CERTIFICATE-----\n".to_owned(),
        // An END of another tag.
        "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE REQUEST-----\n".to_owned(),
        // Text on the BEGIN line.
        "-----BEGIN CERTIFICATE----- x\nAQID\n-----END CERTIFICATE-----\n".to_owned(),
        // Base64 that does not decode.
        "-----BEGIN CERTIFICATE-----\nAQI\n-----END CERTIFICATE-----\n".to_owned(),
    ];
    for c in &cases {
        assert!(Chain::try_from(c.clone()).is_err(), "{c:?}");
    }
    assert!(Csr::try_from(format!("{CSR}junk-----")).is_err());
}

/// Everything an error shows: its text and Debug form, and its sources'.
fn shown(e: &dyn std::error::Error) -> String {
    let mut seen = format!("{e} {e:?} ");
    let mut at = e.source();
    while let Some(s) = at {
        seen += &format!("{s} {s:?} ");
        at = s.source();
    }
    seen
}

// A decoding error quotes nothing sent, in its text, its Debug form or its source, for requests
// and answers.
#[test]
fn a_decoding_error_quotes_nothing_anywhere() {
    for (k, b) in [
        (b'P', r#"{"id":"SECRET-KEY-BYTES","csr":"x"}"#),
        (b'H', r#"{"protocol":1,"release":"r","SECRET-KEY-BYTES":1}"#),
        (b'R', r#"{"services":"SECRET-KEY-BYTES"}"#),
        (b'H', r#"SECRET-KEY-BYTES"#),
    ] {
        let e = Request::decode(k, b.as_bytes()).err().map(|e| shown(&e));
        let e = e.unwrap_or_default();
        assert!(!e.is_empty(), "{b}");
        assert!(!e.contains("SECRET"), "{e}");
    }
    for (k, b) in [
        (b'p', r#"{"chain":7,"SECRET-KEY-BYTES":1}"#),
        (b'h', r#"{"node":"SECRET-KEY-BYTES"}"#),
        (b'E', r#"{"code":"SECRET-KEY-BYTES","detail":""}"#),
    ] {
        let e = Answer::decode(k, b.as_bytes()).err().map(|e| shown(&e));
        let e = e.unwrap_or_default();
        assert!(!e.is_empty(), "{b}");
        assert!(!e.contains("SECRET"), "{e}");
    }
}

// Version 1: a refusal for good, distinct from `failed` and `unavailable`.
#[test]
fn the_denied_refusal_known_answer() -> Res {
    answer(
        Answer::Refused(Refusal::new(Code::Denied, "why")),
        b'E',
        r#"{"code":"denied","detail":"why"}"#,
    )?;
    assert!(!Refusal::new(Code::Denied, "").closes());
    Ok(())
}

// The CA of a hello is one certificate: a chain there is refused.
#[test]
fn the_ca_is_one_certificate() {
    let two = serde_json::to_string(&format!("{CERT}{CERT}")).unwrap_or_default();
    let b = format!(r#"{{"node":"n1","ca":{two},"services":false,"end":false}}"#);
    assert!(Answer::decode(b'h', b.as_bytes()).is_err());
    assert!(Certificate::try_from(format!("{CERT}{CERT}")).is_err());
    assert!(Certificate::try_from(CSR.to_owned()).is_err());
    assert!(Csr::try_from(CSR.to_owned()).is_ok_and(|c| c.der() == vec![4, 5, 6]));
}
