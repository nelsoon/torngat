//! The seam's contract (`proto/seam.proto`, #144): its number follows every change of the file,
//! every message of its calls has a bound, its calls are the pinned list, and its encoding is
//! pinned by known answers.

use std::collections::BTreeSet;
use std::fmt::Write;

use prost::Message;
use sha2::{Digest, Sha256};
use torngat_proto::seam::{self, SEAM_PROTOCOL, v1};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");

fn proto() -> String {
    std::fs::read_to_string(format!("{DIR}/seam.proto")).expect("seam.proto")
}

/// Every change of `seam.proto` raises `SEAM_PROTOCOL`: no "same number" line, unlike
/// `control.proto`'s, since one number only is ever accepted.
#[test]
fn seam_proto_change_has_a_protocol_number() {
    let hash = Sha256::digest(proto().as_bytes())
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    let list = std::fs::read_to_string(format!("{DIR}/seam.proto.hashes")).unwrap_or_default();
    let mut last = 0;
    let mut listed = false;
    for line in list
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let mut f = line.splitn(3, ' ');
        let number: u32 = f
            .next()
            .and_then(|n| n.parse().ok())
            .expect("line: <number> <hash> number raised: <reason>");
        let line_hash = f.next().expect("line: <number> <hash> <reason>");
        assert!(
            f.next().is_some_and(|r| r.starts_with("number raised: ")),
            "every line of seam.proto.hashes raises the number: {line}"
        );
        assert!(number > last, "numbers rise line by line: {line}");
        assert!(
            number <= SEAM_PROTOCOL,
            "a number above SEAM_PROTOCOL: {line}"
        );
        last = number;
        listed = number == SEAM_PROTOCOL && line_hash == hash;
    }
    assert!(
        listed,
        "seam.proto changed: raise SEAM_PROTOCOL (crates/proto/src/seam.rs) and append to \
         crates/proto/proto/seam.proto.hashes the line:\n\
         {} {hash} number raised: <why>",
        SEAM_PROTOCOL + 1
    );
}

/// The calls of `service`, each with its request's and its answer's type.
fn calls(service: &str) -> Vec<(String, String, String)> {
    let text = proto();
    let start = text
        .find(&format!("service {service} {{"))
        .expect("service");
    let body = &text[start..start + text[start..].find("\n}").expect("end")];
    body.lines()
        .filter_map(|l| l.trim().strip_prefix("rpc "))
        .map(|l| {
            let words: Vec<&str> = l
                .split(|c: char| c == '(' || c == ')' || c.is_whitespace() || c == ';')
                .filter(|w| !w.is_empty() && *w != "stream" && *w != "returns")
                .collect();
            (words[0].into(), words[1].into(), words[2].into())
        })
        .collect()
}

/// A message of a call without an entry in the codec's table would be refused whole: each has
/// one, and the table names nothing else.
#[test]
fn every_seam_message_has_a_bound() {
    let used: BTreeSet<String> = ["Store", "Operations"]
        .iter()
        .flat_map(|s| calls(s))
        .flat_map(|(_, req, answer)| [req, answer])
        .collect();
    let bounded: BTreeSet<String> = seam::BOUNDED.iter().map(|s| s.to_string()).collect();
    assert_eq!(used, bounded);
}

/// The seam's calls are exactly these (spec test 4, H12). None changes Raft's voters, moves the
/// lead or takes a snapshot. The operations come in the controller program's own names; the
/// eight of member records, administrator keys and the level hold, and the scheduling caller's
/// three (a lead, a barrier, a write pinned to both), come with S2-5d, under a later protocol
/// number.
#[test]
fn the_seam_s_calls_are_the_pinned_list() {
    const STORE: &[&str] = &[
        "Describe",
        "Get",
        "List",
        "ReadPrefixes",
        "Put",
        "Delete",
        "Transact",
        "ConfirmLeader",
        "WaitApplied",
        "Watch",
        "View",
        "LocalGet",
        "ApplyReadIndex",
        "ReadBehindLeader",
    ];
    const OPERATIONS: &[&str] = &[
        "Volume.DestroyKey",
        "Node.RenewalToken",
        "Node.Remove",
        "Node.RenewCertificate",
        "Member.FirstCertificates",
        "Join.FileKey",
        "Join.Begin",
        "Join.Finish",
        "Join.Resume",
        "Join.RenewWithToken",
        "Server.Certificate",
        "Volume.Key",
        "Backup.Make",
    ];
    let names = |s| calls(s).into_iter().map(|(n, _, _)| n).collect::<Vec<_>>();
    assert_eq!(names("Store"), STORE);
    let ops: Vec<String> = OPERATIONS.iter().map(|o| o.replace('.', "")).collect();
    assert_eq!(names("Operations"), ops);
    for n in names("Store").iter().chain(&names("Operations")) {
        let n = n.to_lowercase();
        for word in [
            "voter", "learner", "member", "transfer", "snapshot", "elect",
        ] {
            assert!(
                !n.contains(word) || n == "memberfirstcertificates",
                "{n} names {word}"
            );
        }
    }
}

/// The encoding of four messages, byte by byte: the field numbers, the `oneof`s and the enums'
/// values are the contract. A vector is never edited or deleted; a new protocol number adds new
/// ones (CLAUDE.md, "Formats").
#[test]
fn seam_messages_encode_as_known_answers() {
    let put = v1::PutRequest {
        key: "a/b".into(),
        value: vec![1, 2],
        precondition: Some(v1::Precondition {
            kind: Some(v1::precondition::Kind::Revision(300)),
        }),
    };
    assert_eq!(
        put.encode_to_vec(),
        [
            0x0a, 3, b'a', b'/', b'b', // key
            0x12, 2, 1, 2, // value
            0x1a, 3, 0x18, 0xac, 0x02 // precondition { revision: 300 }
        ]
    );
    let failed = v1::WriteAnswer {
        answer: Some(v1::write_answer::Answer::Failed(v1::StoreFailure {
            kind: Some(v1::store_failure::Kind::NotLeader(v1::NotLeader {
                leader: Some(7),
            })),
        })),
    };
    assert_eq!(
        failed.encode_to_vec(),
        [0x12, 4, 0x32, 2, 0x08, 7] // failed { not_leader { leader: 7 } }
    );
    let mark = v1::WatchMessage {
        message: Some(v1::watch_message::Message::Progress(9)),
    };
    assert_eq!(mark.encode_to_vec(), [0x18, 9]);
    let refused = v1::OpAnswer {
        answer: Some(v1::op_answer::Answer::Failed(v1::OpFailure {
            kind: Some(v1::op_failure::Kind::Member(v1::MemberFailure {
                kind: Some(v1::member_failure::Kind::NotEnded(v1::MemberInState {
                    id: 2,
                    state: v1::MemberState::Removing.into(),
                })),
            })),
        })),
    };
    assert_eq!(
        refused.encode_to_vec(),
        // failed { member { not_ended { id: 2, state: REMOVING } } }
        [0x12, 8, 0x5a, 6, 0x7a, 4, 0x08, 2, 0x10, 5]
    );
}

/// Neither the cluster CA's key nor the platform key is a field of any seam message: nothing
/// outside the comments names one, every field of bytes (the form a raw or DER key would take) is
/// one of these, and every field of PEM text is a certificate. A check of the file's text: a key
/// sent under the name of a field listed here would pass it, which the protocol number's review
/// is for.
#[test]
fn no_seam_field_is_a_cluster_key() {
    let code: String = proto()
        .lines()
        .map(|l| l.split("//").next().unwrap_or_default().to_lowercase() + "\n")
        .collect();
    for name in [
        "ca_key",
        "platform_key",
        "private",
        "signing",
        "controllersecrets",
        "controllerkeys",
    ] {
        assert!(!code.contains(name), "seam.proto names {name}");
    }
    let fields = |of: &str| -> BTreeSet<String> {
        code.lines()
            .map(|l| {
                l.trim()
                    .trim_start_matches("optional ")
                    .trim_start_matches("repeated ")
            })
            .filter_map(|l| l.strip_prefix(of))
            .filter_map(|l| l.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    };
    let bytes: BTreeSet<String> = [
        // Store: the cluster's uid, stored values, a volume's uid.
        "cluster",
        "value",
        "put",
        "uid",
        // Operations: an enrollment's id, CSRs and certificates, a node's public keys, a TPM's
        // challenge and its answer, a join token's secret, a renewal token, a boot quote.
        "caller",
        "csr_der",
        "cert_der",
        "peer_csr_der",
        "controller_csr_der",
        "token_secret",
        "ek_cert_der",
        "ak_public",
        "node_key_public",
        "id_object",
        "encrypted_secret",
        "nonce",
        "quote",
        "signature",
        "pcr7",
        "pcr11",
        "event_log",
        "activated_secret",
        "certify_attest",
        "certify_signature",
        "token",
        // A volume's key, and a backup sealed for the recovery code.
        "key",
        "chunk",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(fields("bytes "), bytes);
    let pem: BTreeSet<String> = fields("string ")
        .into_iter()
        .filter(|f| f.contains("pem"))
        .collect();
    assert_eq!(
        pem,
        BTreeSet::from(["ca_certificate_pem".to_owned(), "chain_pem".to_owned()])
    );
}

/// Protocol 3 (#144 S2-5c): the encoding of the operations' answers that S2-5c gives a meaning:
/// a backup's length, a second backup's `conflict`, and a volume's key with its count of writes.
/// Added beside the vectors above, which are never edited.
#[test]
fn seam_operations_encode_as_known_answers() {
    use v1::backup_part::Part;
    let length = v1::BackupPart {
        part: Some(Part::Length(300)),
    };
    assert_eq!(length.encode_to_vec(), [0x08, 0xac, 0x02]); // length: 300
    let busy = v1::BackupPart {
        part: Some(Part::Failed(v1::OpFailure {
            kind: Some(v1::op_failure::Kind::Conflict("b".into())),
        })),
    };
    assert_eq!(busy.encode_to_vec(), [0x1a, 3, 0x1a, 1, b'b']); // failed { conflict: "b" }
    let key = v1::VolumeKeyAnswer {
        writes: 2,
        answer: Some(v1::volume_key_answer::Answer::Key(vec![7, 7])),
    };
    assert_eq!(key.encode_to_vec(), [0x08, 2, 0x12, 2, 7, 7]); // writes: 2, key: [7, 7]
}
