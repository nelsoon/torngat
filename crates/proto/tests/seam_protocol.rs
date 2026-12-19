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
/// eight of member records, administrator keys and the level hold come with S2-5d.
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
        "LeadToken",
        "Barrier",
        "TransactIn",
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

/// The encoding of two messages, byte by byte: the field numbers and the `oneof`s are the
/// contract. Never edited: a change is a new protocol number with answers of its own.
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
}
