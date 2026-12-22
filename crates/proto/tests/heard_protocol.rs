//! The liveness stream's contract (`proto/heard.proto`, #144 S2-8a): its number follows every
//! change of the file, every message of its call has a bound, its call is the pinned one, its
//! encoding is pinned by known answers, and no field of it is a secret.

use std::collections::BTreeSet;
use std::fmt::Write;

use prost::Message;
use sha2::{Digest, Sha256};
use torngat_proto::heard::{self, HEARD_PROTOCOL, v1};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");

fn proto() -> String {
    std::fs::read_to_string(format!("{DIR}/heard.proto")).expect("heard.proto")
}

/// Every change of `heard.proto` raises `HEARD_PROTOCOL`, as the seam's: one number only is ever
/// accepted.
#[test]
fn heard_proto_change_has_a_protocol_number() {
    let hash = Sha256::digest(proto().as_bytes())
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    let list = std::fs::read_to_string(format!("{DIR}/heard.proto.hashes")).unwrap_or_default();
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
            "every line of heard.proto.hashes raises the number: {line}"
        );
        assert!(number > last, "numbers rise line by line: {line}");
        assert!(
            number <= HEARD_PROTOCOL,
            "a number above HEARD_PROTOCOL: {line}"
        );
        last = number;
        listed = number == HEARD_PROTOCOL && line_hash == hash;
    }
    assert!(
        listed,
        "heard.proto changed: raise HEARD_PROTOCOL (crates/proto/src/heard.rs) and append to \
         crates/proto/proto/heard.proto.hashes the line:\n\
         {} {hash} number raised: <why>",
        HEARD_PROTOCOL + 1
    );
}

/// The one service and its one call, both ways: `Listen`, `Says` up and `Hears` down. Nothing
/// else is served on the socket.
#[test]
fn the_liveness_stream_is_one_call() {
    let text = proto();
    let services: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("service "))
        .collect();
    assert_eq!(services, ["Heard {"]);
    let calls: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("rpc "))
        .collect();
    assert_eq!(calls, ["Listen(stream Says) returns (stream Hears);"]);
}

/// A message of the call without a bound would be refused whole: both have one, and the table
/// names nothing else.
#[test]
fn every_liveness_message_has_a_bound() {
    let bounded: BTreeSet<&str> = heard::BOUNDED.iter().copied().collect();
    assert_eq!(bounded, BTreeSet::from(["Says", "Hears"]));
}

/// The encoding of every message, byte by byte: the field numbers, the `oneof`s and their
/// variants are the contract. A vector is never edited or deleted; a new protocol number adds new
/// ones (CLAUDE.md, "Formats").
#[test]
fn liveness_messages_encode_as_known_answers() {
    use v1::hears::Message as Down;
    let opening = v1::Hears {
        message: Some(Down::Opening(v1::Unit {})),
    };
    assert_eq!(opening.encode_to_vec(), [0x0a, 0]); // opening {}
    let opened = v1::Hears {
        message: Some(Down::Opened(v1::Unit {})),
    };
    assert_eq!(opened.encode_to_vec(), [0x1a, 0]); // opened {}
    let nodes = v1::Hears {
        message: Some(Down::Nodes(v1::Nodes {
            sent: 300,
            nodes: vec![v1::Node {
                id: vec![1; 16],
                heard: 2,
            }],
        })),
    };
    assert_eq!(
        nodes.encode_to_vec(),
        [
            0x12, 25, // nodes {
            0x08, 0xac, 0x02, // sent: 300
            0x12, 20, // nodes {
            0x0a, 16, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // id
            0x10, 2 // heard: 2 } }
        ]
    );
    // A quiet batch: `sent` alone.
    let quiet = v1::Hears {
        message: Some(Down::Nodes(v1::Nodes {
            sent: 1,
            nodes: vec![],
        })),
    };
    assert_eq!(quiet.encode_to_vec(), [0x12, 2, 0x08, 1]);
    use v1::says::Message as Up;
    use v1::state::State;
    let state = |s| v1::Says {
        message: Some(Up::State(v1::State { state: Some(s) })),
    };
    assert_eq!(
        state(State::None(v1::Unit {})).encode_to_vec(),
        [0x0a, 2, 0x0a, 0]
    );
    assert_eq!(
        state(State::Placing(v1::Unit {})).encode_to_vec(),
        [0x0a, 2, 0x12, 0]
    );
    let paused = state(State::Paused(v1::Paused {
        reason: "w".into(),
        since_unix_ms: 300,
    }));
    assert_eq!(
        paused.encode_to_vec(),
        [
            0x0a, 8, // state {
            0x1a, 6, // paused {
            0x0a, 1, b'w', // reason
            0x10, 0xac, 0x02 // since_unix_ms: 300 } }
        ]
    );
}

/// No field of the stream is a secret (spec-144-s2-8 S8-N2): it names no key, token, secret,
/// certificate or password; its only field of bytes is a node's id and its only text a pause's
/// reason. A check of the file's text, as `no_seam_field_is_a_cluster_key`: a secret sent under
/// one of these names would pass it, which the protocol number's review is for.
#[test]
fn no_liveness_field_is_a_secret() {
    let code: String = proto()
        .lines()
        .map(|l| l.split("//").next().unwrap_or_default().to_lowercase() + "\n")
        .collect();
    for name in [
        "key",
        "token",
        "secret",
        "private",
        "cert",
        "pem",
        "password",
        "signature",
        "nonce",
        "csr",
        "quote",
    ] {
        assert!(!code.contains(name), "heard.proto names {name}");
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
    assert_eq!(fields("bytes "), BTreeSet::from(["id".to_owned()]));
    assert_eq!(fields("string "), BTreeSet::from(["reason".to_owned()]));
}
