//! The local channel's contract (`proto/console.proto`, #571 AS-4): its number follows every change
//! of the file, every message of its calls has a bound, its calls are the pinned ones, its encoding
//! is pinned by known answers, and no field of it is a secret.

use std::collections::BTreeSet;
use std::fmt::Write;

use prost::Message;
use sha2::{Digest, Sha256};
use torngat_proto::console::{self, CONSOLE_PROTOCOL, v1};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");

fn proto() -> String {
    std::fs::read_to_string(format!("{DIR}/console.proto")).expect("console.proto")
}

/// Every change of `console.proto` raises `CONSOLE_PROTOCOL`, as the seam's: one number only is ever
/// accepted.
#[test]
fn console_proto_change_has_a_protocol_number() {
    let hash = Sha256::digest(proto().as_bytes())
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    let list = std::fs::read_to_string(format!("{DIR}/console.proto.hashes")).unwrap_or_default();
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
            "every line of console.proto.hashes raises the number: {line}"
        );
        assert!(number > last, "numbers rise line by line: {line}");
        assert!(
            number <= CONSOLE_PROTOCOL,
            "a number above CONSOLE_PROTOCOL: {line}"
        );
        last = number;
        listed = number == CONSOLE_PROTOCOL && line_hash == hash;
    }
    assert!(
        listed,
        "console.proto changed: raise CONSOLE_PROTOCOL (crates/proto/src/console.rs) and append to \
         crates/proto/proto/console.proto.hashes the line:\n\
         {} {hash} number raised: <why>",
        CONSOLE_PROTOCOL + 1
    );
}

/// The three services and their four calls: nothing else is served on the sockets.
#[test]
fn the_channel_is_four_calls() {
    let text = proto();
    let lines = |of: &str| -> Vec<String> {
        text.lines()
            .filter_map(|l| l.trim().strip_prefix(of))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(lines("service "), ["Consoles {", "Nodes {", "Uploads {"]);
    assert_eq!(
        lines("rpc "),
        [
            "Output(OutputRequest) returns (stream OutputPart);",
            "Session(stream Typed) returns (stream Shown);",
            "InstancesOn(InstancesOnRequest) returns (stream InstancesOnPart);",
            "Finished(FinishedRequest) returns (stream FinishedPart);",
        ]
    );
}

/// A message of a call without a bound would be refused whole: each has one, and the table names
/// nothing else. (What a full message weighs against its bound: `a_full_piece_fits_its_bound`.)
#[test]
fn every_console_message_has_a_bound() {
    let mut messages = BTreeSet::new();
    for l in proto().lines() {
        if let Some(call) = l.trim().strip_prefix("rpc ") {
            for part in call.split('(').skip(1) {
                let name = part.split(')').next().unwrap_or_default();
                messages.insert(name.trim_start_matches("stream ").to_owned());
            }
        }
    }
    let bounded: BTreeSet<String> = console::BOUNDED.iter().map(|b| (*b).to_owned()).collect();
    assert_eq!(bounded, messages);
}

/// The encoding of every message, byte by byte: the field numbers, the `oneof`s and their
/// variants are the contract. A vector is never edited or deleted; a new protocol number adds new
/// ones (CLAUDE.md, "Formats").
#[test]
fn channel_messages_encode_as_known_answers() {
    let instance = v1::Instance {
        org: "o".into(),
        project: "p".into(),
        name: "i".into(),
        uid: None,
    };
    let named = [0x0a, 1, b'o', 0x12, 1, b'p', 0x1a, 1, b'i'];
    let known = v1::Instance {
        uid: Some(vec![1; 16]),
        ..instance.clone()
    };
    let want = [&named[..], &[0x22, 16], &[1; 16]].concat();
    assert_eq!(known.encode_to_vec(), want);
    let output = v1::OutputRequest {
        instance: Some(instance.clone()),
        max_bytes: 300,
    };
    let want = [&[0x0a, 9][..], &named, &[0x10, 0xac, 0x02]].concat();
    assert_eq!(output.encode_to_vec(), want);

    use v1::output_part::Part;
    let part = |p| v1::OutputPart { part: Some(p) }.encode_to_vec();
    assert_eq!(part(Part::Size(300)), [0x08, 0xac, 0x02]);
    assert_eq!(part(Part::Refused(v1::Refusal::Busy as i32)), [0x10, 2]);
    assert_eq!(part(Part::Data(vec![7])), [0x1a, 1, 7]);

    use v1::typed::Message as Up;
    let up = |m| v1::Typed { message: Some(m) }.encode_to_vec();
    let open = v1::Open {
        instance: Some(instance),
        may_type: true,
    };
    let want = [&[0x0a, 13, 0x0a, 9][..], &named, &[0x10, 1]].concat();
    assert_eq!(up(Up::Open(open)), want);
    assert_eq!(up(Up::Data(vec![7])), [0x12, 1, 7]);

    use v1::shown::Message as Down;
    let down = |m| v1::Shown { message: Some(m) }.encode_to_vec();
    assert_eq!(down(Down::Opened(v1::Unit {})), [0x0a, 0]);
    assert_eq!(down(Down::Refused(v1::Refusal::Taken as i32)), [0x10, 3]);
    assert_eq!(down(Down::Data(vec![7])), [0x1a, 1, 7]);

    let finished = v1::FinishedRequest {
        image: vec![1; 16],
        offset: 300,
    };
    let want = [&[0x0a, 16][..], &[1; 16], &[0x10, 0xac, 0x02]].concat();
    assert_eq!(finished.encode_to_vec(), want);
    use v1::finished_part::Part as File;
    let file = |p| v1::FinishedPart { part: Some(p) }.encode_to_vec();
    assert_eq!(
        file(File::Opening(v1::Opening { size: 300 })),
        [0x0a, 3, 0x08, 0xac, 0x02]
    );
    assert_eq!(file(File::Data(vec![7])), [0x12, 1, 7]);

    // Protocol 2.
    let nodes = v1::InstancesOnRequest {
        nodes: vec!["a".into(), "b".into()],
    };
    assert_eq!(nodes.encode_to_vec(), [0x0a, 1, b'a', 0x0a, 1, b'b']);
    use v1::instances_on_part::Part as On;
    let on = |p| v1::InstancesOnPart { part: Some(p) }.encode_to_vec();
    assert_eq!(on(On::Total(300)), [0x08, 0xac, 0x02]);
    assert_eq!(on(On::Unknown(v1::Unit {})), [0x12, 0]);
    let placed = v1::Placed {
        node: "a".into(),
        instances: vec![v1::PlacedInstance {
            key: "k".into(),
            has_disks: true,
        }],
    };
    let want = [0x1a, 10, 0x0a, 1, b'a', 0x12, 5, 0x0a, 1, b'k', 0x10, 1];
    assert_eq!(on(On::Placed(placed)), want);

    use v1::Refusal as R;
    let refusals = [
        R::Unspecified,
        R::Unreachable,
        R::Busy,
        R::Taken,
        R::Full,
        R::NoConsole,
        R::NotFound,
        R::NotPlaced,
        R::NoNode,
        R::Failed,
    ];
    for (n, r) in (0..).zip(refusals) {
        assert_eq!(r as i32, n);
    }
}

/// No field of the channel is a secret of the platform's: its only bytes are ids and content,
/// its only text the names of an instance or a node and the store key of an instance's record. (A
/// console's content may hold what a person typed: it is never shown,
/// `channel_messages_never_show_content_or_names`.)
#[test]
fn no_channel_field_is_a_secret() {
    let text = proto();
    let fields = |of: &str| -> BTreeSet<String> {
        text.lines()
            .map(|l| l.trim().trim_start_matches("optional "))
            .map(|l| l.trim_start_matches("repeated "))
            .filter_map(|l| l.strip_prefix(of))
            .filter_map(|l| l.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    };
    let named = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
    assert_eq!(fields("bytes "), named(&["data", "image", "uid"]));
    let text = ["key", "name", "node", "nodes", "org", "project"];
    assert_eq!(fields("string "), named(&text));
}
