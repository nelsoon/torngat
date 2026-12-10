//! A change of `control.proto` needs a decision on `CONTROL_PROTOCOL` (docs/TESTING.md): raise the
//! number, or record a line in `control.proto.hashes` saying why a peer of the number skips it.

use sha2::{Digest, Sha256};
use std::fmt::Write;

#[test]
fn control_proto_change_has_a_protocol_number_decision() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");
    let proto = std::fs::read(format!("{dir}/control.proto")).expect("control.proto");
    let hash = Sha256::digest(&proto)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    let list = std::fs::read_to_string(format!("{dir}/control.proto.hashes")).expect("hashes");
    let current = torngat_proto::CONTROL_PROTOCOL;

    let mut listed = false;
    for line in list
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let mut f = line.splitn(3, ' ');
        let number: u32 = f
            .next()
            .and_then(|n| n.parse().ok())
            .expect("line: <number> <hash> <reason>");
        let line_hash = f.next().expect("line: <number> <hash> <reason>");
        assert!(
            f.next().is_some_and(|r| !r.trim().is_empty()),
            "line without a reason: {line}"
        );
        assert!(
            number <= current,
            "control.proto.hashes names number {number}, above CONTROL_PROTOCOL ({current}): \
             raise CONTROL_PROTOCOL or remove the line"
        );
        listed |= number == current && line_hash == hash;
    }
    assert!(
        listed,
        "control.proto changed. Decide on CONTROL_PROTOCOL (docs/TESTING.md, header of control.proto): \
         raise it if a peer of {current} could misread or not do without the change, or keep it if \
         that peer skips it safely. Then append to crates/proto/proto/control.proto.hashes the line:\n\
         {current} {hash} <number raised: why | same number: why a peer of {current} skips it safely>"
    );
}
