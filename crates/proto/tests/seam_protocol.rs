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
/// one, and the table names nothing else. The services asked the other way (protocol 6) among
/// them.
#[test]
fn every_seam_message_has_a_bound() {
    let used: BTreeSet<String> = ["Store", "Operations", "Relay", "Serving", "Scheduling"]
        .iter()
        .flat_map(|s| calls(s))
        .flat_map(|(_, req, answer)| [req, answer])
        .collect();
    let bounded: BTreeSet<String> = seam::BOUNDED.iter().map(|s| s.to_string()).collect();
    assert_eq!(used, bounded);
}

/// The seam's calls are exactly these (spec test 4, H12). None changes Raft's voters, moves the
/// lead or takes a snapshot. The operations come in the controller program's own names, the eight
/// of member records, administrator keys and the level hold among them since S2-5d; the
/// scheduling caller's four on `Store` (its lead, a barrier, a write pinned to the lead, and
/// whether a volume's key was destroyed) since protocol 5 (S2-5d-3): `LeadToken` reads which
/// lead this replica holds, it moves nothing. The six `Members.*` write member records, not
/// Raft's voters (the reconciler changes those, under its own rule): they and
/// `Member.FirstCertificates` are let through the word `member` by name, and every other name
/// holding it is refused (owner's decision Q449 a on #144). Since protocol 6 (S2-6b) the two
/// services the controller program asks of the serving program, each of one call: the boot
/// attestation's relay (`Node.ProveBoot`) and the serving program's state. Since protocol 16 (#571) the
/// scheduling program's state likewise, and `Scheduler.State`, which gives it to the API.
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
        "ReadSet",
        "LeadToken",
        "Barrier",
        "TransactIn",
        "VolumeKeyDestroyed",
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
        "Members.Create",
        "Members.MarkRemoving",
        "Members.Renew",
        "Members.SetAddress",
        "Members.MakeController",
        "Members.EndWait",
        "AdminKeys.Replace",
        "Level.Hold",
        "Project.End",
        "Uid.New",
        "Scheduler.State",
        "Provider.SealSecret",
        "Provider.OpenSecret",
        "Quota.Use",
    ];
    /// The calls let through the word `member`, by name: none changes Raft's voters.
    const MEMBER_RECORDS: &[&str] = &[
        "memberfirstcertificates",
        "memberscreate",
        "membersmarkremoving",
        "membersrenew",
        "memberssetaddress",
        "membersmakecontroller",
        "membersendwait",
    ];
    let names = |s| calls(s).into_iter().map(|(n, _, _)| n).collect::<Vec<_>>();
    assert_eq!(names("Store"), STORE);
    let ops: Vec<String> = OPERATIONS.iter().map(|o| o.replace('.', "")).collect();
    assert_eq!(names("Operations"), ops);
    assert_eq!(names("Relay"), ["ProveBoot"]);
    assert_eq!(names("Serving"), ["State"]);
    assert_eq!(names("Scheduling"), ["State"]);
    let text = proto();
    let services: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("service "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    assert_eq!(
        services,
        ["Store", "Operations", "Relay", "Serving", "Scheduling"]
    );
    let all: Vec<String> = ["Store", "Operations", "Relay", "Serving", "Scheduling"]
        .into_iter()
        .flat_map(names)
        .collect();
    for n in &all {
        let n = n.to_lowercase();
        for word in [
            "voter", "learner", "member", "transfer", "snapshot", "elect",
        ] {
            assert!(
                !n.contains(word) || (word == "member" && MEMBER_RECORDS.contains(&n.as_str())),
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
    let paused = v1::SchedulerStateAnswer {
        answer: Some(v1::scheduler_state_answer::Answer::State(
            v1::SchedulerState {
                state: Some(v1::scheduler_state::State::Paused(v1::SchedulerPaused {
                    reason: "ab".into(),
                    since_unix_ms: 300,
                })),
            },
        )),
    };
    assert_eq!(
        paused.encode_to_vec(),
        // state { paused { reason: "ab", since_unix_ms: 300 } }
        [0x0a, 9, 0x1a, 7, 0x0a, 2, b'a', b'b', 0x10, 0xac, 0x02]
    );
    // The scheduler's state as the scheduling program says it: the bytes the liveness stream carried
    // in its `Says.state` until its protocol 2.
    use v1::scheduler_state::State;
    let state = |s| v1::SchedulerState { state: Some(s) };
    let none = state(State::None(v1::Unit {}));
    assert_eq!(none.encode_to_vec(), [0x0a, 0]);
    let placing = state(State::Placing(v1::Unit {}));
    assert_eq!(placing.encode_to_vec(), [0x12, 0]);
    let paused = state(State::Paused(v1::SchedulerPaused {
        reason: "w".into(),
        since_unix_ms: 300,
    }));
    assert_eq!(
        paused.encode_to_vec(),
        [
            0x1a, 6, // paused {
            0x0a, 1, b'w', // reason
            0x10, 0xac, 0x02 // since_unix_ms: 300 }
        ]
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
        // Store: the cluster's uid, stored values, a volume's uid; since protocol 5 a scheduling
        // run's id and the volume a question names.
        "cluster",
        "value",
        "put",
        "uid",
        "run",
        "volume",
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
        // The client secret of an organization's identity provider (Q829 a).
        "client_secret",
        // Fingerprints of administrator keys: public.
        "by_sha256",
        "sha256",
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

/// Protocol 8 (#557 R3-8g3): an end of a wait that names a person, and its mark. Added beside the
/// vectors below, which are never edited.
#[test]
fn seam_people_as_authors_encode_as_known_answers() {
    let by = || {
        Some(v1::PersonAuthor {
            label: "u".into(),
            uid: vec![7],
        })
    };
    let end = v1::MemberEndWaitRequest {
        by_person: by(),
        ..Default::default()
    };
    // by_person { label: "u", uid: [7] }
    assert_eq!(end.encode_to_vec(), [0x3a, 6, 0x0a, 1, b'u', 0x12, 1, 7]);
    let mark = v1::ClearedMark {
        by_person: by(),
        ..Default::default()
    };
    assert_eq!(mark.encode_to_vec(), [0x22, 6, 0x0a, 1, b'u', 0x12, 1, 7]);
}

/// Protocol 4 (#144 S2-5d): the encoding of the eight operations of S2-3c on the wire and of what
/// `Describe` adds: an end of a wait with every field, a member record, a list of two
/// administrator keys, a stored level, and a description that says it signs. Added beside the
/// vectors above, which are never edited.
#[test]
fn seam_member_operations_encode_as_known_answers() {
    let end = v1::MemberEndWaitRequest {
        node: "n".into(),
        id: 2,
        how: v1::EndedHow::Forced.into(),
        kind: Some(v1::MemberKind::NonVoting.into()),
        by_sha256: Some(vec![9]),
        drop_report_time: true,
        ..Default::default()
    };
    assert_eq!(
        end.encode_to_vec(),
        [
            0x0a, 1, b'n', // node
            0x10, 2, // id
            0x18, 4, // how: FORCED
            0x20, 2, // kind: NON_VOTING
            0x2a, 1, 9, // by_sha256
            0x30, 1 // drop_report_time
        ]
    );
    let record = v1::MemberRecordAnswer {
        answer: Some(v1::member_record_answer::Answer::Record(v1::MemberRecord {
            node: "n".into(),
            kind: v1::MemberKind::Controller.into(),
            state: v1::MemberState::Learner.into(),
            address: Some("a".into()),
            spki_sha256: "s".into(),
            since: Some(v1::Time {
                unix_seconds: 1,
                nanos: 0,
            }),
            keys_sent: None,
        })),
    };
    assert_eq!(
        record.encode_to_vec(),
        [
            0x0a, 17, // record
            0x0a, 1, b'n', // node
            0x10, 1, // kind: CONTROLLER
            0x18, 2, // state: LEARNER
            0x22, 1, b'a', // address
            0x2a, 1, b's', // spki_sha256
            0x32, 2, 0x08, 1 // since { unix_seconds: 1 }
        ]
    );
    let keys = v1::AdminKeysReplaceRequest {
        keys: vec![
            v1::AdminKey {
                name: "a".into(),
                sha256: vec![1],
            },
            v1::AdminKey {
                name: "b".into(),
                sha256: vec![2],
            },
        ],
        revision: 3,
    };
    assert_eq!(
        keys.encode_to_vec(),
        [
            0x0a, 6, 0x0a, 1, b'a', 0x12, 1, 1, // keys[0]
            0x0a, 6, 0x0a, 1, b'b', 0x12, 1, 2, // keys[1]
            0x10, 3 // revision
        ]
    );
    let level = v1::LevelAnswer {
        answer: Some(v1::level_answer::Answer::Stored(v1::LevelStored {
            year: 2026,
            release: 1,
            hold: true,
        })),
    };
    assert_eq!(
        level.encode_to_vec(),
        // stored { year: 2026, release: 1, hold: true }
        [0x0a, 7, 0x08, 0xea, 0x0f, 0x10, 1, 0x18, 1]
    );
    let described = v1::Description {
        signs: true,
        ..Default::default()
    };
    assert_eq!(described.encode_to_vec(), [0x30, 1]); // signs: true
}

/// Protocol 5 (#144 S2-5d-3): the encoding of the scheduling caller's calls and of the caller
/// `Describe` names: a lead, a pinned write's lead and fence, a barrier's index, the question's
/// one bit, and a description of the scheduling caller's socket. Added beside the vectors above,
/// which are never edited.
#[test]
fn seam_scheduling_calls_encode_as_known_answers() {
    let lead = v1::LeadAnswer {
        answer: Some(v1::lead_answer::Answer::Lead(v1::Lead { term: 3, node: 2 })),
    };
    assert_eq!(lead.encode_to_vec(), [0x0a, 4, 0x08, 3, 0x10, 2]); // lead { term: 3, node: 2 }
    let pinned = v1::TransactInRequest {
        lead: Some(v1::Lead { term: 3, node: 2 }),
        fence: Some(v1::Fence {
            run: vec![9; 16],
            view: 300,
        }),
        transaction: Some(v1::Transaction {
            version: 1,
            conditions: vec![],
            operations: vec![],
        }),
    };
    assert_eq!(
        pinned.encode_to_vec(),
        [
            0x0a, 4, 0x08, 3, 0x10, 2, // lead { term: 3, node: 2 }
            0x12, 21, 0x0a, 16, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, // fence { run
            0x10, 0xac, 0x02, // view: 300 }
            0x1a, 2, 0x08, 1 // transaction { version: 1 }
        ]
    );
    let barrier = v1::BarrierAnswer {
        answer: Some(v1::barrier_answer::Answer::Index(7)),
    };
    assert_eq!(barrier.encode_to_vec(), [0x08, 7]); // index: 7
    // The question's answer: one bit, `false` sent as itself.
    let kept = v1::VolumeKeyDestroyedAnswer {
        answer: Some(v1::volume_key_destroyed_answer::Answer::Destroyed(false)),
    };
    assert_eq!(kept.encode_to_vec(), [0x08, 0]); // destroyed: false
    let asked = v1::DescribeRequest {
        caller: v1::Caller::Scheduling.into(),
    };
    assert_eq!(asked.encode_to_vec(), [0x08, 2]); // caller: SCHEDULING
    let described = v1::Description {
        caller: v1::Caller::Serving.into(),
        ..Default::default()
    };
    assert_eq!(described.encode_to_vec(), [0x38, 1]); // caller: SERVING
}

/// Protocol 10 (#571): the encoding of the two callers for the API and of the operators' server role.
/// Added beside the vectors above, which are never edited.
#[test]
fn seam_api_callers_and_role_encode_as_known_answers() {
    for (caller, number) in [(v1::Caller::Tenant, 3), (v1::Caller::Platform, 4)] {
        let asked = v1::DescribeRequest {
            caller: caller.into(),
        };
        assert_eq!(asked.encode_to_vec(), [0x08, number]);
    }
    let certificate = v1::ServerCertificateRequest {
        role: v1::ServerRole::Platform.into(),
        ..Default::default()
    };
    assert_eq!(certificate.encode_to_vec(), [0x08, 3]);
}

/// Protocol 15 (#571): the encoding of a uid for what the customers' API makes, and of the failure of a
/// create that says another. Added beside the vectors above, which are never edited.
#[test]
fn seam_uids_encode_as_known_answers() {
    use v1::uid_new_answer::Answer;
    let given = v1::UidNewAnswer {
        answer: Some(Answer::Uid(vec![1, 2, 3])),
    };
    assert_eq!(given.encode_to_vec(), [0x0a, 3, 1, 2, 3]); // uid
    let not_issued = v1::StoreFailure {
        kind: Some(v1::store_failure::Kind::UidNotIssued(v1::Unit {})),
    };
    assert_eq!(not_issued.encode_to_vec(), [0x72, 0]); // uid_not_issued: Unit
    let failed = v1::UidNewAnswer {
        answer: Some(Answer::Failed(not_issued)),
    };
    assert_eq!(failed.encode_to_vec(), [0x12, 2, 0x72, 0]); // failed { uid_not_issued }
}

/// Protocol 20 (#145): the encoding of what an organization or a project holds. Added beside the
/// vectors above, which are never edited.
#[test]
fn seam_quota_use_encodes_as_known_answers() {
    use v1::quota_use_answer::Answer;
    let asked = v1::QuotaUseRequest {
        scope: Some(v1::Scope {
            kind: Some(v1::scope::Kind::Organization("o".into())),
        }),
        ask: v1::QuotaAsk::Recount.into(),
    };
    // scope { organization: "o" }, ask
    assert_eq!(asked.encode_to_vec(), [0x0a, 3, 0x12, 1, b'o', 0x10, 3]);
    let asks = [v1::QuotaAsk::Wait, v1::QuotaAsk::AtOnce];
    assert_eq!(asks.map(i32::from), [1, 2]);
    let used = v1::QuotaUse {
        instances: 1,
        vcpus: 2,
        memory_mib: 300,
        volumes: 4,
        storage_gib: 5,
        images: 6,
        networks: 7,
        projects: 8,
        unreadable: 9,
        // Since protocol 22: `seam_quota_limits_encode_as_known_answers`.
        limits: Vec::new(),
        in_force: Vec::new(),
    };
    let mut want = vec![0x0a, 19]; // use
    want.extend([8, 1, 0x10, 2, 0x18, 0xac, 0x02, 0x20, 4, 0x28, 5]);
    want.extend([0x30, 6, 0x38, 7, 0x40, 8, 0x48, 9]);
    let answer = v1::QuotaUseAnswer {
        answer: Some(Answer::Use(used)),
    };
    assert_eq!(answer.encode_to_vec(), want);
}

/// Protocol 22 (#145): the encoding of the limits in the answer of `Quota.Use`. Added beside the vectors
/// above, which are never edited.
#[test]
fn seam_quota_limits_encode_as_known_answers() {
    use v1::quota_limit::Limit;
    let limit = |name: &str, limit| v1::QuotaLimit {
        name: name.into(),
        limit: Some(limit),
    };
    let quota = v1::QuotaUse {
        limits: vec![limit("a", Limit::At(300))],
        in_force: vec![limit("b", Limit::Unlimited(v1::Unit {}))],
        ..Default::default()
    };
    // limits { name, at }, in_force { name, unlimited }
    let mut want = vec![0x52, 6, 0x0a, 1, b'a', 0x10, 0xac, 0x02];
    want.extend([0x5a, 5, 0x0a, 1, b'b', 0x1a, 0]);
    assert_eq!(quota.encode_to_vec(), want);
    // A limit of nothing is said, and is not one that is left out.
    let none = limit("a", Limit::At(0)).encode_to_vec();
    assert_eq!(none, [0x0a, 1, b'a', 0x10, 0]);
}

/// Protocol 21 (#145): the encoding of the three answers of a quota's check to a write. Added beside the
/// vectors above, which are never edited.
#[test]
fn seam_quota_answers_encode_as_known_answers() {
    use v1::store_failure::Kind;
    let over = v1::QuotaOver {
        name: "n".into(),
        layer: "l".into(),
        limit: 300,
        asked: 2,
        of: "o".into(),
    };
    let bytes = |kind| v1::StoreFailure { kind: Some(kind) }.encode_to_vec();
    let mut want = vec![0x7a, 16, 0x0a, 14]; // quota_exceeded { over { name, layer, limit, asked, of } }
    want.extend([0x0a, 1, b'n', 0x12, 1, b'l', 0x18, 0xac, 0x02, 0x20, 2]);
    want.extend([0x2a, 1, b'o']);
    let exceeded = v1::QuotaExceeded { over: vec![over] };
    assert_eq!(bytes(Kind::QuotaExceeded(exceeded)), want);
    let (unreadable, busy) = (v1::QuotaUnreadable::default(), v1::Unit {});
    assert_eq!(bytes(Kind::QuotaUnreadable(unreadable)), [0x82, 1, 0]);
    assert_eq!(bytes(Kind::QuotaBusy(busy)), [0x8a, 1, 0]);
}

/// Protocol 25 (R4): the epoch of the grant in the request for a volume's key. Added beside the vectors
/// above, which are never edited.
#[test]
fn seam_volume_key_request_encodes_as_a_known_answer() {
    let asked = v1::VolumeKeyRequest {
        node: "n".into(),
        caller: vec![7],
        volume: None,
        epoch: 3,
    };
    // node: "n", caller: [7], epoch: 3
    assert_eq!(asked.encode_to_vec(), [0x0a, 1, b'n', 0x12, 1, 7, 0x20, 3]);
}

/// Protocol 23 (#145): whose limits cannot be read. Added beside the vectors above, which are never edited.
#[test]
fn seam_unreadable_quota_encodes_as_a_known_answer() {
    use v1::store_failure::Kind;
    let kind = Kind::QuotaUnreadable(v1::QuotaUnreadable {
        layer: "l".into(),
        of: "o".into(),
    });
    let want = [0x82, 1, 6, 0x0a, 1, b'l', 0x12, 1, b'o']; // quota_unreadable { layer, of }
    let bytes = v1::StoreFailure { kind: Some(kind) }.encode_to_vec();
    assert_eq!(bytes, want);
}

/// Protocol 19 (#558): the encoding of the two operations on the client secret of an organization's
/// identity provider. Added beside the vectors above, which are never edited.
#[test]
fn seam_provider_secrets_encode_as_known_answers() {
    use v1::provider_open_secret_answer::Answer;
    let provider = || {
        Some(v1::ProviderAt {
            organization: "o".into(),
            provider: "p".into(),
            revision: 300,
        })
    };
    // provider { organization: "o", provider: "p", revision: 300 }
    let named = [0x0a, 9, 0x0a, 1, b'o', 0x12, 1, b'p', 0x18, 0xac, 0x02];
    let seal = v1::ProviderSealSecretRequest {
        provider: provider(),
        client_secret: vec![7, 7],
        by: "b".into(),
        proof: Some(v1::Proof::default()),
    };
    let rest = [0x12, 2, 7, 7, 0x1a, 1, b'b', 0x22, 0]; // client_secret, by, proof {}
    assert_eq!(seal.encode_to_vec(), [&named[..], &rest].concat());
    let open = v1::ProviderOpenSecretRequest {
        provider: provider(),
    };
    assert_eq!(open.encode_to_vec(), named);
    let secret = v1::ProviderOpenSecretAnswer {
        answer: Some(Answer::ClientSecret(vec![7, 7])),
    };
    assert_eq!(secret.encode_to_vec(), [0x0a, 2, 7, 7]);
    let failed = v1::ProviderOpenSecretAnswer {
        answer: Some(Answer::Failed(v1::OpFailure {
            kind: Some(v1::op_failure::Kind::Conflict("b".into())),
        })),
    };
    assert_eq!(failed.encode_to_vec(), [0x12, 3, 0x1a, 1, b'b']); // failed { conflict: "b" }
}

/// Neither message that carries such a secret shows it when it is printed.
#[test]
fn a_provider_s_client_secret_is_in_no_debug_output() {
    let seal = v1::ProviderSealSecretRequest {
        provider: None,
        client_secret: b"wXyZ".to_vec(),
        by: "b".into(),
        proof: None,
    };
    let opened = v1::ProviderOpenSecretAnswer {
        answer: Some(v1::provider_open_secret_answer::Answer::ClientSecret(
            b"wXyZ".to_vec(),
        )),
    };
    for shown in [format!("{seal:?}"), format!("{opened:?}")] {
        assert!(!shown.contains("wXyZ"), "{shown}");
        assert!(!shown.contains("119"), "as a list of bytes: {shown}");
    }
}

/// Protocol 6 (#144 S2-6b): the encoding of what `Describe` adds (the mode, the run, the release),
/// of a relay's request and of its three answers, and of the serving program's state. Added beside
/// the vectors above, which are never edited.
#[test]
fn seam_relay_and_state_encode_as_known_answers() {
    let described = v1::Description {
        mode: v1::Mode::NoServices.into(),
        run: vec![5; 16],
        release: "r".into(),
        ..Default::default()
    };
    assert_eq!(
        described.encode_to_vec(),
        [
            0x40, 2, // mode: NO_SERVICES
            0x4a, 16, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, // run
            0x52, 1, b'r' // release
        ]
    );
    let prove = v1::RelayRequest {
        id: 3,
        request: Some(v1::relay_request::Request::Prove(v1::ProveRequest {
            uid: vec![1; 16],
            nonce: vec![2, 2],
        })),
    };
    assert_eq!(
        prove.encode_to_vec(),
        [
            0x08, 3, // id
            0x12, 22, // prove {
            0x0a, 16, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // uid
            0x12, 2, 2, 2 // nonce }
        ]
    );
    let stream_of = v1::RelayRequest {
        id: 4,
        request: Some(v1::relay_request::Request::StreamOf(v1::StreamOfRequest {
            uid: vec![1; 16],
        })),
    };
    assert_eq!(
        stream_of.encode_to_vec(),
        [
            0x08, 4, // id
            0x1a, 18, 0x0a, 16, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1 // stream_of { uid }
        ]
    );
    let proved = v1::RelayAnswer {
        id: 3,
        answer: Some(v1::relay_answer::Answer::Proved(v1::RelayProved {
            quote: Some(v1::BootQuote {
                quote: vec![9],
                ..Default::default()
            }),
            ak_public: vec![8],
            stream: 300,
        })),
    };
    assert_eq!(
        proved.encode_to_vec(),
        [
            0x08, 3, // id
            0x12, 11, // proved {
            0x0a, 3, 0x0a, 1, 9, // quote { quote }
            0x12, 1, 8, // ak_public
            0x18, 0xac, 0x02 // stream: 300 }
        ]
    );
    // No stream open: `stream` unset, an empty message.
    let none = v1::RelayAnswer {
        id: 4,
        answer: Some(v1::relay_answer::Answer::Stream(v1::RelayStream {
            stream: None,
        })),
    };
    assert_eq!(none.encode_to_vec(), [0x08, 4, 0x1a, 0]); // id, stream {}
    let failed = v1::RelayAnswer {
        id: 5,
        answer: Some(v1::relay_answer::Answer::Failed(
            v1::LinkFailure::NoAnswer.into(),
        )),
    };
    assert_eq!(failed.encode_to_vec(), [0x08, 5, 0x20, 3]); // id, failed: NO_ANSWER
    let serving = v1::ServingState { serving: true };
    assert_eq!(serving.encode_to_vec(), [0x08, 1]); // serving: true
}

/// Protocol 7 (#556 R3-5b): the encoding of a read of a set, of its answer with a key found, one
/// absent and a prefix's rows, and of the failure that names the bound passed. Added beside the
/// vectors above, which are never edited.
#[test]
fn seam_read_set_encodes_as_known_answers() {
    let asked = v1::ReadSetRequest {
        keys: vec!["a".into(), "b".into()],
        prefixes: vec!["p".into()],
        within_ms: 300,
    };
    assert_eq!(
        asked.encode_to_vec(),
        [
            0x0a, 1, b'a', 0x0a, 1, b'b', // keys
            0x12, 1, b'p', // prefixes
            0x18, 0xac, 0x02 // within_ms: 300
        ]
    );
    let versioned = || v1::Versioned {
        revision: 3,
        value: vec![9],
    };
    let state = |state| v1::KeyState { state: Some(state) };
    let read = v1::ReadSetAnswer {
        answer: Some(v1::read_set_answer::Answer::Read(v1::SetRead {
            index: 7,
            keys: vec![
                state(v1::key_state::State::Found(versioned())),
                state(v1::key_state::State::Absent(v1::Unit {})),
            ],
            prefixes: vec![
                v1::PrefixRows {
                    rows: vec![v1::Row {
                        key: "p".into(),
                        value: Some(versioned()),
                    }],
                },
                v1::PrefixRows { rows: vec![] },
            ],
        })),
    };
    assert_eq!(
        read.encode_to_vec(),
        [
            0x0a, 31, // read {
            0x08, 7, // index: 7
            0x12, 7, 0x0a, 5, 0x08, 3, 0x12, 1, 9, // keys[0] { found { revision: 3, value } }
            0x12, 2, 0x12, 0, // keys[1] { absent {} }
            0x1a, 12, 0x0a, 10, 0x0a, 1, b'p', // prefixes[0] { rows[0] { key
            0x12, 5, 0x08, 3, 0x12, 1, 9, // value { revision: 3, value } } }
            0x1a, 0 // prefixes[1] {} }
        ]
    );
    let failed = v1::ReadSetAnswer {
        answer: Some(v1::read_set_answer::Answer::Failed(v1::StoreFailure {
            kind: Some(v1::store_failure::Kind::SetTooLarge(
                v1::SetBound::Rows.into(),
            )),
        })),
    };
    assert_eq!(failed.encode_to_vec(), [0x12, 2, 0x68, 3]); // failed { set_too_large: ROWS }
}

/// Protocol 9 (#555 R3-3c): the encoding of `Project.End`'s request. Added beside the vectors
/// above, which are never edited.
#[test]
fn seam_project_end_encodes_as_known_answers() {
    let end = v1::ProjectEndRequest {
        scope: Some(v1::Scope {
            kind: Some(v1::scope::Kind::Project(v1::OrgProject {
                org: "o".into(),
                project: "p".into(),
            })),
        }),
        uid: vec![7; 16],
        marked: 300,
    };
    let mut want = vec![0x0a, 8, 0x1a, 6, 0x0a, 1, b'o', 0x12, 1, b'p']; // scope { project }
    want.extend([0x12, 16]); // uid
    want.extend([7; 16]);
    want.extend([0x18, 0xac, 0x02]); // marked: 300
    assert_eq!(end.encode_to_vec(), want);
}

/// Protocol 10 (#571): the encoding of the peer address `Describe` gives. Added beside the vectors
/// above, which are never edited.
#[test]
fn seam_peer_address_encodes_as_known_answers() {
    let described = v1::Description {
        peer_address: Some("a:1".into()),
        ..Default::default()
    };
    assert_eq!(described.encode_to_vec(), [0x5a, 3, b'a', b':', b'1']);
}

/// #556 R3-5e: the encoding of what a request was decided from, in the two operations
/// that take it, and of the failure that says it changed. Added beside the vectors above, which are
/// never edited.
#[test]
fn seam_proof_encodes_as_known_answers() {
    use v1::condition::Kind;
    let condition = |key: &str, kind| v1::Condition {
        key: key.into(),
        kind: Some(kind),
    };
    let proof = v1::Proof {
        conditions: vec![
            condition("a", Kind::Revision(300)),
            condition("b", Kind::Absent(v1::Unit {})),
        ],
    };
    let bytes = [
        0x0a, 6, 0x0a, 1, b'a', 0x20, 0xac, 0x02, // conditions[0] { key, revision: 300 }
        0x0a, 5, 0x0a, 1, b'b', 0x1a, 0, // conditions[1] { key, absent {} }
    ];
    assert_eq!(proof.encode_to_vec(), bytes);
    let hold = v1::LevelHoldRequest {
        hold: true,
        proof: Some(proof.clone()),
    };
    let mut want = vec![0x08, 1, 0x12, 15]; // hold, proof
    want.extend(bytes);
    assert_eq!(hold.encode_to_vec(), want);
    let token = v1::RenewalTokenRequest {
        node: "n".into(),
        proof: Some(proof),
        ..Default::default()
    };
    let mut want = vec![0x0a, 1, b'n', 0x2a, 15]; // node, proof
    want.extend(bytes);
    assert_eq!(token.encode_to_vec(), want);
    let moved = v1::OpFailure {
        kind: Some(v1::op_failure::Kind::ProofMoved(v1::Unit {})),
    };
    assert_eq!(moved.encode_to_vec(), [0x7a, 0]);
}

/// #556 R3-5e: the encoding of what a request was decided from in `Members.Renew` and
/// `Members.EndWait`. Added beside the vectors above, which are never edited.
#[test]
fn seam_member_proof_encodes_as_known_answers() {
    let proof = || {
        Some(v1::Proof {
            conditions: vec![v1::Condition {
                key: "a".into(),
                kind: Some(v1::condition::Kind::Absent(v1::Unit {})),
            }],
        })
    };
    let bytes = [0x0a, 5, 0x0a, 1, b'a', 0x1a, 0]; // conditions[0] { key, absent {} }
    let renew = v1::MemberRenewRequest {
        node: "n".into(),
        proof: proof(),
    };
    let mut want = vec![0x0a, 1, b'n', 0x12, 7]; // node, proof
    want.extend(bytes);
    assert_eq!(renew.encode_to_vec(), want);
    let end = v1::MemberEndWaitRequest {
        id: 2,
        proof: proof(),
        ..Default::default()
    };
    let mut want = vec![0x10, 2, 0x42, 7]; // id, proof
    want.extend(bytes);
    assert_eq!(end.encode_to_vec(), want);
}

/// #556 R3-5e: the encoding of what a request was decided from in the four operations
/// that make a member record follow its node. Added beside the vectors above, which are never edited.
#[test]
fn seam_member_follow_proof_encodes_as_known_answers() {
    let proof = || {
        Some(v1::Proof {
            conditions: vec![v1::Condition {
                key: "a".into(),
                kind: Some(v1::condition::Kind::Absent(v1::Unit {})),
            }],
        })
    };
    let with = |fields: &[u8], tag: u8| {
        let mut want = fields.to_vec();
        want.extend([tag, 7, 0x0a, 5, 0x0a, 1, b'a', 0x1a, 0]); // proof { conditions[0] }
        want
    };
    let create = v1::MemberCreateRequest {
        node: "n".into(),
        kind: 2,
        proof: proof(),
    };
    assert_eq!(
        create.encode_to_vec(),
        with(&[0x0a, 1, b'n', 0x10, 2], 0x1a)
    );
    let mark = v1::MemberKindRequest {
        id: 5,
        kind: 2,
        proof: proof(),
    };
    assert_eq!(mark.encode_to_vec(), with(&[8, 5, 0x10, 2], 0x1a));
    let address = v1::MemberAddressRequest {
        id: 5,
        address: "x".into(),
        proof: proof(),
    };
    assert_eq!(address.encode_to_vec(), with(&[8, 5, 0x12, 1, b'x'], 0x1a));
    let make = v1::MemberRequest {
        id: 5,
        proof: proof(),
    };
    assert_eq!(make.encode_to_vec(), with(&[8, 5], 0x12));
}

/// The two messages whose decoding is written by hand, to bound their lists, take what a generated one
/// takes: a field that they do not know is read over, and a message that comes twice, as the two parts
/// of one field, is merged: its lists add up, to one entry past the bound and no more.
#[test]
fn a_bounded_message_skips_an_unknown_field_and_adds_up() {
    let condition = || v1::Condition::default();
    let txn = v1::Transaction {
        version: 1,
        conditions: vec![condition(); 2],
        operations: vec![v1::Operation::default(); 10],
    };
    let proof = v1::Proof {
        conditions: vec![condition(); 10],
    };
    // Field 15: a number, then three bytes.
    let unknown = [0x78, 0x01, 0x7a, 0x03, 1, 2, 3];
    let around = |known: Vec<u8>| [&unknown[..], &known, &unknown].concat();
    let (t, p) = (txn.encode_to_vec(), proof.encode_to_vec());
    assert_eq!(v1::Transaction::decode(&around(t.clone())[..]), Ok(txn));
    assert_eq!(v1::Proof::decode(&around(p.clone())[..]), Ok(proof));

    let twice = v1::Transaction::decode(&t.repeat(2)[..]).unwrap();
    assert_eq!((twice.version, twice.conditions.len()), (1, 4));
    assert_eq!(twice.operations.len(), seam::MAX_ENTRIES + 1);
    let twice = v1::Proof::decode(&p.repeat(2)[..]).unwrap();
    assert_eq!(twice.conditions.len(), seam::MAX_ENTRIES + 1);
}
