//! The eight operations of S2-3c on the wire (#144 S2-5d): the six on member records,
//! `AdminKeys.Replace` and `Level.Hold`, their arguments and answers to and from their messages of
//! `seam.proto`, by the rules of [`super`]. Each type is built through its own checks: a name
//! through `Name::new`, an address that parses, a level through `Level::new`, a list of keys
//! through `AdminKeys::new`, a fingerprint of exactly 32 bytes, an enum value this version knows,
//! a time set and in range, and a mark's `by` only on an end that is an administrator's (the rule
//! of `torngat_members::cleared::Mark`). What does not convert is refused, never cut down. No
//! request carries a time: the controller program stamps the records and marks it writes.

use std::net::SocketAddr;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::cleared::{How, Mark};
use torngat_members::level::{Level, Stored};
use torngat_members::{Author, Record};
use torngat_pki::admin::AdminFingerprint;
use torngat_proto::seam::v1;
use torngat_store::NodeId;
use uuid::Uuid;

use super::operations::answer;
use super::{Wire, WireError, refused, required, unknown};
use crate::{AdminKey, AdminKeys, EndWait, OpError, Proof};

/// A key's fingerprint: exactly 32 bytes, or refused.
impl Wire for AdminFingerprint {
    type Message = Vec<u8>;
    fn to_wire(self) -> Vec<u8> {
        self.0.to_vec()
    }
    fn from_wire(bytes: Vec<u8>) -> Result<Self, WireError> {
        <[u8; 32]>::try_from(bytes)
            .map(AdminFingerprint)
            .map_err(|_| refused("a key's fingerprint that is not 32 bytes"))
    }
}

/// Who asked an end, as its two fields.
fn by_to_wire(by: Option<Author>) -> (Option<Vec<u8>>, Option<v1::PersonAuthor>) {
    match by {
        None => (None, None),
        Some(Author::Key(key)) => (Some(key.to_wire()), None),
        Some(Author::Person(person)) => {
            let person = v1::PersonAuthor {
                label: person.label().to_owned(),
                uid: person.provider_uid().as_bytes().to_vec(),
            };
            (None, Some(person))
        }
    }
}

/// A key's fingerprint or a person of the stored form, never both.
fn by_from_wire(
    key: Option<Vec<u8>>,
    person: Option<v1::PersonAuthor>,
) -> Result<Option<Author>, WireError> {
    let malformed = || refused("an author that is not of the form");
    match (key, person) {
        (Some(_), Some(_)) => Err(refused("an end with two authors")),
        (Some(key), None) => Ok(Some(AdminFingerprint::from_wire(key)?.into())),
        (None, Some(p)) => {
            let uid = Uuid::from_slice(&p.uid).map_err(|_| malformed())?;
            Author::person(p.label, uid)
                .map(Some)
                .map_err(|_| malformed())
        }
        (None, None) => Ok(None),
    }
}

/// A peer address, or refused.
fn address(a: String) -> Result<SocketAddr, WireError> {
    a.parse()
        .map_err(|_| refused("a member's address that is not one"))
}

impl Wire for Record {
    type Message = v1::MemberRecord;
    fn to_wire(self) -> v1::MemberRecord {
        v1::MemberRecord {
            node: self.node.to_wire(),
            kind: self.kind.to_wire(),
            state: self.state.to_wire(),
            address: self.address.map(|a| a.to_string()),
            spki_sha256: self.spki_sha256,
            since: Some(self.since.to_wire()),
            keys_sent: self.keys_sent.map(Wire::to_wire),
        }
    }
    fn from_wire(m: v1::MemberRecord) -> Result<Self, WireError> {
        Ok(Record {
            node: Name::from_wire(m.node)?,
            kind: MemberKind::from_wire(m.kind)?,
            state: MemberState::from_wire(m.state)?,
            address: m.address.map(address).transpose()?,
            // Its type has no check: the text it is.
            spki_sha256: m.spki_sha256,
            since: required(m.since, "a record's time")?,
            keys_sent: m.keys_sent.map(OffsetDateTime::from_wire).transpose()?,
        })
    }
}

impl Wire for Mark {
    type Message = v1::ClearedMark;
    fn to_wire(self) -> v1::ClearedMark {
        let (by_sha256, by_person) = by_to_wire(self.by);
        v1::ClearedMark {
            how: self.how.to_wire(),
            time: Some(self.time.to_wire()),
            by_sha256,
            by_person,
        }
    }
    fn from_wire(m: v1::ClearedMark) -> Result<Self, WireError> {
        let how = How::from_wire(m.how)?;
        let by = by_from_wire(m.by_sha256, m.by_person)?;
        if by.is_some() && !how.by_administrator() {
            return Err(refused("an administrator on an end that is not one's"));
        }
        Ok(Mark {
            how,
            time: required(m.time, "a mark's time")?,
            by,
        })
    }
}

impl Wire for Stored {
    type Message = v1::LevelStored;
    fn to_wire(self) -> v1::LevelStored {
        v1::LevelStored {
            year: self.level.year().into(),
            release: self.level.release().into(),
            hold: self.hold,
        }
    }
    fn from_wire(m: v1::LevelStored) -> Result<Self, WireError> {
        let part = |n: u32| u16::try_from(n).ok();
        let level = part(m.year)
            .zip(part(m.release))
            .and_then(|(year, release)| Level::new(year, release))
            .ok_or_else(|| refused("a level out of range"))?;
        Ok(Stored {
            level,
            hold: m.hold,
        })
    }
}

impl Wire for AdminKeys {
    type Message = Vec<v1::AdminKey>;
    fn to_wire(self) -> Vec<v1::AdminKey> {
        self.keys()
            .iter()
            .map(|k| v1::AdminKey {
                name: k.name.as_str().to_owned(),
                sha256: k.fingerprint.to_wire(),
            })
            .collect()
    }
    fn from_wire(keys: Vec<v1::AdminKey>) -> Result<Self, WireError> {
        let keys = keys
            .into_iter()
            .map(|k| {
                Ok(AdminKey {
                    name: Name::from_wire(k.name)?,
                    fingerprint: AdminFingerprint::from_wire(k.sha256)?,
                })
            })
            .collect::<Result<_, WireError>>()?;
        // Its own text names a key: not echoed.
        AdminKeys::new(keys).map_err(|_| refused("a list of administrator keys the format refuses"))
    }
}

/// `Members.Create`: the node, the kind, and what the request was decided from (which must be set, as
/// in each of these).
impl Wire for (Name, MemberKind, Proof) {
    type Message = v1::MemberCreateRequest;
    fn to_wire(self) -> v1::MemberCreateRequest {
        v1::MemberCreateRequest {
            node: self.0.to_wire(),
            kind: self.1.to_wire(),
            proof: Some(self.2.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberCreateRequest) -> Result<Self, WireError> {
        Ok((
            Name::from_wire(m.node)?,
            MemberKind::from_wire(m.kind)?,
            required(m.proof, "a proof")?,
        ))
    }
}

/// `Members.MarkRemoving`: the record's id, the kind and the proof.
impl Wire for (NodeId, MemberKind, Proof) {
    type Message = v1::MemberKindRequest;
    fn to_wire(self) -> v1::MemberKindRequest {
        v1::MemberKindRequest {
            id: self.0,
            kind: self.1.to_wire(),
            proof: Some(self.2.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberKindRequest) -> Result<Self, WireError> {
        let kind = MemberKind::from_wire(m.kind)?;
        Ok((m.id, kind, required(m.proof, "a proof")?))
    }
}

/// `Members.SetAddress`: the record's id, the address and the proof.
impl Wire for (NodeId, SocketAddr, Proof) {
    type Message = v1::MemberAddressRequest;
    fn to_wire(self) -> v1::MemberAddressRequest {
        v1::MemberAddressRequest {
            id: self.0,
            address: self.1.to_string(),
            proof: Some(self.2.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberAddressRequest) -> Result<Self, WireError> {
        Ok((m.id, address(m.address)?, required(m.proof, "a proof")?))
    }
}

/// `Members.MakeController`: the record's id and the proof.
impl Wire for (NodeId, Proof) {
    type Message = v1::MemberRequest;
    fn to_wire(self) -> v1::MemberRequest {
        v1::MemberRequest {
            id: self.0,
            proof: Some(self.1.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberRequest) -> Result<Self, WireError> {
        Ok((m.id, required(m.proof, "a proof")?))
    }
}

/// `Members.Renew`: the node and the proof.
impl Wire for (Name, Proof) {
    type Message = v1::MemberRenewRequest;
    fn to_wire(self) -> v1::MemberRenewRequest {
        v1::MemberRenewRequest {
            node: self.0.to_wire(),
            proof: Some(self.1.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberRenewRequest) -> Result<Self, WireError> {
        Ok((Name::from_wire(m.node)?, required(m.proof, "a proof")?))
    }
}

/// `Members.EndWait`: the node, the record's id, the end (`by` the serving program's word) and the
/// proof.
impl Wire for (Name, NodeId, EndWait, Proof) {
    type Message = v1::MemberEndWaitRequest;
    fn to_wire(self) -> v1::MemberEndWaitRequest {
        let (node, id, e, proof) = self;
        let (by_sha256, by_person) = by_to_wire(e.by);
        v1::MemberEndWaitRequest {
            node: node.to_wire(),
            id,
            how: e.how.to_wire(),
            kind: e.kind.map(Wire::to_wire),
            by_sha256,
            drop_report_time: e.drop_report_time,
            by_person,
            proof: Some(proof.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberEndWaitRequest) -> Result<Self, WireError> {
        Ok((
            Name::from_wire(m.node)?,
            m.id,
            EndWait {
                how: How::from_wire(m.how)?,
                kind: m.kind.map(MemberKind::from_wire).transpose()?,
                by: by_from_wire(m.by_sha256, m.by_person)?,
                drop_report_time: m.drop_report_time,
            },
            required(m.proof, "a proof")?,
        ))
    }
}

/// `AdminKeys.Replace`: the keys and the revision they replace.
impl Wire for (AdminKeys, u64) {
    type Message = v1::AdminKeysReplaceRequest;
    fn to_wire(self) -> v1::AdminKeysReplaceRequest {
        v1::AdminKeysReplaceRequest {
            keys: self.0.to_wire(),
            revision: self.1,
        }
    }
    fn from_wire(m: v1::AdminKeysReplaceRequest) -> Result<Self, WireError> {
        Ok((AdminKeys::from_wire(m.keys)?, m.revision))
    }
}

/// `Members.Renew`'s answer: the record's id and the record.
impl Wire for (NodeId, Record) {
    type Message = v1::MemberRenewed;
    fn to_wire(self) -> v1::MemberRenewed {
        v1::MemberRenewed {
            id: self.0,
            record: Some(self.1.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberRenewed) -> Result<Self, WireError> {
        Ok((m.id, required(m.record, "a renewed record")?))
    }
}

/// `Members.EndWait`'s answer: the record and the mark, as stored.
impl Wire for (Record, Mark) {
    type Message = v1::MemberWaitEnded;
    fn to_wire(self) -> v1::MemberWaitEnded {
        v1::MemberWaitEnded {
            record: Some(self.0.to_wire()),
            mark: Some(self.1.to_wire()),
        }
    }
    fn from_wire(m: v1::MemberWaitEnded) -> Result<Self, WireError> {
        Ok((
            required(m.record, "an ended record")?,
            required(m.mark, "a cleared mark")?,
        ))
    }
}

answer!(NodeId => MemberIdAnswer, member_id_answer, Id);
answer!(Record => MemberRecordAnswer, member_record_answer, Record);
answer!((NodeId, Record) => MemberRenewAnswer, member_renew_answer, Renewed);
answer!((Record, Mark) => MemberEndWaitAnswer, member_end_wait_answer, Ended);
answer!(Stored => LevelAnswer, level_answer, Stored);
