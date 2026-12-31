//! Commands replicated through Raft and their results.

use std::fmt;
use std::io::Cursor;

use serde::{Deserialize, Serialize};

use crate::key::Key;

/// Maximum size of a stored value. Objects are small (specs and durable status); anything larger
/// belongs in object storage.
pub const MAX_VALUE_LEN: usize = 1024 * 1024;

/// Condition a write must satisfy to be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Precondition {
    /// Always apply.
    None,
    /// Apply only if the key does not exist (create).
    Absent,
    /// Apply only if the key exists and was last written at this revision (compare-and-swap).
    Revision(u64),
}

/// A state machine command.
///
/// Stored in the log and sent between members as MessagePack with named fields; the variant name
/// is the only tag of `Put` and `Delete`, whose encoding is pinned by known answers. A
/// [`Transaction`] carries its own format version.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Command {
    Put {
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    },
    Delete {
        key: Key,
        precondition: Precondition,
    },
    /// Several keys written all together or not at all, under conditions ([`Transaction`]).
    Transaction(Transaction),
}

/// Shows keys, preconditions and the size of a value, never the value: it may be secret.
impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Command::Put {
                key,
                value,
                precondition,
            } => f
                .debug_struct("Put")
                .field("key", key)
                .field("value_len", &value.len())
                .field("precondition", precondition)
                .finish(),
            Command::Delete { key, precondition } => f
                .debug_struct("Delete")
                .field("key", key)
                .field("precondition", precondition)
                .finish(),
            Command::Transaction(t) => f.debug_tuple("Transaction").field(t).finish(),
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print values: they may hold sensitive data.
        match self {
            Command::Put {
                key,
                value,
                precondition,
            } => write!(f, "put {key} ({} bytes, {precondition:?})", value.len()),
            Command::Delete { key, precondition } => write!(f, "delete {key} ({precondition:?})"),
            Command::Transaction(t) => t.fmt(f),
        }
    }
}

/// The format version of a [`Transaction`] that this release writes and applies.
pub const TRANSACTION_VERSION: u32 = 1;
/// Most conditions in one [`Transaction`] (owner decision Q211 b). Part of version 1: a higher
/// limit takes a new version (a release of version 1 refuses an entry over it, so it could not
/// follow a log that holds one), and no limit is ever lowered (a committed entry over it would
/// become invalid).
pub const MAX_CONDITIONS: usize = 16;
/// Most operations in one [`Transaction`] (Q211 b); part of version 1, as [`MAX_CONDITIONS`].
pub const MAX_OPERATIONS: usize = 16;
/// Most bytes of keys (of both lists) and values together in one [`Transaction`] (Q211 b); part
/// of version 1, as [`MAX_CONDITIONS`]. With it a transaction entry is never larger in raw bytes
/// than the largest `Put` entry ([`MAX_VALUE_LEN`] and a key), so the peer transport's message
/// bound holds for it too. A value alone is then at most [`MAX_VALUE_LEN`].
pub const MAX_TRANSACTION_BYTES: usize = 1024 * 1024;

/// Marks the decoding error of a transaction whose list is over its limit.
pub const LIST_OVER_LIMIT: &str = "a transaction list over its limit";

/// A condition of a [`Transaction`], about one key, checked against the state just before the
/// transaction's entry. It may name a key that the transaction does not write. No condition ever
/// holds a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Condition {
    /// The key exists.
    Exists { key: Key },
    /// The key does not exist.
    Absent { key: Key },
    /// The key exists and was last written at this revision. Any write of the key since, even of
    /// the same value, and a delete followed by a new put, gives it another revision.
    Revision { key: Key, revision: u64 },
}

impl Condition {
    pub fn key(&self) -> &Key {
        match self {
            Condition::Exists { key }
            | Condition::Absent { key }
            | Condition::Revision { key, .. } => key,
        }
    }

    /// Whether the condition holds for a key whose revision is `current` (`None`: absent).
    pub fn holds(&self, current: Option<u64>) -> bool {
        match self {
            Condition::Exists { .. } => current.is_some(),
            Condition::Absent { .. } => current.is_none(),
            Condition::Revision { revision, .. } => current == Some(*revision),
        }
    }
}

/// An operation of a [`Transaction`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Operation {
    /// Writes the value under the key, at the transaction's revision.
    Put { key: Key, value: Vec<u8> },
    /// Deletes the key; of a key that is absent, nothing (no change, no event). To require the
    /// key, add a condition on it.
    Delete { key: Key },
}

impl Operation {
    pub fn key(&self) -> &Key {
        match self {
            Operation::Put { key, .. } | Operation::Delete { key } => key,
        }
    }
}

/// Shows the key and the size of a value, never the value: it may be secret.
impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operation::Put { key, value } => f
                .debug_struct("Put")
                .field("key", key)
                .field("value_len", &value.len())
                .finish(),
            Operation::Delete { key } => f.debug_struct("Delete").field("key", key).finish(),
        }
    }
}

/// A write of several keys in one log entry: if every condition holds against the state just
/// before the entry, every operation is applied, each put at the entry's revision; otherwise
/// nothing is written. A caller sends it with the store's transaction write ([`crate::Store`]),
/// the one place outside the store's tests that names it (a test pins the callers by file).
///
/// At-rest format: a [`Command::Transaction`] entry, `version` [`TRANSACTION_VERSION`], unknown
/// fields refused, each list refused while it is decoded once it holds more elements than its
/// limit. The rules of [`Transaction::check`] are suspended with version 1: a change of meaning
/// takes version 2. A later version of the same shape decodes, and is refused by `check` with
/// its number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub version: u32,
    #[serde(deserialize_with = "at_most_conditions")]
    pub conditions: Vec<Condition>,
    #[serde(deserialize_with = "at_most_operations")]
    pub operations: Vec<Operation>,
}

/// Why a [`Transaction`] is refused ([`Transaction::check`]). Its text names no key and no value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransactionError {
    #[error("transaction version {0} is unknown to this release; refused")]
    UnknownVersion(u32),
    #[error("{0}")]
    Invalid(&'static str),
    #[error(
        "a transaction of more than {MAX_CONDITIONS} conditions, {MAX_OPERATIONS} operations or \
         {MAX_TRANSACTION_BYTES} bytes of keys and values"
    )]
    TooLarge,
}

impl Transaction {
    /// A transaction of this release's version.
    pub fn new(conditions: Vec<Condition>, operations: Vec<Operation>) -> Self {
        Self {
            version: TRANSACTION_VERSION,
            conditions,
            operations,
        }
    }

    /// The bytes of its keys (of both lists) and values, counted against
    /// [`MAX_TRANSACTION_BYTES`].
    pub fn size(&self) -> usize {
        let conditions = self.conditions.iter().map(|c| c.key().as_str().len());
        let operations = self.operations.iter().map(|o| match o {
            Operation::Put { key, value } => key.as_str().len() + value.len(),
            Operation::Delete { key } => key.as_str().len(),
        });
        conditions.chain(operations).sum()
    }

    /// The rules of its version, checked before it is proposed, by the peer transport before a
    /// follower's log takes it, and when it is applied: a known version; at most
    /// [`MAX_CONDITIONS`] conditions, [`MAX_OPERATIONS`] operations and
    /// [`MAX_TRANSACTION_BYTES`] bytes; at least one operation; a key at most once among the
    /// operations and at most once among the conditions (a key may be in both lists).
    pub fn check(&self) -> Result<(), TransactionError> {
        if self.version != TRANSACTION_VERSION {
            return Err(TransactionError::UnknownVersion(self.version));
        }
        if self.conditions.len() > MAX_CONDITIONS
            || self.operations.len() > MAX_OPERATIONS
            || self.size() > MAX_TRANSACTION_BYTES
        {
            return Err(TransactionError::TooLarge);
        }
        if self.operations.is_empty() {
            return Err(TransactionError::Invalid("a transaction with no operation"));
        }
        if !distinct(self.operations.iter().map(Operation::key)) {
            return Err(TransactionError::Invalid(
                "a key twice among a transaction's operations",
            ));
        }
        if !distinct(self.conditions.iter().map(Condition::key)) {
            return Err(TransactionError::Invalid(
                "a key twice among a transaction's conditions",
            ));
        }
        Ok(())
    }
}

/// Whether no key comes twice.
fn distinct<'a>(keys: impl Iterator<Item = &'a Key>) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    keys.into_iter().all(|k| seen.insert(k))
}

/// Keys, counts and sizes; never a value.
impl fmt::Display for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "transaction version {} ({} bytes): if",
            self.version,
            self.size()
        )?;
        for c in &self.conditions {
            match c {
                Condition::Exists { key } => write!(f, " [{key} exists]")?,
                Condition::Absent { key } => write!(f, " [{key} absent]")?,
                Condition::Revision { key, revision } => write!(f, " [{key} at {revision}]")?,
            }
        }
        write!(f, " then")?;
        for o in &self.operations {
            match o {
                Operation::Put { key, value } => write!(f, " [put {key} ({} bytes)]", value.len())?,
                Operation::Delete { key } => write!(f, " [delete {key}]")?,
            }
        }
        Ok(())
    }
}

fn at_most_conditions<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Condition>, D::Error> {
    at_most::<_, _, MAX_CONDITIONS>(d)
}

fn at_most_operations<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Operation>, D::Error> {
    at_most::<_, _, MAX_OPERATIONS>(d)
}

/// A sequence of at most `MAX` elements, refused while it is decoded past that (MessagePack states
/// its length first: refused before any element is read). The peer transport, the log reader and
/// the offline recovery all decode a command through this type, so all are bounded the same way.
fn at_most<'de, D, T, const MAX: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::{Error, SeqAccess, Visitor};
    struct Bounded<T, const MAX: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Bounded<T, MAX> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX} elements")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if seq.size_hint().is_some_and(|n| n > MAX) {
                return Err(A::Error::custom(LIST_OVER_LIMIT));
            }
            let mut out = Vec::new();
            while let Some(e) = seq.next_element()? {
                if out.len() == MAX {
                    return Err(A::Error::custom(LIST_OVER_LIMIT));
                }
                out.push(e);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bounded::<T, MAX>(std::marker::PhantomData))
}

/// Result of applying a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// The command was applied at `revision` (the log index of its entry).
    Applied { revision: u64 },
    /// The precondition did not hold; `current` is the key's revision, if it exists.
    PreconditionFailed { current: Option<u64> },
    /// A transaction's conditions did not all hold: nothing was written. Every failed condition,
    /// in the order of the request.
    ConditionFailed { failed: Vec<FailedCondition> },
    /// A transaction of version 1 that breaks a rule of its version, applied as nothing by every
    /// replica; `reason` names the rule, never a key or a value.
    Invalid { reason: String },
    /// Not a command (blank or membership entry).
    None,
}

/// A condition of a transaction that did not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedCondition {
    /// Its position in the transaction's list of conditions (from 0).
    pub position: usize,
    /// The key's revision just before the transaction (`None`: absent).
    pub current: Option<u64>,
}

/// A stored value and the revision of the write that stored it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Versioned {
    pub revision: u64,
    pub value: Vec<u8>,
}

/// Shows the revision and the size of the value, never the value: it may be secret.
impl fmt::Debug for Versioned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Versioned")
            .field("revision", &self.revision)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Raft node address (filled in when the network layer exists).
pub type Node = openraft::BasicNode;
pub type NodeId = u64;
pub type SnapshotData = Cursor<Vec<u8>>;

openraft::declare_raft_types!(
    /// Type configuration of the control-plane store.
    pub TypeConfig:
        D = Command,
        R = Response,
        NodeId = NodeId,
        Node = Node,
);

pub type Raft = openraft::Raft<TypeConfig, crate::sm::StateMachine>;

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn key(name: &str) -> Key {
        Key::new("compute", ["orgs", name]).unwrap()
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// `cmd` is encoded as the log and the peer transport encode it (MessagePack, named fields)
    /// to exactly `known`, and `known` decodes to `cmd`.
    fn known_answer(cmd: &Command, known: &str) {
        assert_eq!(hex(&rmp_serde::to_vec_named(cmd).unwrap()), known);
        assert_eq!(
            &rmp_serde::from_slice::<Command>(&unhex(known)).unwrap(),
            cmd
        );
    }

    /// The transaction of the known answer: each kind of condition and of operation.
    fn sample() -> Transaction {
        Transaction::new(
            vec![
                Condition::Exists { key: key("a") },
                Condition::Absent { key: key("b") },
                Condition::Revision {
                    key: key("c"),
                    revision: 7,
                },
            ],
            vec![
                Operation::Put {
                    key: key("a"),
                    value: b"v1".to_vec(),
                },
                Operation::Delete { key: key("b") },
            ],
        )
    }

    /// The transaction entry of version 1 (#258): `{"Transaction": {"version": 1, "conditions":
    /// [{"Exists": {"key": ..}}, {"Absent": {"key": ..}}, {"Revision": {"key": .., "revision":
    /// 7}}], "operations": [{"Put": {"key": .., "value": [0x76, 0x31]}}, {"Delete": {"key":
    /// ..}}]}}`. Added, never edited: an old log must still decode.
    #[test]
    fn transaction_entry_known_answer() {
        known_answer(
            &Command::Transaction(sample()),
            "81ab5472616e73616374696f6e83a776657273696f6e01aa636f6e646974696f6e739381a645786973747381a36b6579ae636f6d707574652f6f7267732f6181a6416273656e7481a36b6579ae636f6d707574652f6f7267732f6281a85265766973696f6e82a36b6579ae636f6d707574652f6f7267732f63a87265766973696f6e07aa6f7065726174696f6e739281a350757482a36b6579ae636f6d707574652f6f7267732f61a576616c756592763181a644656c65746581a36b6579ae636f6d707574652f6f7267732f62",
        );
    }

    /// The whole log entry of a transaction, as the log stores it and the peer transport sends
    /// it (MessagePack with names, `openraft-log-wal`'s codec): `{log_id: {leader_id: {term: 7,
    /// node_id: 2}, index: 42}, payload: {Normal: <the transaction entry above>}}`. Added, never
    /// edited: an upgrade of openraft that changes the entry's frame fails here.
    #[test]
    fn transaction_log_entry_known_answer() {
        use openraft::alias::{EntryOf, LogIdOf};
        use openraft::impls::leader_id_adv::LeaderId;
        let entry = EntryOf::<TypeConfig> {
            log_id: LogIdOf::<TypeConfig>::new(
                LeaderId {
                    term: 7,
                    node_id: 2,
                },
                42,
            ),
            payload: openraft::EntryPayload::Normal(Command::Transaction(sample())),
        };
        let bytes = rmp_serde::to_vec_named(&entry).unwrap();
        let known = "82a66c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa77061796c6f616481a64e6f726d616c81ab5472616e73616374696f6e83a776657273696f6e01aa636f6e646974696f6e739381a645786973747381a36b6579ae636f6d707574652f6f7267732f6181a6416273656e7481a36b6579ae636f6d707574652f6f7267732f6281a85265766973696f6e82a36b6579ae636f6d707574652f6f7267732f63a87265766973696f6e07aa6f7065726174696f6e739281a350757482a36b6579ae636f6d707574652f6f7267732f61a576616c756592763181a644656c65746581a36b6579ae636f6d707574652f6f7267732f62";
        assert_eq!(hex(&bytes), known);
        let read: EntryOf<TypeConfig> = rmp_serde::from_slice(&unhex(known)).unwrap();
        assert_eq!(read, entry);
    }

    /// A `Put` entry as every release so far wrote it (pinned with the transaction, #258):
    /// `{"Put": {"key": .., "value": [0x76, 0x31], "precondition": {"Revision": 7}}}`.
    #[test]
    fn put_entry_known_answer() {
        known_answer(
            &Command::Put {
                key: key("acme"),
                value: b"v1".to_vec(),
                precondition: Precondition::Revision(7),
            },
            "81a350757483a36b6579b1636f6d707574652f6f7267732f61636d65a576616c7565927631ac707265636f6e646974696f6e81a85265766973696f6e07",
        );
    }

    /// A `Delete` entry as every release so far wrote it: `{"Delete": {"key": ..,
    /// "precondition": "Absent"}}`.
    #[test]
    fn delete_entry_known_answer() {
        known_answer(
            &Command::Delete {
                key: key("acme"),
                precondition: Precondition::Absent,
            },
            "81a644656c65746582a36b6579b1636f6d707574652f6f7267732f61636d65ac707265636f6e646974696f6ea6416273656e74",
        );
    }

    /// A later version of the same shape decodes, and is refused by its number, with this
    /// release's own message.
    #[test]
    fn a_transaction_of_an_unknown_version_is_refused_by_name() {
        let mut later = Command::Transaction(sample());
        if let Command::Transaction(t) = &mut later {
            t.version = 2;
        }
        let bytes = rmp_serde::to_vec_named(&later).unwrap();
        let decoded = rmp_serde::from_slice::<Command>(&bytes).unwrap();
        assert_eq!(decoded, later);
        let Command::Transaction(t) = decoded else {
            return;
        };
        let e = t.check().unwrap_err();
        assert_eq!(e, TransactionError::UnknownVersion(2));
        assert_eq!(
            e.to_string(),
            "transaction version 2 is unknown to this release; refused"
        );
        assert_eq!(sample().check(), Ok(()));
    }

    /// Unknown fields, in the transaction, a condition or an operation, and an unknown kind of
    /// condition (a value condition, which version 1 does not have) are refused by the decoder.
    #[test]
    fn unknown_fields_in_a_transaction_are_refused() {
        #[derive(Serialize)]
        enum Command {
            Transaction(Wide),
        }
        #[derive(Serialize)]
        struct Wide {
            version: u32,
            conditions: Vec<WideCondition>,
            operations: Vec<WideOperation>,
            #[serde(skip_serializing_if = "Option::is_none")]
            extra: Option<u8>,
        }
        #[derive(Serialize)]
        enum WideCondition {
            Exists {
                key: Key,
                #[serde(skip_serializing_if = "Option::is_none")]
                extra: Option<u8>,
            },
            Equals {
                key: Key,
                value: Vec<u8>,
            },
        }
        #[derive(Serialize)]
        enum WideOperation {
            Put {
                key: Key,
                value: Vec<u8>,
                #[serde(skip_serializing_if = "Option::is_none")]
                extra: Option<u8>,
            },
        }
        let wide = |extra: [Option<u8>; 3], equals: bool| {
            let mut conditions = vec![WideCondition::Exists {
                key: key("a"),
                extra: extra[1],
            }];
            if equals {
                conditions.push(WideCondition::Equals {
                    key: key("b"),
                    value: b"v".to_vec(),
                });
            }
            let t = Command::Transaction(Wide {
                version: 1,
                conditions,
                operations: vec![WideOperation::Put {
                    key: key("a"),
                    value: b"v".to_vec(),
                    extra: extra[2],
                }],
                extra: extra[0],
            });
            rmp_serde::from_slice::<super::Command>(&rmp_serde::to_vec_named(&t).unwrap())
        };
        // The same shape without the extra field decodes: the refusals below are the field's.
        wide([None; 3], false).unwrap();
        for extra in [
            [Some(1), None, None],
            [None, Some(1), None],
            [None, None, Some(1)],
        ] {
            assert!(wide(extra, false).is_err(), "{extra:?}");
        }
        assert!(wide([None; 3], true).is_err());
    }

    /// Each list is refused while it is decoded once it holds more than its limit; at the limit
    /// it decodes.
    #[test]
    fn a_transaction_list_over_its_limit_is_refused_while_decoding() {
        let decode = |conditions: usize, operations: usize| {
            let t = Command::Transaction(Transaction::new(
                (0..conditions)
                    .map(|i| Condition::Exists {
                        key: key(&format!("c{i}")),
                    })
                    .collect(),
                (0..operations)
                    .map(|i| Operation::Delete {
                        key: key(&format!("o{i}")),
                    })
                    .collect(),
            ));
            rmp_serde::from_slice::<Command>(&rmp_serde::to_vec_named(&t).unwrap())
        };
        decode(MAX_CONDITIONS, MAX_OPERATIONS).unwrap();
        for (c, o) in [(MAX_CONDITIONS + 1, 1), (0, MAX_OPERATIONS + 1), (1000, 1)] {
            let e = decode(c, o).unwrap_err();
            assert!(e.to_string().contains(LIST_OVER_LIMIT), "{c} {o}: {e}");
        }
    }

    /// The rules checked before a transaction is proposed, by the peer transport and at apply:
    /// each refused, and each limit at the limit (accepted) and one past it (refused).
    #[test]
    fn the_rules_of_a_transaction() {
        let put = |k: &str, len: usize| Operation::Put {
            key: key(k),
            value: vec![7; len],
        };
        let del = |k: &str| Operation::Delete { key: key(k) };
        let exists = |k: &str| Condition::Exists { key: key(k) };
        let check = |c: Vec<Condition>, o: Vec<Operation>| Transaction::new(c, o).check();
        let invalid = |why| Err(TransactionError::Invalid(why));

        // A key in both lists, and a condition on a key that is not written: fine.
        assert_eq!(
            check(vec![exists("a"), exists("g")], vec![put("a", 1)]),
            Ok(())
        );
        assert_eq!(
            check(vec![], vec![]),
            invalid("a transaction with no operation")
        );
        assert_eq!(
            check(vec![exists("a")], vec![]),
            invalid("a transaction with no operation")
        );
        assert_eq!(
            check(vec![], vec![put("a", 1), del("a")]),
            invalid("a key twice among a transaction's operations")
        );
        assert_eq!(
            check(vec![exists("a"), exists("a")], vec![put("b", 1)]),
            invalid("a key twice among a transaction's conditions")
        );

        // Counts.
        let conditions = |n: usize| (0..n).map(|i| exists(&format!("c{i}"))).collect();
        let deletes = |n: usize| (0..n).map(|i| del(&format!("d{i}"))).collect();
        assert_eq!(check(conditions(MAX_CONDITIONS), vec![put("a", 1)]), Ok(()));
        assert_eq!(
            check(conditions(MAX_CONDITIONS + 1), vec![put("a", 1)]),
            Err(TransactionError::TooLarge)
        );
        assert_eq!(check(vec![], deletes(MAX_OPERATIONS)), Ok(()));
        assert_eq!(
            check(vec![], deletes(MAX_OPERATIONS + 1)),
            Err(TransactionError::TooLarge)
        );

        // Bytes: keys of both lists and values, together.
        let k = key("a").as_str().len();
        let c = exists("g");
        let cl = c.key().as_str().len();
        let at = MAX_TRANSACTION_BYTES - k - cl;
        let t = Transaction::new(vec![c.clone()], vec![put("a", at)]);
        assert_eq!(t.size(), MAX_TRANSACTION_BYTES);
        assert_eq!(t.check(), Ok(()));
        assert_eq!(
            check(vec![c], vec![put("a", at + 1)]),
            Err(TransactionError::TooLarge)
        );

        // The version, first.
        let mut t = Transaction::new(vec![], vec![]);
        t.version = 0;
        assert_eq!(t.check(), Err(TransactionError::UnknownVersion(0)));
    }

    /// `Display` and `Debug` of a transaction, of its command and of its refusals show keys,
    /// counts and sizes, never a value.
    #[test]
    fn a_transaction_shows_no_value() {
        let t = Transaction::new(
            vec![Condition::Revision {
                key: key("a"),
                revision: 3,
            }],
            vec![Operation::Put {
                key: key("a"),
                value: b"hunter2-secret".to_vec(),
            }],
        );
        let cmd = Command::Transaction(t.clone());
        let single = Command::Put {
            key: key("a"),
            value: b"hunter2-secret".to_vec(),
            precondition: Precondition::None,
        };
        // Neither as text nor as the numbers a derived `Debug` shows a byte vector as, on one line
        // or one per line (`{:#?}`): whitespace is left out of both sides.
        let no_value = |shown: &str| {
            assert!(!shown.contains("hunter2"), "{shown}");
            let squeeze = |s: &str| s.split_whitespace().collect::<String>();
            let as_numbers = format!("{:?}", &b"hunter2"[..]);
            assert!(
                !squeeze(shown).contains(&squeeze(as_numbers.trim_matches(['[', ']']))),
                "{shown}"
            );
        };
        // A change as a watch gives it, and a watch holding the rest of a group back.
        let event = crate::sm::Event {
            key: key("a"),
            revision: 4,
            value: Some(std::sync::Arc::new(b"hunter2-secret".to_vec())),
        };
        let (_tx, rx) = tokio::sync::broadcast::channel(1);
        let watch = crate::Watch {
            rx,
            prefixes: vec![crate::key::Prefix::from(&key("a"))],
            pending: [event.clone(), event.clone()].into(),
        };
        for shown in [
            format!("{t}"),
            format!("{t:?}"),
            format!("{t:#?}"),
            format!("{cmd}"),
            format!("{cmd:?}"),
            format!("{cmd:#?}"),
            format!("{event:?}"),
            format!("{event:#?}"),
            format!("{watch:?}"),
            format!("{watch:#?}"),
            format!("{single}"),
            format!("{single:?}"),
            format!("{single:#?}"),
        ] {
            no_value(&shown);
            assert!(shown.contains("compute/orgs/a"), "{shown}");
        }
        // A stored value and its revision, as reads return it.
        let stored = Versioned {
            revision: 4,
            value: b"hunter2-secret".to_vec(),
        };
        for shown in [format!("{stored:?}"), format!("{stored:#?}")] {
            no_value(&shown);
            assert!(
                shown.contains("value_len: 14"),
                "the length is shown: {shown}"
            );
        }
        assert_eq!(
            t.to_string(),
            "transaction version 1 (42 bytes): if [compute/orgs/a at 3] then [put \
             compute/orgs/a (14 bytes)]"
        );
        for e in [
            TransactionError::UnknownVersion(2),
            TransactionError::Invalid("a transaction with no operation"),
            TransactionError::TooLarge,
        ] {
            let shown = format!("{e} {e:?}");
            assert!(!shown.contains("compute"), "{shown}");
        }
    }
}
