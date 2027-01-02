//! The seam's protocol (`proto/seam.proto`, #144 step 2): the controller program's local contract
//! with the serving program and the scheduling program, over a Unix socket. Its version rule, its
//! bounds and what it carries are said in the file's header.
//!
//! Every message has a bound ([`max_bytes`]), checked on its encoded bytes before it is decoded,
//! by the codec of both services ([`SeamCodec`]). A message type without one is refused whole
//! (any byte over none), so that a message added without a bound fails closed.

use std::any::TypeId;
use std::marker::PhantomData;

use prost::Message;
use tonic::codec::Codec;
use tonic_prost::{ProstCodec, ProstEncoder};

use crate::codec::BoundedDecoder;

/// The seam's protocol number: the only one a server or a client of the seam accepts. Raised by
/// every change of `seam.proto` (`seam.proto.hashes`) and by a change of meaning without one.
///
/// 1: the first (#144 S2-5a).
/// 2: zero counts and times as the store takes them, the callers' split enforced per call, the
/// server's marks after a write (#144 S2-5b).
/// 3: the operations served: run to their end, refusals inside the answer only, one backup at a
/// time with the second answered `conflict` and streamed as it is made, no mark after an
/// operation (#144 S2-5c).
/// 4: the eight operations of member records, administrator keys and the level's hold; the store
/// named in every call; `Describe` says whether the operations that sign are there (#144 S2-5d).
/// 5: the scheduling caller's four calls (its lead, a barrier and a write pinned to the lead, each
/// of the last two with its fence, and whether a volume's key was destroyed); `Describe` names
/// the caller on both sides (#144 S2-5d-3).
/// 6: `Describe` gives the mode, the controller program's run and its release; every call names
/// the run; the boot attestation's relay (`Relay.ProveBoot` on the wire; `Node.ProveBoot` in the operations list) and the serving program's state, asked the
/// other way, on the serving socket only (#144 S2-6b).
/// 7: the serving caller's `ReadSet`, several keys and prefixes from one view, within bounds of
/// rows and bytes, and the failure that says which was passed (#556 R3-5b).
/// 8: an administrator's end of a wait can name a person (#557 R3-8g3).
/// 9: `Project.End`, which ends a project and destroys its key in one write (#555 R3-3c).
/// 10: the customers' API and the operators' API as callers, each with its own calls, and the
/// operators' API as a server role; a role that is not the caller's is refused (#571).
/// 11: `Describe` gives this controller's own peer address, for the operators' listener (#571).
/// 12: what a request was decided from in `Node.RenewalToken` and `Level.Hold`, and the failure that
/// says that it changed (#556 R3-5e).
/// 13: the same in `Members.Renew`, which has a request of its own, and in `Members.EndWait` (#556
/// R3-5e).
/// 14: the same in `Members.Create`, `Members.MarkRemoving`, `Members.SetAddress` and
/// `Members.MakeController` (#556 R3-5e).
/// 15: `Uid.New`, the uids of what the customers' API makes, and the failure of a create that says
/// another (#571).
/// 16: the scheduler's state, said by the scheduling program on a stream of its socket and asked by
/// the operators' API and the serving program (#571 AS-3).
/// 17: the customers' program says on its own socket that it serves (`Serving.State`, #571).
/// 18: a listing within a bound of bytes, whose answer says whether more follows (#555).
/// 19: `Provider.SealSecret` and `Provider.OpenSecret`, the client secret of an organization's
/// identity provider (#558).
/// 20: `Quota.Use`, what an organization or a project holds, as a quota counts it (#145).
/// 21: the answers of the quota's check to a write of the customers' API (#145).
/// 22: the limits in the answer of `Quota.Use`, which the customers' API asks too (#145).
/// 23: whose limits cannot be read, in the answer to a write (#145).
/// 24: the serving caller has only the calls that nodes ask, and only the server certificate of the
/// control endpoint (#571).
/// 25: the epoch of the volume's grant in the request for its key (R4).
pub const SEAM_PROTOCOL: u32 = 25;

/// The metadata key every seam call carries [`SEAM_PROTOCOL`] in, as decimal text.
pub const SEAM_PROTOCOL_HEADER: &str = "torngat-seam-protocol";

/// The metadata key every seam call but `Describe` carries the store its client was described in
/// ([`store_header`]).
pub const SEAM_STORE_HEADER: &str = "torngat-seam-store";

/// The first words of the server's refusal of a call for another store (`FAILED_PRECONDITION`):
/// the client's program ends on it.
pub const OTHER_STORE: &str = "another store: ";

/// The metadata key every seam call but `Describe` carries the controller program's run in, as
/// `Describe` gave it ([`run_header`], protocol 6).
pub const SEAM_RUN_HEADER: &str = "torngat-seam-run";

/// The first words of the server's refusal of a call for another run of the controller program
/// (`FAILED_PRECONDITION`): the client's program ends on it.
pub const OTHER_RUN: &str = "another run: ";

/// The status message a relay or state call ends with when a newer call replaced it (`ABORTED`,
/// protocol 6): the serving program opened another, so that the older is not opened again.
pub const REPLACED: &str = "replaced by a newer call";

/// Lower-case hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The value of [`SEAM_RUN_HEADER`] for the run `run` (16 bytes): its lower-case hex. The one
/// place that writes it.
pub fn run_header(run: &[u8]) -> String {
    hex(run)
}

/// The value of [`SEAM_STORE_HEADER`] for the store of cluster uid `cluster` (16 bytes) on
/// replica `id`: the uid as lower-case hex, a dot, the id in decimal. The one place that writes it.
pub fn store_header(cluster: &[u8], id: u64) -> String {
    format!("{}.{id}", hex(cluster))
}

/// Most prefixes in one read or one watch.
pub const MAX_PREFIXES: usize = 64;

/// Most keys of one `ReadSet`, most prefixes, most rows under each prefix, and most bytes of keys
/// and values in its answer (protocol 7; the store's `torngat_store::read_set`: equal, tested in
/// `torngat_seam`).
pub const MAX_SET_KEYS: usize = 16;
pub const MAX_SET_PREFIXES: usize = 8;
pub const MAX_SET_ROWS: usize = 256;
pub const MAX_SET_BYTES: usize = (2 << 20) + (256 << 10);

/// `ReadSet`'s answer at its bounds: the keys and values, 32 bytes at most of numbers, tags and
/// lengths for each row or key, and the rest of the message.
const SET: usize = MAX_SET_BYTES + (MAX_SET_KEYS + MAX_SET_PREFIXES * MAX_SET_ROWS) * 32 + FRAME;

/// Most bytes of the rows of one page of a listing or a read (`RowsPage`), encoded: the sum of
/// each row's encoded length with its field's tag and length. With the rest of the page it stays
/// within [`MAX_MESSAGE_BYTES`].
pub const MAX_PAGE_BYTES: usize = (4 << 20) - FRAME;

/// Most bytes of the sealed backup in one `BackupPart`.
pub const MAX_BACKUP_CHUNK: usize = 1 << 20;

/// The store's largest value and its largest transaction's keys and values
/// (`torngat_store::MAX_VALUE_LEN`, `MAX_TRANSACTION_BYTES`; equal, tested in `torngat_seam`).
pub const MAX_STORED_BYTES: usize = 1 << 20;

/// The store's longest key (`torngat_store::key::MAX_KEY_LEN`; equal, tested in `torngat_seam`).
pub const MAX_KEY_BYTES: usize = 1024;

/// What a message adds to the data it carries, at most: keys, numbers, framing.
const FRAME: usize = 64 << 10;

/// A request that names [`MAX_PREFIXES`] prefixes of [`MAX_KEY_BYTES`] each: each with its tag
/// and its length (at most 8 bytes), and the rest of the message.
const PREFIXES: usize = MAX_PREFIXES * (MAX_KEY_BYTES + 8) + FRAME;

/// Most bytes of the join's last step on the seam (`TpmAnswerRequest`): a boot log at its
/// largest (`torngat_attest::boot::MAX_LOG_BYTES`) and the rest of the join endpoint's message
/// (`MAX_JOIN_REQUEST`), with room for what the serving program adds (tested in
/// `torngat_controller`).
pub const MAX_JOIN_FINISH_BYTES: usize = (1 << 20) + 2 * FRAME;

/// Most bytes of a relay's answer (`RelayAnswer`, protocol 6): a node's boot quote with a log at
/// its largest (`torngat_attest::boot::MAX_LOG_BYTES`) and the rest of the node's answer, as the
/// control endpoint takes it (tested in `torngat_controller`).
pub const MAX_RELAY_ANSWER_BYTES: usize = (1 << 20) + 2 * FRAME;

/// One bound per message type of the seam: `(type, its name in seam.proto, most bytes)`.
macro_rules! bounds {
    ($($t:ident => $max:expr,)*) => {
        /// The name of every message type that has a bound, as `seam.proto` names it.
        pub const BOUNDED: &[&str] = &[$(stringify!($t)),*];

        /// The most bytes a seam message of type `U` may have to be decoded; `None`: not a seam
        /// message, refused whole.
        pub fn max_bytes<U: 'static>() -> Option<usize> {
            let t = TypeId::of::<U>();
            $(if t == TypeId::of::<v1::$t>() { return Some($max); })*
            None
        }

        /// The largest bound of [`max_bytes`]: what a transport's own limit must take
        /// (S2-5b sets it). Within tonic's default of 4 MiB (tested).
        pub const MAX_MESSAGE_BYTES: usize = {
            let mut most = 0;
            $(if $max > most { most = $max; })*
            most
        };
    };
}

bounds! {
    // Requests.
    DescribeRequest => FRAME,
    KeyRequest => FRAME,
    ListRequest => FRAME,
    PrefixesRequest => PREFIXES,
    PutRequest => MAX_STORED_BYTES + FRAME,
    DeleteRequest => FRAME,
    TransactRequest => MAX_STORED_BYTES + FRAME,
    ConfirmRequest => FRAME,
    WaitAppliedRequest => FRAME,
    WatchRequest => PREFIXES,
    ViewRequest => FRAME,
    ApplyReadIndexRequest => FRAME,
    ReadBehindLeaderRequest => PREFIXES,
    ReadSetRequest => FRAME,
    VolumeRequest => FRAME,
    ProjectEndRequest => FRAME,
    RenewalTokenRequest => FRAME,
    NodeRequest => FRAME,
    RenewCertificateRequest => FRAME,
    FirstCertificatesRequest => FRAME,
    FileKeyJoinRequest => FRAME,
    TpmJoinRequest => FRAME,
    TpmAnswerRequest => MAX_JOIN_FINISH_BYTES,
    JoinResumeRequest => FRAME,
    RenewWithTokenRequest => FRAME,
    ServerCertificateRequest => FRAME,
    VolumeKeyRequest => FRAME,
    ProviderSealSecretRequest => FRAME,
    ProviderOpenSecretRequest => FRAME,
    BackupRequest => FRAME,
    MemberCreateRequest => FRAME,
    MemberKindRequest => FRAME,
    MemberAddressRequest => FRAME,
    MemberRequest => FRAME,
    MemberRenewRequest => FRAME,
    MemberEndWaitRequest => FRAME,
    AdminKeysReplaceRequest => FRAME,
    LevelHoldRequest => FRAME,
    LeadTokenRequest => FRAME,
    BarrierRequest => FRAME,
    TransactInRequest => MAX_STORED_BYTES + FRAME,
    VolumeKeyDestroyedRequest => FRAME,
    UidNewRequest => FRAME,
    RelayAnswer => MAX_RELAY_ANSWER_BYTES,
    ServingState => FRAME,
    SchedulerState => FRAME,
    SchedulerStateRequest => FRAME,
    QuotaUseRequest => FRAME,
    // Answers.
    Description => FRAME,
    GetAnswer => MAX_STORED_BYTES + FRAME,
    RowsPage => MAX_PAGE_BYTES + FRAME,
    WriteAnswer => FRAME,
    ConfirmAnswer => FRAME,
    WaitAppliedAnswer => FRAME,
    WatchMessage => MAX_STORED_BYTES + FRAME,
    ViewState => FRAME,
    LocalGetAnswer => MAX_STORED_BYTES + FRAME,
    ApplyReadIndexAnswer => FRAME,
    ReadSetAnswer => SET,
    OpAnswer => FRAME,
    RenewalTokenAnswer => FRAME,
    CertificateAnswer => FRAME,
    FirstCertificatesAnswer => FRAME,
    ChallengeAnswer => FRAME,
    VolumeKeyAnswer => FRAME,
    ProviderOpenSecretAnswer => FRAME,
    BackupPart => MAX_BACKUP_CHUNK + FRAME,
    MemberIdAnswer => FRAME,
    MemberRecordAnswer => FRAME,
    MemberRenewAnswer => FRAME,
    MemberEndWaitAnswer => FRAME,
    LevelAnswer => FRAME,
    LeadAnswer => FRAME,
    BarrierAnswer => FRAME,
    VolumeKeyDestroyedAnswer => FRAME,
    UidNewAnswer => FRAME,
    RelayRequest => FRAME,
    StateAnswer => FRAME,
    SchedulerStateAnswer => FRAME,
    QuotaUseAnswer => FRAME,
}

/// prost's codec, with [`max_bytes`] checked before decoding: the codec of the seam's services.
#[derive(Debug, Clone, Copy)]
pub struct SeamCodec<T, U>(PhantomData<(T, U)>);

impl<T, U> Default for SeamCodec<T, U> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<T, U> Codec for SeamCodec<T, U>
where
    T: Message + Send + 'static,
    U: Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = ProstEncoder<T>;
    type Decoder = BoundedDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        ProstCodec::<T, U>::default().encoder()
    }

    fn decoder(&mut self) -> Self::Decoder {
        BoundedDecoder::new::<T>(max_bytes::<U>().unwrap_or(0))
    }
}

/// The entries of a list of conditions or of operations that are kept while it is decoded, but one
/// (`torngat_store::MAX_CONDITIONS`, `MAX_OPERATIONS`; equal, tested in `torngat_seam`).
pub const MAX_ENTRIES: usize = 16;

pub mod v1 {
    use prost::bytes::{Buf, BufMut};
    use prost::encoding::{DecodeContext, WireType, message, skip_field, uint32};
    use prost::{DecodeError, Message};

    tonic::include_proto!("torngat.seam.v1");

    /// Takes one more entry of a list. An entry can be 2 bytes on the wire and some 50 in memory, so a
    /// list is bounded while it is decoded: past [`super::MAX_ENTRIES`] and one it is read over. The
    /// one too many is what has the whole refused, by the store's own rule or the seam's on a proof:
    /// nothing is done with a list that was cut.
    fn entry<M: Message + Default>(
        entries: &mut Vec<M>,
        (tag, wire_type): (u32, WireType),
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        if entries.len() > super::MAX_ENTRIES {
            return skip_field(wire_type, tag, buf, ctx);
        }
        message::merge_repeated(wire_type, entries, buf, ctx)
    }

    /// `Transaction` of `seam.proto`, its lists bounded while they are decoded ([`super::MAX_ENTRIES`]).
    #[derive(Debug, Clone, PartialEq, Default)]
    pub struct Transaction {
        /// The store's transaction format version, as the caller made it.
        pub version: u32,
        pub conditions: Vec<Condition>,
        pub operations: Vec<Operation>,
    }

    impl Message for Transaction {
        fn encode_raw(&self, buf: &mut impl BufMut) {
            if self.version != 0 {
                uint32::encode(1, &self.version, buf);
            }
            message::encode_repeated(2, &self.conditions, buf);
            message::encode_repeated(3, &self.operations, buf);
        }

        fn merge_field(
            &mut self,
            tag: u32,
            wire_type: WireType,
            buf: &mut impl Buf,
            ctx: DecodeContext,
        ) -> Result<(), DecodeError> {
            match tag {
                1 => uint32::merge(wire_type, &mut self.version, buf, ctx),
                2 => entry(&mut self.conditions, (tag, wire_type), buf, ctx),
                3 => entry(&mut self.operations, (tag, wire_type), buf, ctx),
                _ => skip_field(wire_type, tag, buf, ctx),
            }
        }

        fn encoded_len(&self) -> usize {
            let version = match self.version {
                0 => 0,
                v => uint32::encoded_len(1, &v),
            };
            version
                + message::encoded_len_repeated(2, &self.conditions)
                + message::encoded_len_repeated(3, &self.operations)
        }

        fn clear(&mut self) {
            *self = Self::default();
        }
    }

    /// `Proof` of `seam.proto`, its list bounded likewise.
    #[derive(Debug, Clone, PartialEq, Default)]
    pub struct Proof {
        pub conditions: Vec<Condition>,
    }

    impl Message for Proof {
        fn encode_raw(&self, buf: &mut impl BufMut) {
            message::encode_repeated(1, &self.conditions, buf);
        }

        fn merge_field(
            &mut self,
            tag: u32,
            wire_type: WireType,
            buf: &mut impl Buf,
            ctx: DecodeContext,
        ) -> Result<(), DecodeError> {
            match tag {
                1 => entry(&mut self.conditions, (tag, wire_type), buf, ctx),
                _ => skip_field(wire_type, tag, buf, ctx),
            }
        }

        fn encoded_len(&self) -> usize {
            message::encoded_len_repeated(1, &self.conditions)
        }

        fn clear(&mut self) {
            self.conditions.clear();
        }
    }

    /// Messages that carry a stored value, a secret a node sent, a TPM's challenge, a volume's
    /// key, a provider's client secret or a backup's bytes: their `Debug` shows their name only.
    macro_rules! redacted {
        ($($t:ty),*) => {$(
            impl std::fmt::Debug for $t {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(concat!(stringify!($t), "(<redacted>)"))
                }
            }
        )*};
    }

    redacted!(
        Versioned,
        PutRequest,
        Operation,
        operation::Kind,
        Event,
        FileKeyJoinRequest,
        TpmJoinRequest,
        Challenge,
        BootQuote,
        TpmAnswerRequest,
        RenewWithTokenRequest,
        VolumeKeyAnswer,
        volume_key_answer::Answer,
        ProviderSealSecretRequest,
        ProviderOpenSecretAnswer,
        provider_open_secret_answer::Answer,
        BackupPart,
        backup_part::Part
    );

    /// Zeroed when dropped: a conversion takes the secret out (`std::mem::take`), and what is left
    /// of the message's copy is erased here. (The transport's and the kernel's buffers are not:
    /// see docs/SECURITY-NOTES.md.)
    macro_rules! erased {
        ($($t:ty => $field:ident),*) => {$(
            impl Drop for $t {
                fn drop(&mut self) {
                    zeroize::Zeroize::zeroize(&mut self.$field);
                }
            }
        )*};
    }

    erased!(
        FileKeyJoinRequest => token_secret,
        TpmJoinRequest => token_secret,
        TpmAnswerRequest => activated_secret,
        RenewWithTokenRequest => token,
        ProviderSealSecretRequest => client_secret
    );

    impl Drop for ProviderOpenSecretAnswer {
        fn drop(&mut self) {
            if let Some(provider_open_secret_answer::Answer::ClientSecret(s)) = &mut self.answer {
                zeroize::Zeroize::zeroize(s);
            }
        }
    }

    impl Drop for VolumeKeyAnswer {
        fn drop(&mut self) {
            if let Some(volume_key_answer::Answer::Key(k)) = &mut self.answer {
                zeroize::Zeroize::zeroize(k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message of a type without a bound is refused whole; an empty one decodes (it is the
    /// default, whatever its type).
    #[test]
    fn a_message_without_a_bound_is_refused() {
        assert_eq!(max_bytes::<crate::v1::SyncUp>(), None);
        assert_eq!(max_bytes::<v1::Unit>(), None);
        assert_eq!(max_bytes::<v1::KeyRequest>(), Some(64 << 10));
        assert_eq!(max_bytes::<v1::PutRequest>(), Some((1 << 20) + (64 << 10)));
    }

    /// Decodes one gRPC frame holding `message` with the seam's codec for `U`, as a server or a
    /// client of the seam does with each message it receives.
    fn decode<U: Message + Default + Send + 'static>(
        message: &[u8],
    ) -> Result<Option<U>, tonic::Status> {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};
        // Not compressed, the length (big-endian), the message: ASCII, for the body type below.
        let mut frame = vec![0];
        frame.extend_from_slice(&u32::try_from(message.len()).expect("len").to_be_bytes());
        frame.extend_from_slice(message);
        let body = String::from_utf8(frame).expect("an ASCII frame");
        let mut stream = tonic::codec::Streaming::new_request(
            SeamCodec::<U, U>::default().decoder(),
            body,
            None,
            None,
        );
        let mut next = std::pin::pin!(stream.message());
        match next.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(r) => r,
            Poll::Pending => panic!("a body in memory is ready at once"),
        }
    }

    /// The codec of the seam's services checks the bound of the type it decodes: a message of
    /// exactly its bound decodes, one byte more is refused before decoding, and a type without a
    /// bound is refused at its first byte.
    #[test]
    fn the_seam_codec_refuses_a_message_over_its_bound() {
        // Unknown fields, which prost skips: field 2, a varint of 1 (two bytes); field 3, one
        // byte long (three bytes). All ASCII.
        let fields = |n: usize, tail: &[u8]| {
            let mut m = b"\x10\x01".repeat(n);
            m.extend_from_slice(tail);
            m
        };
        let bound = max_bytes::<v1::KeyRequest>().expect("bound");
        assert_eq!(bound % 2, 0);
        let at = fields(bound / 2, b"");
        assert_eq!(at.len(), bound);
        assert_eq!(
            decode::<v1::KeyRequest>(&at).expect("at its bound"),
            Some(v1::KeyRequest::default())
        );
        let over = fields(bound / 2 - 1, b"\x1a\x01a");
        assert_eq!(over.len(), bound + 1);
        let refused = |status: tonic::Status, max: usize| {
            assert_eq!(status.code(), tonic::Code::InvalidArgument);
            assert_eq!(
                status.message(),
                format!("a message of more than {max} bytes")
            );
        };
        refused(decode::<v1::KeyRequest>(&over).expect_err("over"), bound);
        // The same bytes decode as a type without a bound would, were it not refused.
        assert!(v1::KeyRequest::decode(&over[..]).is_ok());
        // `Unit` has no bound: refused at one byte, before decoding (a decoding error would have
        // another text).
        assert_eq!(max_bytes::<v1::Unit>(), None);
        refused(decode::<v1::Unit>(b"\x10").expect_err("no bound"), 0);
    }

    /// The store's name in a call: the uid's 32 hex digits, a dot, the id in decimal.
    #[test]
    fn the_store_header_is_the_uid_in_hex_and_the_id() {
        let mut uid = [0; 16];
        uid[0] = 0xab;
        uid[15] = 0x01;
        assert_eq!(
            store_header(&uid, 42),
            "ab000000000000000000000000000001.42"
        );
    }

    /// The run's name in a call (protocol 6): its 32 hex digits.
    #[test]
    fn the_run_header_is_the_run_in_hex() {
        let mut run = [0; 16];
        run[0] = 0xcd;
        run[15] = 0x02;
        assert_eq!(run_header(&run), "cd000000000000000000000000000002");
    }

    /// The largest bound (a page of rows) is within tonic's default limit (4 MiB), so a
    /// transport with that limit takes every seam message at its bound.
    #[test]
    fn the_largest_seam_message_fits_tonic_s_default_limit() {
        assert_eq!(max_bytes::<v1::RowsPage>(), Some(MAX_MESSAGE_BYTES));
        assert!(MAX_MESSAGE_BYTES <= 4 << 20, "{MAX_MESSAGE_BYTES}");
    }

    /// No message that carries a stored value, a secret a node sent, a TPM's challenge, a
    /// volume's key or a backup's bytes shows it in its `Debug`, nor one that holds such a
    /// message.
    #[test]
    fn no_seam_message_shows_a_secret() {
        use v1::*;
        let s = || b"s3cr3t".to_vec();
        let versioned = || Versioned {
            revision: 1,
            value: s(),
        };
        let token = |token_secret| FileKeyJoinRequest {
            node: "n1".into(),
            token_id: "t".into(),
            token_secret,
            csr_der: vec![],
            peer: None,
        };
        let shown: Vec<String> = vec![
            format!("{:?}", versioned()),
            format!(
                "{:?}",
                GetAnswer {
                    answer: Some(get_answer::Answer::Found(versioned()))
                }
            ),
            format!(
                "{:?}",
                Row {
                    key: "a/b".into(),
                    value: Some(versioned())
                }
            ),
            format!(
                "{:?}",
                PutRequest {
                    key: "a/b".into(),
                    value: s(),
                    precondition: None
                }
            ),
            format!(
                "{:?}",
                ReadSetAnswer {
                    answer: Some(read_set_answer::Answer::Read(SetRead {
                        index: 1,
                        keys: vec![KeyState {
                            state: Some(key_state::State::Found(versioned()))
                        }],
                        prefixes: vec![PrefixRows {
                            rows: vec![Row {
                                key: "a/b".into(),
                                value: Some(versioned())
                            }]
                        }],
                    }))
                }
            ),
            format!("{:?}", operation::Kind::Put(s())),
            format!(
                "{:?}",
                Transaction {
                    version: 1,
                    conditions: vec![],
                    operations: vec![Operation {
                        key: "a/b".into(),
                        kind: Some(operation::Kind::Put(s()))
                    }]
                }
            ),
            format!(
                "{:?}",
                Group {
                    revision: 1,
                    events: vec![Event {
                        key: "a/b".into(),
                        value: Some(s())
                    }]
                }
            ),
            format!("{:?}", token(s())),
            format!(
                "{:?}",
                TpmJoinRequest {
                    node: "n1".into(),
                    token_id: "t".into(),
                    token_secret: s(),
                    csr_der: vec![],
                    ek_cert_der: vec![],
                    ak_public: vec![],
                    node_key_public: vec![],
                    root_disk: 1,
                }
            ),
            format!(
                "{:?}",
                ChallengeAnswer {
                    answer: Some(challenge_answer::Answer::Challenge(Challenge {
                        challenge_id: "c".into(),
                        id_object: s(),
                        encrypted_secret: s(),
                        nonce: vec![],
                    }))
                }
            ),
            format!(
                "{:?}",
                TpmAnswerRequest {
                    challenge_id: "c".into(),
                    activated_secret: s(),
                    certify_attest: vec![],
                    certify_signature: vec![],
                    boot: Some(BootQuote {
                        event_log: s(),
                        ..Default::default()
                    }),
                    peer: None,
                }
            ),
            format!(
                "{:?}",
                RenewWithTokenRequest {
                    token: s(),
                    csr_der: vec![],
                    peer: None,
                }
            ),
            format!(
                "{:?}",
                VolumeKeyAnswer {
                    writes: 1,
                    answer: Some(volume_key_answer::Answer::Key(s()))
                }
            ),
            format!("{:?}", volume_key_answer::Answer::Key(s())),
            format!(
                "{:?}",
                BackupPart {
                    part: Some(backup_part::Part::Chunk(s()))
                }
            ),
            format!("{:?}", backup_part::Part::Chunk(s())),
        ];
        // The bytes as `Debug` shows a `Vec<u8>`: "[115, 51, 99".
        let numbers = format!("{:?}", &s()[..3]);
        for text in shown {
            assert!(
                !text.contains("s3cr3t") && !text.contains(numbers.trim_end_matches(']')),
                "{text}"
            );
        }
        // What is not secret is still shown.
        assert!(format!("{:?}", token(vec![])).contains("FileKeyJoinRequest"));
    }
}
