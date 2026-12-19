//! The codec of the control protocol's services: prost's, with a bound per message type checked
//! on the encoded bytes before anything is decoded.
//!
//! The transport's own limit (`max_decoding_message_size`) is per service and has to fit the
//! largest message of any method. A `SyncUp` page is much smaller than that at its bounds
//! ([`MAX_SYNC_UP_BYTES`]), and protobuf lets a few bytes stand for an entry (an empty `Held` is
//! two bytes): decoded, a 4 MiB page of empty entries would be about two million of them. So a
//! `SyncUp` over its bound is refused here (`INVALID_ARGUMENT`), on its length, before prost
//! allocates anything for it. The join messages other than `TpmJoinAnswer` keep 16 KiB
//! ([`MAX_JOIN_MESSAGE_BYTES`]), the join endpoint's limit before its transport limit was raised
//! for the boot log that `TpmJoinAnswer` carries. Every other message keeps the service's limit.

use std::any::TypeId;
use std::marker::PhantomData;

use prost::Message;
use prost::bytes::Buf;
use tonic::Status;
use tonic::codec::{Codec, DecodeBuf, Decoder};
use tonic_prost::{ProstCodec, ProstDecoder, ProstEncoder};

use crate::sync::{INVENTORY_PAGE, MAX_HISTORY_BYTES, MAX_ID_BYTES};

/// Most bytes of one `SyncUp` message: a full page of entries with ids of the longest length
/// (each with at most 24 bytes of framing: its own length, the kind, the id's tag and length, the
/// revision), and the first page's protocol version, history and kinds, with room to spare.
pub const MAX_SYNC_UP_BYTES: usize =
    INVENTORY_PAGE * (MAX_ID_BYTES + 24) + MAX_HISTORY_BYTES + 4096;

/// Most bytes of a join message other than `TpmJoinAnswer`, whose transport limit is raised for
/// the boot event log it carries: what the join endpoint took before (a CSR is well under 1 KiB,
/// an EK certificate a few KiB), so that the raised limit serves that one message only.
pub const MAX_JOIN_MESSAGE_BYTES: usize = 16 * 1024;

/// The most bytes a message of type `U` may have to be decoded.
pub fn max_bytes<U: 'static>() -> usize {
    use crate::v1::{JoinRequest, RenewWithTokenRequest, ResumeJoinRequest, TpmJoinRequest};
    let t = TypeId::of::<U>();
    if t == TypeId::of::<crate::v1::SyncUp>() {
        MAX_SYNC_UP_BYTES
    } else if [
        TypeId::of::<JoinRequest>(),
        TypeId::of::<TpmJoinRequest>(),
        TypeId::of::<ResumeJoinRequest>(),
        TypeId::of::<RenewWithTokenRequest>(),
    ]
    .contains(&t)
    {
        MAX_JOIN_MESSAGE_BYTES
    } else {
        usize::MAX
    }
}

/// prost's codec, with [`max_bytes`] checked before decoding.
#[derive(Debug, Clone, Copy)]
pub struct BoundedCodec<T, U>(PhantomData<(T, U)>);

impl<T, U> Default for BoundedCodec<T, U> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<T, U> Codec for BoundedCodec<T, U>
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
        BoundedDecoder::new::<T>(max_bytes::<U>())
    }
}

/// prost's decoder, which refuses a message over `max` bytes before decoding it.
#[derive(Debug)]
pub struct BoundedDecoder<U> {
    inner: ProstDecoder<U>,
    max: usize,
}

impl<U: Message + Default + Send + 'static> BoundedDecoder<U> {
    /// prost's decoder of `U` (for a codec that encodes `T`), refusing more than `max` bytes.
    pub(crate) fn new<T: Message + Send + 'static>(max: usize) -> Self {
        Self {
            inner: ProstCodec::<T, U>::default().decoder(),
            max,
        }
    }
}

impl<U: Message + Default> Decoder for BoundedDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buf: &mut DecodeBuf<'_>) -> Result<Option<U>, Status> {
        if buf.remaining() > self.max {
            return Err(Status::invalid_argument(format!(
                "a message of more than {} bytes",
                self.max
            )));
        }
        self.inner.decode(buf)
    }

    fn buffer_settings(&self) -> tonic::codec::BufferSettings {
        self.inner.buffer_settings()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{Held, Kind, SyncUp};

    /// A full legal page fits; the bound is far below the transport's limit (4 MiB).
    #[test]
    fn a_full_page_fits_and_the_bound_is_small() {
        let page = SyncUp {
            api_version: crate::API_VERSION.into(),
            held: (0..INVENTORY_PAGE)
                .map(|_| Held {
                    kind: Kind::Instance as i32,
                    id: "x".repeat(MAX_ID_BYTES),
                    revision: u64::MAX - 1,
                })
                .collect(),
            last: true,
            history: vec![0xff; MAX_HISTORY_BYTES],
            kinds: vec![i32::MAX; 64],
            // The control protocol numbers at their longest on the wire.
            protocol: u32::MAX,
            protocol_oldest: u32::MAX,
        };
        assert!(
            page.encoded_len() <= MAX_SYNC_UP_BYTES,
            "{}",
            page.encoded_len()
        );
        assert!(MAX_SYNC_UP_BYTES < 300 * 1024, "{MAX_SYNC_UP_BYTES}");
        // The entries of a message of empty ones at the bound, two bytes each, as they are held
        // (about 6 MB). The vector they are decoded into grows by doubling: about 10.5 MB at rest
        // and about 16 MB at its peak, which this does not measure (see `SECURITY-NOTES.md`).
        let most = (MAX_SYNC_UP_BYTES / 2) * std::mem::size_of::<Held>();
        assert!(most < 8 << 20, "{most}");
        assert_eq!(
            max_bytes::<Held>(),
            usize::MAX,
            "other messages keep the transport's"
        );
    }

    /// The join endpoint's transport limit is raised for the boot log of `TpmJoinAnswer` only:
    /// every other join message keeps 16 KiB, checked before decoding.
    #[test]
    fn only_the_tpm_join_answer_takes_a_boot_log() {
        use crate::v1::{
            JoinRequest, RenewWithTokenRequest, ResumeJoinRequest, TpmJoinAnswer, TpmJoinRequest,
        };
        assert_eq!(max_bytes::<JoinRequest>(), MAX_JOIN_MESSAGE_BYTES);
        assert_eq!(max_bytes::<TpmJoinRequest>(), MAX_JOIN_MESSAGE_BYTES);
        assert_eq!(max_bytes::<ResumeJoinRequest>(), MAX_JOIN_MESSAGE_BYTES);
        assert_eq!(max_bytes::<RenewWithTokenRequest>(), MAX_JOIN_MESSAGE_BYTES);
        assert_eq!(max_bytes::<TpmJoinAnswer>(), usize::MAX);
        assert_eq!(MAX_JOIN_MESSAGE_BYTES, 16 * 1024);
    }
}
