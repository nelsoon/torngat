//! The liveness stream's protocol (`proto/heard.proto`, #144 S2-8): the serving program's local
//! contract with the scheduling program, over a Unix socket. Its version rule, its bounds and
//! what it carries are said in the file's header.
//!
//! Every message has a bound ([`max_bytes`]), checked on its encoded bytes before it is decoded,
//! by the codec of its service ([`HeardCodec`]). A message type without one is refused whole.

use std::any::TypeId;
use std::marker::PhantomData;

use prost::Message;
use tonic::codec::Codec;
use tonic_prost::{ProstCodec, ProstEncoder};

use crate::codec::BoundedDecoder;

/// The liveness stream's protocol number: the only one its server or its client accepts. Raised
/// by every change of `heard.proto` (`heard.proto.hashes`) and by a change of meaning without one.
/// Its own, shared with no other protocol of Torngat.
///
/// 1: the first (#144 S2-8a).
/// 2: the scheduler's state left it (#571 AS-3): the call asks nothing.
pub const HEARD_PROTOCOL: u32 = 2;

/// The metadata key the call carries [`HEARD_PROTOCOL`] in, as decimal text.
pub const HEARD_PROTOCOL_HEADER: &str = "torngat-heard-protocol";

/// The metadata key the call carries its client's release in (the workspace's version).
pub const HEARD_RELEASE_HEADER: &str = "torngat-heard-release";

/// The status message a call ends with when a newer call replaced it (`ABORTED`).
pub const REPLACED: &str = "replaced by a newer call";

/// Most nodes in one `Nodes` message.
pub const MAX_NODES: usize = 4096;

/// Most bytes of one node's entry in `Nodes`, with its field's tag and length: the id's 16 bytes
/// and their tag and length (18), the stamp with its tag (at most 11), and the entry's own tag and
/// length (2).
const NODE_BYTES: usize = 31;

/// Most bytes of one `ListenRequest`, which has no field.
const MAX_LISTEN_BYTES: usize = 16;

/// One bound per message type of the stream: `(type, its name in heard.proto, most bytes)`.
macro_rules! bounds {
    ($($t:ident => $max:expr,)*) => {
        /// The name of every message type that has a bound, as `heard.proto` names it.
        pub const BOUNDED: &[&str] = &[$(stringify!($t)),*];

        /// The most bytes a message of type `U` may have to be decoded; `None`: not a message
        /// of the stream, refused whole.
        pub fn max_bytes<U: 'static>() -> Option<usize> {
            let t = TypeId::of::<U>();
            $(if t == TypeId::of::<v1::$t>() { return Some($max); })*
            None
        }
    };
}

bounds! {
    ListenRequest => MAX_LISTEN_BYTES,
    // A full `Nodes`, the message's tag and length (4) and `sent` with its tag (at most 11).
    Hears => MAX_NODES * NODE_BYTES + 16,
}

/// prost's codec, with [`max_bytes`] checked before decoding: the codec of the stream's service.
#[derive(Debug, Clone, Copy)]
pub struct HeardCodec<T, U>(PhantomData<(T, U)>);

impl<T, U> Default for HeardCodec<T, U> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<T, U> Codec for HeardCodec<T, U>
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

pub mod v1 {
    tonic::include_proto!("torngat.heard.v1");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Nodes` message of [`MAX_NODES`] entries at their largest fits the bound of `Hears`;
    /// one entry more does not.
    #[test]
    fn a_full_batch_fits_its_bound() {
        let node = v1::Node {
            id: vec![0xff; 16],
            heard: u64::MAX,
        };
        let full = |n| v1::Hears {
            message: Some(v1::hears::Message::Nodes(v1::Nodes {
                sent: u64::MAX,
                nodes: vec![node.clone(); n],
            })),
        };
        let bound = max_bytes::<v1::Hears>().expect("bound");
        assert!(full(MAX_NODES).encoded_len() <= bound);
        assert!(full(MAX_NODES + 1).encoded_len() > bound);
        assert_eq!(max_bytes::<v1::ListenRequest>(), Some(MAX_LISTEN_BYTES));
        assert_eq!(max_bytes::<v1::Unit>(), None);
    }
}
