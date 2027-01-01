//! The local channel's protocol (`proto/console.proto`, #571 AS-4): consoles and the
//! instances on a node, which an API program asks of the node-facing one, and finished uploads, which
//! the node-facing program asks of an API program, over Unix sockets. Its version rule, its bounds and
//! what it carries are said in the file's header.
//!
//! Every message has a bound ([`max_bytes`]), checked on its encoded bytes before it is decoded,
//! by the codec of its services ([`ConsoleCodec`]). A message type without one is refused whole.

use std::any::TypeId;
use std::fmt;
use std::marker::PhantomData;

use prost::Message;
use tonic::codec::Codec;
use tonic_prost::{ProstCodec, ProstEncoder};

use crate::codec::BoundedDecoder;

/// The channel's protocol number: the only one its servers or its clients accept. Raised by every
/// change of `console.proto` (`console.proto.hashes`) and by a change of meaning without one. Its
/// own, shared with no other protocol of Torngat.
///
/// 1: the first (#571 AS-4). 2: the service `Nodes` (#571 AS-5b).
pub const CONSOLE_PROTOCOL: u32 = 2;

/// The metadata key a call carries [`CONSOLE_PROTOCOL`] in, as decimal text.
pub const CONSOLE_PROTOCOL_HEADER: &str = "torngat-console-protocol";

/// The metadata key a call carries its client's release in (the workspace's version).
pub const CONSOLE_RELEASE_HEADER: &str = "torngat-console-release";

/// Largest piece of console input or output.
pub const CHUNK: usize = 4096;

/// Most bytes of one console output.
pub const MAX_OUTPUT: u32 = 1 << 20;

/// The size of every chunk of an upload but the last of the file.
pub const UPLOAD_CHUNK: usize = 1 << 20;

/// Most nodes one `InstancesOn` names.
pub const MAX_NODES: usize = 1024;

/// Most instances in one piece of its answer.
pub const PLACED: usize = 32;

/// Most bytes of a name, with its tag and its length.
const NAME: usize = 63 + 2;

/// Most bytes of an instance in an answer: a store key is at most 1,024, and its tags and lengths.
const PLACED_INSTANCE: usize = 1024 + 8;

/// Most bytes of a request that names an instance or an image: three names of 63 characters and
/// an id, or an id and an offset, with room to spare.
const REQUEST: usize = 512;

/// One bound per message type: `(type, its name in console.proto, most bytes)`.
macro_rules! bounds {
    ($($t:ident => $max:expr,)*) => {
        /// The name of every message type that has a bound, as `console.proto` names it.
        pub const BOUNDED: &[&str] = &[$(stringify!($t)),*];

        /// The most bytes a message of type `U` may have to be decoded; `None`: not a message
        /// of a call, refused whole.
        pub fn max_bytes<U: 'static>() -> Option<usize> {
            let t = TypeId::of::<U>();
            $(if t == TypeId::of::<v1::$t>() { return Some($max); })*
            None
        }
    };
}

bounds! {
    OutputRequest => REQUEST,
    // A piece of 4,096 bytes and its tag and length (3).
    OutputPart => CHUNK + 3,
    Typed => CHUNK + 3,
    Shown => CHUNK + 3,
    InstancesOnRequest => MAX_NODES * NAME,
    InstancesOnPart => NAME + PLACED * PLACED_INSTANCE + 8,
    FinishedRequest => REQUEST,
    // The tag and the length of 1 MiB (4).
    FinishedPart => UPLOAD_CHUNK + 4,
}

/// prost's codec, with [`max_bytes`] checked before decoding: the codec of the channel's services.
#[derive(Debug, Clone, Copy)]
pub struct ConsoleCodec<T, U>(PhantomData<(T, U)>);

impl<T, U> Default for ConsoleCodec<T, U> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<T, U> Codec for ConsoleCodec<T, U>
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
    tonic::include_proto!("torngat.console.v1");
}

// Names a client chose, a console's content and an upload's: never shown, lengths only.

impl fmt::Debug for v1::Instance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Instance(<not shown>)")
    }
}

impl fmt::Debug for v1::InstancesOnRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InstancesOnRequest({} nodes)", self.nodes.len())
    }
}

impl fmt::Debug for v1::InstancesOnPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use v1::instances_on_part::Part;
        match &self.part {
            Some(Part::Total(n)) => write!(f, "InstancesOnPart({n})"),
            Some(Part::Unknown(_)) => f.write_str("InstancesOnPart(unknown)"),
            Some(Part::Placed(p)) => write!(f, "InstancesOnPart({p:?})"),
            None => f.write_str("InstancesOnPart(unset)"),
        }
    }
}

impl fmt::Debug for v1::Placed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Placed({} instances)", self.instances.len())
    }
}

impl fmt::Debug for v1::PlacedInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlacedInstance(<not shown>)")
    }
}

/// `what(<n> bytes)`, or `what` with `other` for a variant that carries none.
fn sized(
    f: &mut fmt::Formatter<'_>,
    what: &str,
    data: Option<&Vec<u8>>,
    other: &dyn fmt::Debug,
) -> fmt::Result {
    match data {
        Some(d) => write!(f, "{what}({} bytes)", d.len()),
        None => write!(f, "{what}({other:?})"),
    }
}

impl fmt::Debug for v1::OutputPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use v1::output_part::Part;
        match &self.part {
            Some(Part::Data(d)) => sized(f, "OutputPart", Some(d), &()),
            Some(Part::Size(n)) => sized(f, "OutputPart", None, n),
            Some(Part::Refused(r)) => sized(f, "OutputPart", None, r),
            None => sized(f, "OutputPart", None, &"unset"),
        }
    }
}

impl fmt::Debug for v1::Typed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use v1::typed::Message;
        match &self.message {
            Some(Message::Data(d)) => sized(f, "Typed", Some(d), &()),
            Some(Message::Open(o)) => sized(f, "Typed", None, o),
            None => sized(f, "Typed", None, &"unset"),
        }
    }
}

impl fmt::Debug for v1::Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use v1::shown::Message;
        match &self.message {
            Some(Message::Data(d)) => sized(f, "Shown", Some(d), &()),
            Some(Message::Refused(r)) => sized(f, "Shown", None, r),
            Some(Message::Opened(_)) => sized(f, "Shown", None, &"opened"),
            None => sized(f, "Shown", None, &"unset"),
        }
    }
}

impl fmt::Debug for v1::FinishedPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use v1::finished_part::Part;
        match &self.part {
            Some(Part::Data(d)) => sized(f, "FinishedPart", Some(d), &()),
            Some(Part::Opening(o)) => sized(f, "FinishedPart", None, o),
            None => sized(f, "FinishedPart", None, &"unset"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The largest message of each kind fits its bound; one byte of content more does not.
    #[test]
    fn a_full_piece_fits_its_bound() {
        let typed = |n| v1::Typed {
            message: Some(v1::typed::Message::Data(vec![0xff; n])),
        };
        let shown = |n| v1::Shown {
            message: Some(v1::shown::Message::Data(vec![0xff; n])),
        };
        let output = |n| v1::OutputPart {
            part: Some(v1::output_part::Part::Data(vec![0xff; n])),
        };
        let part = |n| v1::FinishedPart {
            part: Some(v1::finished_part::Part::Data(vec![0xff; n])),
        };
        let bound = |b: Option<usize>| b.expect("bound");
        for more in [0, 1] {
            let fits = more == 0;
            let is = |len: usize, b| assert_eq!(len <= bound(b), fits, "{len} {b:?}");
            is(typed(CHUNK + more).encoded_len(), max_bytes::<v1::Typed>());
            is(shown(CHUNK + more).encoded_len(), max_bytes::<v1::Shown>());
            is(
                output(CHUNK + more).encoded_len(),
                max_bytes::<v1::OutputPart>(),
            );
            is(
                part(UPLOAD_CHUNK + more).encoded_len(),
                max_bytes::<v1::FinishedPart>(),
            );
        }
        let longest = v1::Instance {
            org: "a".repeat(63),
            project: "a".repeat(63),
            name: "a".repeat(63),
            uid: Some(vec![0xff; 16]),
        };
        let open = v1::Open {
            instance: Some(longest.clone()),
            may_type: true,
        };
        assert!(open.encoded_len() + 3 <= bound(max_bytes::<v1::Typed>()));
        let output = v1::OutputRequest {
            instance: Some(longest),
            max_bytes: u32::MAX,
        };
        assert!(output.encoded_len() <= bound(max_bytes::<v1::OutputRequest>()));
        let nodes = v1::InstancesOnRequest {
            nodes: vec!["a".repeat(63); MAX_NODES],
        };
        assert!(nodes.encoded_len() <= bound(max_bytes::<v1::InstancesOnRequest>()));
        let one = v1::PlacedInstance {
            key: "a".repeat(1024),
            has_disks: true,
        };
        let placed = v1::InstancesOnPart {
            part: Some(v1::instances_on_part::Part::Placed(v1::Placed {
                node: "a".repeat(63),
                instances: vec![one; PLACED],
            })),
        };
        assert!(placed.encoded_len() <= bound(max_bytes::<v1::InstancesOnPart>()));
        assert_eq!(max_bytes::<v1::Unit>(), None);
    }

    /// No content and no name is shown by the `Debug` of a message.
    #[test]
    fn channel_messages_never_show_content_or_names() {
        const SECRET: &str = "hunter2";
        let instance = v1::Instance {
            org: SECRET.into(),
            project: SECRET.into(),
            name: SECRET.into(),
            uid: None,
        };
        let data = SECRET.as_bytes().to_vec();
        let placed = v1::PlacedInstance {
            key: SECRET.into(),
            has_disks: true,
        };
        let on = v1::Placed {
            node: SECRET.into(),
            instances: vec![placed.clone()],
        };
        let nodes = vec![SECRET.into()];
        for d in [
            format!("{placed:?} {on:?}"),
            format!("{:?}", v1::InstancesOnRequest { nodes }),
            format!(
                "{:?}",
                v1::InstancesOnPart {
                    part: Some(v1::instances_on_part::Part::Placed(on))
                }
            ),
            format!(
                "{:?}",
                v1::OutputRequest {
                    instance: Some(instance.clone()),
                    max_bytes: 9
                }
            ),
            format!(
                "{:?}",
                v1::Typed {
                    message: Some(v1::typed::Message::Open(v1::Open {
                        instance: Some(instance),
                        may_type: true
                    }))
                }
            ),
            format!(
                "{:?}",
                v1::Typed {
                    message: Some(v1::typed::Message::Data(data.clone()))
                }
            ),
            format!(
                "{:?}",
                v1::Shown {
                    message: Some(v1::shown::Message::Data(data.clone()))
                }
            ),
            format!(
                "{:?}",
                v1::OutputPart {
                    part: Some(v1::output_part::Part::Data(data.clone()))
                }
            ),
            format!(
                "{:?}",
                v1::FinishedPart {
                    part: Some(v1::finished_part::Part::Data(data))
                }
            ),
        ] {
            assert!(!d.contains(SECRET) && !d.contains("104, 117"), "{d}");
        }
    }
}
