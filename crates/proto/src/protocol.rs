//! The control protocol number: which numbers of the control protocol (`Control` of
//! `proto/control.proto`) a node and a controller speak, and the rule of the two numbers.
//!
//! A release speaks two numbers: its own and the one before it. This release is number
//! [`CONTROL_PROTOCOL`] and speaks down to [`CONTROL_PROTOCOL_OLDEST`] (0: "none", a release from
//! before numbers, whose messages carry no number and read as 0). Each side announces both; the
//! session is spoken in the highest number both speak ([`agree`]). With none in common the
//! controller refuses the node ([`refusal`]), and the node reads that refusal ([`refused_by`]).
//!
//! **Frozen from number 1:** the refusal's code, its metadata names and their decimal values, and
//! how a node reads them. A later release can only improve its own side.
//!
//! Not the peer protocol (`torngat_peer::PEER_PROTOCOL`, between the store's members) nor the
//! local protocol (`torngat_local::PROTOCOL`, one node's agent and controller program): the three
//! share no constant and no function.

use tonic::{Code, Status};

/// This release's control protocol number.
pub const CONTROL_PROTOCOL: u32 = 1;

/// The oldest control protocol number this release speaks: 0, a release from before numbers.
pub const CONTROL_PROTOCOL_OLDEST: u32 = 0;

/// The largest control protocol number of its form (the bound of a node's peer protocol number).
pub const MAX_CONTROL_PROTOCOL: u32 = 1024;

/// Response metadata of a refusal for the control protocol: the controller's own number.
/// Present (with [`PROTOCOL_OLDEST`]) only on that refusal: it is its marker.
pub const PROTOCOL: &str = "torngat-control-protocol";

/// Response metadata of a refusal for the control protocol: the oldest number the controller
/// speaks.
pub const PROTOCOL_OLDEST: &str = "torngat-control-protocol-oldest";

/// The message of a refusal for numbers that are not of their form (`INVALID_ARGUMENT`).
pub const NOT_OF_FORM: &str = "control protocol numbers not of their form";

/// The control protocol numbers one side speaks: its own and the oldest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Speaks {
    pub own: u32,
    pub oldest: u32,
}

impl Speaks {
    /// A side that announces no number: a release from before numbers.
    pub const NONE: Speaks = Speaks { own: 0, oldest: 0 };

    /// This release's numbers.
    pub const THIS_RELEASE: Speaks = Speaks {
        own: CONTROL_PROTOCOL,
        oldest: CONTROL_PROTOCOL_OLDEST,
    };

    /// The numbers as announced, if they are of their form: `oldest <= own <= 1024`.
    pub fn checked(own: u32, oldest: u32) -> Result<Speaks, NotOfForm> {
        let s = Speaks { own, oldest };
        if oldest <= own && own <= MAX_CONTROL_PROTOCOL {
            Ok(s)
        } else {
            Err(NotOfForm(s))
        }
    }

    /// What a message says of this side, for the fixed messages: `who` is "node" or
    /// "controller".
    fn said(self, who: &str) -> String {
        if self == Speaks::NONE {
            format!("this {who} announces no number (a release before protocol numbers)")
        } else if self.oldest == 0 {
            format!("this {who} speaks {} (and none before it)", self.own)
        } else {
            format!(
                "this {who} speaks {} and accepts {} to {}",
                self.own, self.oldest, self.own
            )
        }
    }
}

impl std::fmt::Display for Speaks {
    /// `none`, `1 (and none before it)`, `2 to 3`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if *self == Speaks::NONE {
            f.write_str("none")
        } else if self.oldest == 0 {
            write!(f, "{} (and none before it)", self.own)
        } else {
            write!(f, "{} to {}", self.oldest, self.own)
        }
    }
}

/// Numbers that are not of their form (the oldest above the own, or the own above
/// [`MAX_CONTROL_PROTOCOL`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{NOT_OF_FORM}: own {}, oldest {}", .0.own, .0.oldest)]
pub struct NotOfForm(pub Speaks);

/// Two sides that share no number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("control protocol: no number in common ({a} and {b})")]
pub struct Gap {
    pub a: Speaks,
    pub b: Speaks,
}

/// The session number of two sides: the lower of their own numbers, if it is not below either
/// side's oldest. 0 is "none": the wire of a release before numbers. Symmetric; no arithmetic on a
/// received value, so no number can make it overflow.
pub fn agree(a: Speaks, b: Speaks) -> Result<u32, Gap> {
    let n = a.own.min(b.own);
    if n >= a.oldest && n >= b.oldest {
        Ok(n)
    } else {
        Err(Gap { a, b })
    }
}

/// Which side a refusal tells to update: the one whose own number is the lower.
fn update(node: Speaks, controller: Speaks) -> &'static str {
    if node.own < controller.own {
        "update this node"
    } else {
        "update this controller"
    }
}

/// The controller's refusal of a node that shares no number with it: `FAILED_PRECONDITION`, the
/// controller's own numbers in [`PROTOCOL`] and [`PROTOCOL_OLDEST`], and a fixed message of
/// numbers only (a node of any release prints it). `node` is of its form (checked before).
pub fn refusal(controller: Speaks, node: Speaks) -> Status {
    let mut s = Status::failed_precondition(format!(
        "control protocol: {}; {}: {}",
        node.said("node"),
        controller.said("controller"),
        update(node, controller)
    ));
    let md = s.metadata_mut();
    md.insert(PROTOCOL, controller.own.into());
    md.insert(PROTOCOL_OLDEST, controller.oldest.into());
    s
}

/// The controller's numbers, if `status` is its refusal for the control protocol
/// (`FAILED_PRECONDITION` with both [`PROTOCOL`] and [`PROTOCOL_OLDEST`], each once, decimal
/// digits only, of their form). Anything else is not that refusal: a plain failure.
pub fn refused_by(status: &Status) -> Option<Speaks> {
    if status.code() != Code::FailedPrecondition {
        return None;
    }
    let md = status.metadata();
    let number = |k: &str| {
        let mut values = md.get_all(k).iter();
        let v = values.next()?.to_str().ok()?;
        if values.next().is_some()
            || v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        v.parse::<u32>().ok()
    };
    Speaks::checked(number(PROTOCOL)?, number(PROTOCOL_OLDEST)?).ok()
}

/// Why a node does not speak with a controller for the control protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    /// No number in common.
    #[error("control protocol: no number in common: {}; {}: {}",
        .node.said("node"), .controller.said("controller"), update(*.node, *.controller))]
    Gap { node: Speaks, controller: Speaks },
    /// The controller's numbers are not of their form.
    #[error("control protocol: this controller's {0}")]
    Form(NotOfForm),
}

impl Mismatch {
    /// The node's view of the controller's numbers `controller` (as announced): of their form and
    /// sharing a number with `node`, the session number.
    pub fn check(node: Speaks, own: u32, oldest: u32) -> Result<u32, Mismatch> {
        let controller = Speaks::checked(own, oldest).map_err(Mismatch::Form)?;
        agree(node, controller).map_err(|_| Mismatch::Gap { node, controller })
    }

    /// Whether the node is the side to update (else the controller, or no side: a bad form).
    pub fn node_is_older(&self) -> bool {
        matches!(self, Mismatch::Gap { node, controller } if node.own < controller.own)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::v1::{RegisterRequest, RegisterResponse, Start, SyncUp};
    use prost::Message;

    /// `own`/`oldest` of a release at number `n`, as the rule makes them: 1 speaks "none" too.
    fn release(n: u32) -> Speaks {
        match n {
            0 => Speaks::NONE,
            n => Speaks {
                own: n,
                oldest: n - 1,
            },
        }
    }

    #[test]
    fn every_pair_of_numbers_agrees_as_the_rule_says() {
        assert_eq!(release(1), Speaks::THIS_RELEASE);
        for a in 0..=4 {
            for b in 0..=4 {
                let (x, y) = (release(a), release(b));
                let got = agree(x, y);
                // Symmetric.
                assert_eq!(got.is_ok(), agree(y, x).is_ok(), "{a} {b}");
                // The table of the rule: one apart or equal is served in the lower number, two
                // apart or more is refused ("none" is the number before 1).
                if a.abs_diff(b) <= 1 {
                    assert_eq!(got, Ok(a.min(b)), "{a} {b}");
                } else {
                    assert_eq!(got, Err(Gap { a: x, b: y }), "{a} {b}");
                }
            }
        }
        // No panic, and an answer as the rule says, at 0 and at the bound.
        let top = release(MAX_CONTROL_PROTOCOL);
        assert_eq!(agree(top, top), Ok(MAX_CONTROL_PROTOCOL));
        assert_eq!(agree(top, release(MAX_CONTROL_PROTOCOL - 1)), Ok(1023));
        assert!(agree(top, Speaks::NONE).is_err());
        assert_eq!(agree(Speaks::NONE, Speaks::NONE), Ok(0));
        // Numbers that are not of their form are refused before `agree`, which still does not
        // panic on them.
        let odd = Speaks {
            own: u32::MAX,
            oldest: u32::MAX,
        };
        assert_eq!(agree(odd, odd), Ok(u32::MAX));
        assert!(agree(odd, Speaks::NONE).is_err());
    }

    #[test]
    fn numbers_are_of_their_form_up_to_the_bound_and_the_oldest_not_above_the_own() {
        for (own, oldest) in [(0, 0), (1, 0), (1, 1), (3, 2), (1024, 0), (1024, 1024)] {
            assert_eq!(Speaks::checked(own, oldest), Ok(Speaks { own, oldest }));
        }
        for (own, oldest) in [(0, 1), (1, 2), (1025, 0), (1025, 1024), (u32::MAX, 0)] {
            let s = Speaks { own, oldest };
            assert_eq!(Speaks::checked(own, oldest), Err(NotOfForm(s)));
        }
    }

    #[test]
    fn the_refusal_names_the_controllers_numbers_and_a_fixed_message() {
        let s = refusal(release(3), release(1));
        assert_eq!(s.code(), Code::FailedPrecondition);
        assert_eq!(
            s.message(),
            "control protocol: this node speaks 1 (and none before it); this controller speaks 3 \
             and accepts 2 to 3: update this node"
        );
        assert_eq!(s.metadata().get(PROTOCOL).unwrap(), "3");
        assert_eq!(s.metadata().get(PROTOCOL_OLDEST).unwrap(), "2");
        assert_eq!(refused_by(&s), Some(release(3)));
        let s = refusal(release(2), Speaks::NONE);
        assert_eq!(
            s.message(),
            "control protocol: this node announces no number (a release before protocol \
             numbers); this controller speaks 2 and accepts 1 to 2: update this node"
        );
        let s = refusal(release(1), release(3));
        assert!(s.message().ends_with(": update this controller"), "{s:?}");
        assert_eq!(refused_by(&s), Some(release(1)));
    }

    /// What the node takes for the refusal: only the marker of its form, else a plain failure.
    #[test]
    fn a_refusal_marker_not_of_its_form_is_not_taken() {
        let with = |code: Code, pairs: &[(&'static str, &str)]| {
            let mut s = Status::new(code, "refused");
            for (k, v) in pairs {
                s.metadata_mut().append(*k, v.parse().unwrap());
            }
            s
        };
        let fp = Code::FailedPrecondition;
        assert_eq!(
            refused_by(&with(fp, &[(PROTOCOL, "3"), (PROTOCOL_OLDEST, "2")])),
            Some(release(3))
        );
        for bad in [
            with(
                Code::Unavailable,
                &[(PROTOCOL, "3"), (PROTOCOL_OLDEST, "2")],
            ),
            with(
                Code::InvalidArgument,
                &[(PROTOCOL, "3"), (PROTOCOL_OLDEST, "2")],
            ),
            with(fp, &[]),
            with(fp, &[(PROTOCOL, "3")]),
            with(fp, &[(PROTOCOL_OLDEST, "2")]),
            with(fp, &[(PROTOCOL, "three"), (PROTOCOL_OLDEST, "2")]),
            with(fp, &[(PROTOCOL, "+3"), (PROTOCOL_OLDEST, "2")]),
            with(fp, &[(PROTOCOL, " 3"), (PROTOCOL_OLDEST, "2")]),
            with(fp, &[(PROTOCOL, ""), (PROTOCOL_OLDEST, "2")]),
            with(fp, &[(PROTOCOL, "-1"), (PROTOCOL_OLDEST, "0")]),
            with(fp, &[(PROTOCOL, "1025"), (PROTOCOL_OLDEST, "2")]),
            with(fp, &[(PROTOCOL, "4294967296"), (PROTOCOL_OLDEST, "0")]),
            with(
                fp,
                &[(PROTOCOL, "99999999999999999999"), (PROTOCOL_OLDEST, "0")],
            ),
            with(fp, &[(PROTOCOL, "2"), (PROTOCOL_OLDEST, "3")]),
            with(
                fp,
                &[(PROTOCOL, "3"), (PROTOCOL, "3"), (PROTOCOL_OLDEST, "2")],
            ),
            with(
                fp,
                &[
                    (PROTOCOL, "3"),
                    (PROTOCOL_OLDEST, "2"),
                    (PROTOCOL_OLDEST, "1"),
                ],
            ),
        ] {
            assert_eq!(refused_by(&bad), None, "{bad:?}");
        }
        // The api_version refusal of every release carries no marker.
        assert_eq!(
            refused_by(&Status::failed_precondition("api_version mismatch")),
            None
        );
    }

    #[test]
    fn a_node_checks_the_controllers_numbers() {
        let me = Speaks::THIS_RELEASE;
        assert_eq!(Mismatch::check(me, 0, 0), Ok(0));
        assert_eq!(Mismatch::check(me, 1, 0), Ok(1));
        assert_eq!(Mismatch::check(me, 2, 1), Ok(1));
        let gap = Mismatch::check(me, 3, 2).unwrap_err();
        assert!(gap.node_is_older());
        assert_eq!(
            gap.to_string(),
            "control protocol: no number in common: this node speaks 1 (and none before it); \
             this controller speaks 3 and accepts 2 to 3: update this node"
        );
        let older = Mismatch::check(release(3), 1, 0).unwrap_err();
        assert!(!older.node_is_older());
        assert!(older.to_string().ends_with("update this controller"));
        let form = Mismatch::check(me, 1025, 0).unwrap_err();
        assert_eq!(
            form,
            Mismatch::Form(NotOfForm(Speaks {
                own: 1025,
                oldest: 0
            }))
        );
        assert!(!form.node_is_older());
        assert!(form.to_string().contains(NOT_OF_FORM), "{form}");
    }

    // ---------- the wire of the release before numbers ----------

    /// `RegisterRequest` as the release before numbers defined it.
    #[derive(Clone, PartialEq, prost::Message)]
    struct PreviousRegisterRequest {
        #[prost(string, tag = "1")]
        api_version: String,
        #[prost(bytes = "vec", tag = "2")]
        node_status_json: Vec<u8>,
    }

    /// `RegisterResponse` as the release before numbers defined it: empty.
    #[derive(Clone, PartialEq, prost::Message)]
    struct PreviousRegisterResponse {}

    /// `SyncUp` as the release before numbers defined it (`Held` left out).
    #[derive(Clone, PartialEq, prost::Message)]
    struct PreviousSyncUp {
        #[prost(string, tag = "1")]
        api_version: String,
        #[prost(bool, tag = "3")]
        last: bool,
        #[prost(bytes = "vec", tag = "4")]
        history: Vec<u8>,
        #[prost(int32, repeated, tag = "5")]
        kinds: Vec<i32>,
    }

    /// `Start` as the release before numbers defined it.
    #[derive(Clone, PartialEq, prost::Message)]
    struct PreviousStart {
        #[prost(bytes = "vec", tag = "1")]
        history: Vec<u8>,
        #[prost(uint64, tag = "2")]
        stream: u64,
    }

    /// Known-answer bytes of the release before numbers, read as "none", and this release's
    /// messages read by that release's descriptors without loss. Vectors are only ever added.
    #[test]
    fn messages_of_the_release_before_numbers_read_as_none_known_answer() {
        // RegisterRequest { api_version: "v1alpha1", node_status_json: "{}" }.
        let register: &[u8] = b"\x0a\x08v1alpha1\x12\x02{}";
        let r = RegisterRequest::decode(register).unwrap();
        assert_eq!((r.protocol, r.protocol_oldest), (0, 0));
        assert_eq!(r.api_version, "v1alpha1");
        assert_eq!(r.node_status_json, b"{}");
        // RegisterResponse {}: no byte.
        let a = RegisterResponse::decode(&[][..]).unwrap();
        assert_eq!((a.protocol, a.protocol_oldest), (0, 0));
        // SyncUp { api_version: "v1alpha1", last: true, history: [7], kinds: [1, 9] }.
        let up: &[u8] = b"\x0a\x08v1alpha1\x18\x01\x22\x01\x07\x2a\x02\x01\x09";
        let u = SyncUp::decode(up).unwrap();
        assert_eq!((u.protocol, u.protocol_oldest), (0, 0));
        assert_eq!(
            (u.last, u.history.as_slice(), u.kinds.as_slice()),
            (true, &[7u8][..], &[1, 9][..])
        );
        // Start { history: [1, 2], stream: 5 }.
        let start: &[u8] = b"\x0a\x02\x01\x02\x10\x05";
        let s = Start::decode(start).unwrap();
        assert_eq!((s.protocol, s.protocol_oldest), (0, 0));
        assert_eq!((s.history.as_slice(), s.stream), (&[1u8, 2][..], 5));

        // This release's messages, with the numbers, read by the previous descriptors.
        let mine = RegisterRequest {
            api_version: "v1alpha1".into(),
            node_status_json: b"{}".to_vec(),
            protocol: 1,
            protocol_oldest: 0,
        };
        let bytes = mine.encode_to_vec();
        // The added fields come after the old ones; the old ones keep their bytes.
        assert_eq!(&bytes[..register.len()], register);
        assert_eq!(
            PreviousRegisterRequest::decode(bytes.as_slice()).unwrap(),
            PreviousRegisterRequest {
                api_version: "v1alpha1".into(),
                node_status_json: b"{}".to_vec(),
            }
        );
        let answer = RegisterResponse {
            protocol: 3,
            protocol_oldest: 2,
            ..Default::default()
        };
        assert_eq!(answer.encode_to_vec(), b"\x08\x03\x10\x02");
        PreviousRegisterResponse::decode(answer.encode_to_vec().as_slice()).unwrap();
        let page = SyncUp {
            api_version: "v1alpha1".into(),
            last: true,
            history: vec![7],
            kinds: vec![1, 9],
            protocol: 2,
            protocol_oldest: 1,
            ..Default::default()
        };
        let bytes = page.encode_to_vec();
        assert_eq!(&bytes[..up.len()], up);
        assert_eq!(&bytes[up.len()..], b"\x30\x02\x38\x01");
        let read = PreviousSyncUp::decode(bytes.as_slice()).unwrap();
        assert_eq!(
            (read.last, read.history, read.kinds),
            (true, vec![7], vec![1, 9])
        );
        let st = Start {
            history: vec![1, 2],
            stream: 5,
            protocol: 1,
            protocol_oldest: 0,
        };
        let bytes = st.encode_to_vec();
        // 0 is not sent (proto3): a controller at 1 sends one byte pair more than before.
        assert_eq!(bytes, b"\x0a\x02\x01\x02\x10\x05\x18\x01");
        assert_eq!(
            PreviousStart::decode(bytes.as_slice()).unwrap(),
            PreviousStart {
                history: vec![1, 2],
                stream: 5
            }
        );
    }

    /// How the vendored prost (0.14.6) reads a varint longer than 32 bits into a `uint32` field: it
    /// keeps the low 32 bits (`value as u32`, its `varint!` macro); a varint longer than 10 bytes
    /// does not decode. So a hostile number can only be some `u32`, which the form check and
    /// `agree` then judge.
    #[test]
    fn an_over_long_varint_into_a_uint32_keeps_its_low_32_bits() {
        // RegisterResponse field 1 (protocol), varint 2^32 + 1: 10 bytes are not needed, 5 are.
        let mut five = vec![0x08];
        prost::encoding::encode_varint((1u64 << 32) + 1, &mut five);
        assert_eq!(
            RegisterResponse::decode(five.as_slice()).unwrap().protocol,
            1
        );
        // 2^32 + 1025: the low bits are a number not of its form.
        let mut b = vec![0x08];
        prost::encoding::encode_varint((1u64 << 32) + 1025, &mut b);
        let got = RegisterResponse::decode(b.as_slice()).unwrap();
        assert_eq!(got.protocol, 1025);
        assert!(Speaks::checked(got.protocol, 0).is_err());
        // A 10-byte varint (u64::MAX): u32::MAX.
        let mut ten = vec![0x08];
        prost::encoding::encode_varint(u64::MAX, &mut ten);
        assert_eq!(ten.len(), 11);
        assert_eq!(
            RegisterResponse::decode(ten.as_slice()).unwrap().protocol,
            u32::MAX
        );
        // Padded to 10 bytes with continuation bits (1, written long).
        let padded = [
            0x08, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        assert_eq!(RegisterResponse::decode(&padded[..]).unwrap().protocol, 1);
        // 11 bytes of varint: refused by the codec.
        let eleven = [
            0x08, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        assert!(RegisterResponse::decode(&eleven[..]).is_err());
        // The same in the node's fields, as the controller reads them.
        let mut up = vec![0x30];
        prost::encoding::encode_varint(u64::MAX, &mut up);
        assert_eq!(SyncUp::decode(up.as_slice()).unwrap().protocol, u32::MAX);
        let mut reg = vec![0x18];
        prost::encoding::encode_varint((7u64 << 32) + 2, &mut reg);
        assert_eq!(RegisterRequest::decode(reg.as_slice()).unwrap().protocol, 2);
    }
}
