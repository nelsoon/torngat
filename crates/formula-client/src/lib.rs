//! How the API asks the formula program (#561): a program of its own, on the same machine, that can
//! read and write nothing, and that alone parses and runs the formulas that customers write.
//!
//! The protocol, version 1, is ours and small, so that another program can stand behind it:
//!
//! - a local stream socket, frames of four bytes of length (big endian) and a JSON body
//!   ([`frame`]);
//! - `hello` once on each connection, both ways, then one request at a time ([`message`]). Fields
//!   that are not known are refused on both sides, and whole numbers are exact;
//! - at most [`CONNECTIONS`] requests at once, and [`ANSWER_WITHIN`] for each ([`client`]).
//!
//! It is asked about custom constraints (#561), and about the conditions of role bindings and deny rules
//! (#559, #560). A program serves the views of the one or of the other, and a [`Formulas`] is of one.
//!
//! The program is not trusted beyond the truth of a formula: whatever it says that is not in the
//! protocol fails the whole call, and only a clear `true` passes ([`Evaluated::passes`]). None of
//! its words are for a customer: a failure is one of a closed list of reasons ([`Reason`]), and the name
//! that it gives itself is for the operator.

#![forbid(unsafe_code)]

pub mod client;
mod condition;
pub mod frame;
pub mod message;

pub use client::{ANSWER_WITHIN, Answered, CONNECTIONS, CallError, Down, Formulas};
pub use message::{
    Checked, CheckedCondition, Evaluated, MAX_CONDITIONS, MAX_CONDITIONS_CHECKED, MAX_FORMULAS,
    MAX_INPUT, MeasuredCondition, NamedTag, PROTOCOL, Reason,
};
