//! The client's reading of answers (#144 S2-5b): what is not an answer is an unknown outcome.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// A write's answer that decodes but does not convert (unset, a failure of a kind this version
/// does not know) is an unknown outcome, never a refusal and never done.
#[test]
fn an_answer_that_does_not_convert_is_an_unknown_outcome() {
    use v1::write_answer::Answer;
    let answer = |a| v1::WriteAnswer { answer: a };
    assert!(matches!(
        write_answer(answer(None)),
        Err(StoreError::Unavailable)
    ));
    assert!(matches!(
        write_answer(answer(Some(Answer::Failed(v1::StoreFailure {
            kind: None
        })))),
        Err(StoreError::Unavailable)
    ));
    // A refusal and a revision are read as themselves.
    assert!(matches!(
        write_answer(answer(Some(Answer::Failed(
            StoreError::Refused("no".into()).to_wire()
        )))),
        Err(StoreError::Refused(m)) if m == "no"
    ));
    assert_eq!(write_answer(answer(Some(Answer::Revision(7)))).unwrap(), 7);
}

/// A status in place of an answer is an unknown outcome; the server's refusal of the protocol
/// number is also a fault the program ends on (spec E19), and no other status is.
#[test]
fn the_version_s_refusal_is_a_fault() {
    let fault = tokio::sync::watch::Sender::new(None);
    for status in [
        Status::unavailable("gone"),
        Status::permission_denied("no"),
        Status::resource_exhausted("full"),
        Status::invalid_argument("bad"),
    ] {
        assert!(matches!(lost(&fault, &status), StoreError::Unavailable));
        assert_eq!(*fault.borrow(), None);
    }
    assert!(matches!(
        lost(&fault, &Status::failed_precondition("protocol 2 only")),
        StoreError::Unavailable
    ));
    assert_eq!(
        *fault.borrow(),
        Some(Fault::Version("protocol 2 only".into()))
    );
}

/// S2-5d: a `FAILED_PRECONDITION` whose text starts with [`OTHER_STORE`] is the store's refusal,
/// [`Fault::OtherStore`]; any other is the version's, [`Fault::Version`]; both an unknown outcome.
#[test]
fn the_store_s_refusal_is_a_fault_of_its_own() {
    let text = format!("{OTHER_STORE}this seam server serves 07.1");
    for (message, want) in [
        (text.clone(), Fault::OtherStore(text)),
        (
            format!("protocol 4 only; {OTHER_STORE}"),
            Fault::Version(format!("protocol 4 only; {OTHER_STORE}")),
        ),
        (
            "another stor".to_owned(),
            Fault::Version("another stor".into()),
        ),
    ] {
        let fault = tokio::sync::watch::Sender::new(None);
        assert!(matches!(
            lost(&fault, &Status::failed_precondition(message)),
            StoreError::Unavailable
        ));
        assert_eq!(*fault.borrow(), Some(want));
    }
}

/// The client's files reach no store: every answer comes from the server, whose handle holds the
/// lists (the server's side: `the_server_holds_no_list_and_no_rule`). Outside comments, no file
/// names `torngat_store::Store`, `Store::` or `.raft()`, and no import from `torngat_store`
/// names `Store`, also in a list over several lines.
#[test]
fn the_client_holds_no_store() {
    let (files, found) = crate::tests::scan(
        "src/client",
        &["torngat_store::Store", "Store::", ".raft()"],
    );
    assert!(found.is_empty(), "{found:#?}");
    // `mod.rs`, `watch.rs`, `operations.rs` (S2-5c) and `relay.rs` (S2-6b).
    assert_eq!(files, 4);
}

/// A view that does not convert is no view: the client then fails closed.
#[test]
fn a_view_that_does_not_convert_is_no_view() {
    let state = |node: Option<&str>, address: Option<&str>| v1::ViewState {
        leader: Some(1),
        leader_node: node.map(Into::into),
        leader_address: address.map(Into::into),
        ..Default::default()
    };
    assert!(Seen::from_wire(state(Some("n1"), Some("127.0.0.1:7000"))).is_some());
    assert!(Seen::from_wire(state(None, None)).is_some());
    assert!(Seen::from_wire(state(Some("n1"), None)).is_none());
    assert!(Seen::from_wire(state(Some("Not a name"), Some("127.0.0.1:7000"))).is_none());
    assert!(Seen::from_wire(state(Some("n1"), Some("nowhere"))).is_none());
}
