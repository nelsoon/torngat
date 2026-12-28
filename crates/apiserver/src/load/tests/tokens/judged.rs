//! What a person was let in for by a role under a condition, once the condition says something else.

use super::*;
use crate::load::tests::conditions::{Says, cond, open};

impl SignedIn {
    /// Its conditions are judged by a program that says what `says` does.
    pub(super) fn judged_by(&mut self, says: &Says) -> testing::FormulaProgram {
        let says = says.clone();
        let program = self.e.judged_by(move |r| says.of(r));
        self.app = customers(&self.e.st, &self.keys);
        program
    }
}

/// Six seconds, at once.
pub(super) async fn passes() {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
}

/// Owner's decision Q807: a write that was let in by a condition is made on what the condition says then,
/// when it was asked more than five seconds before. False refuses it, and so does no answer: the
/// gate's is not used again. Within that time the write is made, and asks nothing more.
#[tokio::test]
async fn a_write_does_not_rest_on_an_old_answer() {
    let mut s = SignedIn::with_network().await;
    let says = Says::new();
    let program = s.judged_by(&says);
    s.e.grant_under(&web(), "editor", "eve", cond("x")).await;
    let eve = s.signed("eve").await;
    let stored = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap().unwrap();
    for (waits, then, want, asked) in [
        (false, Some(false), 200, 1),
        (true, Some(true), 200, 2),
        (true, Some(false), 403, 2),
        (true, None, 503, 2),
    ] {
        says.now(Some(true));
        let (was, before) = (stored().await, program.asked().len());
        let meanwhile = async || {
            says.now(then);
            if waits {
                passes().await;
            }
        };
        let got = s.patch(&eve, meanwhile).await;
        assert_eq!(got.0, want, "{waits} {then:?}: {}", got.1);
        if want == 503 {
            open(&got);
        }
        assert_eq!(stored().await != was, want == 200, "{waits} {then:?}");
        assert_eq!(program.asked().len() - before, asked, "{waits} {then:?}");
    }
    // One that no condition let in is not decided again.
    let ann = s.signed("ann").await;
    let before = program.asked().len();
    assert_eq!(s.patch(&ann, passes).await.0, 200);
    assert_eq!(program.asked().len(), before);
    s.end().await;
}
