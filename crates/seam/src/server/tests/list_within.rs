//! `List` within a bound of bytes (#555): the same in one process and across the socket.

use torngat_store::{Listed, MAX_LIST_BYTES};

use super::read_set::forms;
use super::*;

const LARGE: usize = 900 << 10;

/// Seven rows under `compute/l`, of about `LARGE` bytes, but for the third, which is small.
async fn seven(s: &Served) {
    for i in 0..7 {
        let len = if i == 2 { 1 } else { LARGE };
        let put = s.store.put(at(i), vec![7; len], Precondition::None);
        put.await.unwrap();
    }
}

fn at(i: usize) -> Key {
    key(&format!("compute/l/{i}"))
}

fn names(listed: &Listed) -> Vec<&str> {
    let names = listed.rows.iter().map(|(k, _)| k.as_str());
    names.map(|k| k.rsplit('/').next().unwrap()).collect()
}

/// A listing ends at the first of its bounds, and says whether a row follows. Its first row is given
/// however large it is, and a list that goes on after the last one gives each once, whatever the
/// bounds.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_ends_at_a_bound_and_says_so() {
    let s = serve(With::default()).await;
    seven(&s).await;
    let all = prefix("compute/l");
    let row = at(0).as_str().len() + LARGE;
    let whole = s.store.list(&all, None, 100).await.unwrap();
    for seam in forms(&s).await {
        let list = async |after: Option<Key>, limit, bytes| {
            let listed = seam.list_within(&all, after.as_ref(), limit, bytes);
            listed.await.unwrap()
        };
        for (limit, bytes, given, more) in [
            (100, 0, &["0"][..], true),
            (100, 1, &["0"], true),
            (100, 2 * row - 1, &["0"], true),
            (100, 2 * row, &["0", "1"], true),
            (2, usize::MAX, &["0", "1"], true),
            (0, usize::MAX, &[], true),
        ] {
            let listed = list(None, limit, bytes).await;
            assert_eq!(names(&listed), given, "{limit} rows, {bytes} bytes");
            assert_eq!(listed.more, more, "{limit} rows, {bytes} bytes");
        }
        // The last row at the bounds exactly: nothing follows.
        for (limit, bytes) in [(2, usize::MAX), (100, 2 * row), (2, 2 * row)] {
            let listed = list(Some(at(4)), limit, bytes).await;
            assert_eq!((names(&listed), listed.more), (vec!["5", "6"], false));
        }
        assert_eq!(
            list(Some(at(6)), 100, 1).await,
            Listed {
                rows: vec![],
                more: false
            }
        );
        for (limit, bytes) in [(1, usize::MAX), (3, usize::MAX), (100, 1), (100, 2 * row)] {
            let (mut found, mut after) = (Vec::new(), None);
            loop {
                let listed = list(after, limit, bytes).await;
                found.extend(listed.rows);
                after = found.last().map(|(k, _)| k.clone());
                if !listed.more {
                    break;
                }
            }
            assert!(found == whole, "{limit} rows, {bytes} bytes");
        }
    }
}

/// Whatever its caller asks for, a listing within a bound of bytes has at most the store's.
#[tokio::test(flavor = "multi_thread")]
async fn the_bytes_a_caller_asks_for_are_capped() {
    let s = serve(With::default()).await;
    seven(&s).await;
    let all = prefix("compute/l");
    for seam in forms(&s).await {
        let listed = seam.list_within(&all, None, usize::MAX, usize::MAX);
        let listed = listed.await.unwrap();
        // Four large ones and the small one: a fifth large one would be over.
        assert_eq!(names(&listed), ["0", "1", "2", "3", "4"]);
        assert!(listed.more);
        let bytes = listed
            .rows
            .iter()
            .map(|(k, v)| k.as_str().len() + v.value.len());
        assert!(bytes.sum::<usize>() <= MAX_LIST_BYTES);
    }
}
