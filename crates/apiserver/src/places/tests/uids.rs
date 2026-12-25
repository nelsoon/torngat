//! The share of one principal in the line that all customers' creates wait in for a uid (#571), on
//! the customers' own handle, whose controller program gives 50 in a second. The clock stands still
//! but while a test waits.

use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use tokio::time::Instant;
use torngat_seam::bounds::{UIDS_A_SECOND, UIDS_WAITED_FOR};
use torngat_store::Store;

use super::*;
use crate::AppState;
use crate::creates::with_new_uid;
use crate::routes::Side;
use crate::testing::{operator, person, service_account, state_of};

const SHARE: usize = MAX_WAIT_FOR_UID as usize;

type Create<'a> = Pin<Box<dyn Future<Output = Result<Uuid, ApiError>> + 'a>>;

struct Env {
    st: AppState,
    store: Store,
    _dir: tempfile::TempDir,
}

impl Env {
    /// The uids of this second are all given: one more is waited for.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = state_of(Side::Tenant, &store, dir.path());
        tokio::time::pause();
        for _ in 0..UIDS_A_SECOND {
            st.seam.new_uid().await.unwrap().used();
        }
        Self {
            st,
            store,
            _dir: dir,
        }
    }

    /// A create of `by` that waits for its uid now.
    fn waits<'a>(&'a self, by: &'a Principal) -> Create<'a> {
        let mut create = self.create(by);
        assert!(begin(&mut create).is_pending());
        create
    }

    fn create<'a>(&'a self, by: &'a Principal) -> Create<'a> {
        Box::pin(with_new_uid(&self.st, by, |uid| async move {
            uid.used();
            Ok(uid.uid())
        }))
    }

    /// How many creates of each principal wait, the fewest first.
    fn waiting(&self) -> Vec<u32> {
        let mut each: Vec<_> = self.st.places.lock().for_uid.values().copied().collect();
        each.sort_unstable();
        each
    }
}

/// Runs `create` until it waits, without the clock.
fn begin(create: &mut Create<'_>) -> Poll<Result<Uuid, ApiError>> {
    create
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

fn is_refused(create: &mut Create<'_>) {
    let answer = begin(create);
    assert!(
        matches!(answer, Poll::Ready(Err(ApiError::NoUid))),
        "{answer:?}"
    );
}

/// The share is half a second of the line, and far from the whole of it.
#[test]
fn a_share_is_half_a_second_of_the_line() {
    assert_eq!(2 * SHARE, UIDS_A_SECOND);
    assert_eq!(10 * SHARE, UIDS_WAITED_FOR);
}

/// One more create than the share is refused at once, whichever of its sessions a person comes with;
/// those that wait get their uids, and then the principal's next one does.
#[tokio::test]
async fn one_principal_holds_at_most_its_share_of_the_uid_line() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    let Principal::User(mut again) = ann.clone() else {
        panic!("a person");
    };
    again.until += Duration::from_secs(60);
    again.groups_are_names = true;
    let again = Principal::User(again);
    let waiting: Vec<_> = (0..SHARE).map(|i| e.waits([&ann, &again][i % 2])).collect();
    assert_eq!(e.waiting(), [MAX_WAIT_FOR_UID]);
    for by in [&ann, &again] {
        is_refused(&mut e.create(by));
    }
    let said = e.st.places.take_summary().unwrap();
    assert_eq!((said.over_uids, said.over_own, said.busy), (2, 0, 0));
    assert_eq!(said.most_refused[0].1, Caller::from(&ann));
    for create in waiting {
        create.await.unwrap();
    }
    assert_eq!(e.waiting(), [0; 0], "no count is kept at zero");
    e.create(&ann).await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// While one principal's share is taken, every other one waits behind it and gets its uid with the next
/// second's, not a later one's: a person of its name at another provider, a service account, an
/// administrator key.
#[tokio::test]
async fn another_principal_is_served_meanwhile() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    let from = Instant::now();
    let hers: Vec<_> = (0..SHARE).map(|_| e.waits(&ann)).collect();
    let others = [person(2, "ann"), service_account(1), key(1)];
    let theirs: Vec<_> = others.iter().map(|by| e.waits(by)).collect();
    assert_eq!(e.waiting(), [1, 1, 1, MAX_WAIT_FOR_UID]);
    is_refused(&mut e.create(&ann));
    for create in hers.into_iter().chain(theirs) {
        create.await.unwrap();
    }
    let took = from.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    e.store.shutdown().await.unwrap();
}

/// A create that is cut while it waits gives its place in the share back at once.
#[tokio::test]
async fn a_create_cut_while_it_waits_gives_its_share_back() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    let mut waiting: Vec<_> = (0..SHARE).map(|_| e.waits(&ann)).collect();
    is_refused(&mut e.create(&ann));
    waiting.pop();
    waiting.push(e.waits(&ann));
    is_refused(&mut e.create(&ann));
    drop(waiting);
    assert_eq!(e.waiting(), [0; 0]);
    e.store.shutdown().await.unwrap();
}

/// A create holds nothing of the share while it writes. Refused its uid it waits for a second one as
/// it did for the first: with the share taken meanwhile it is refused, and is not written again.
#[tokio::test]
async fn the_second_uid_of_a_create_is_in_the_share_too() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    for (taken, want) in [(SHARE - 1, 2), (SHARE, 1)] {
        let (writes, held) = (AtomicU32::new(0), Mutex::new(Vec::new()));
        let write = |uid: torngat_seam::NewUid| {
            let first = writes.fetch_add(1, Ordering::Relaxed) == 0;
            if first {
                assert_eq!(e.waiting(), [0; 0]);
                let mine = (0..taken).map(|_| e.st.places.wait_for_uid(&ann).unwrap());
                held.lock().unwrap().extend(mine);
            }
            let made = if first {
                Err(ApiError::NoUid)
            } else {
                Ok(uid.uid())
            };
            async { made }
        };
        let made = with_new_uid(&e.st, &ann, write).await;
        assert_eq!(made.is_ok(), want == 2, "{made:?}");
        assert_eq!(writes.into_inner(), want);
    }
    e.store.shutdown().await.unwrap();
}

/// The operators' side makes its uids itself, in no line: none of its creates is refused for a share,
/// as many as it can serve.
#[test]
fn the_operators_creates_have_no_share() {
    let p = Places::operators();
    let ann = operator(1, "ann");
    let all: Vec<_> = (0..OPERATORS_MAX_REQUESTS)
        .map(|_| p.wait_for_uid(&ann).unwrap())
        .collect();
    drop(all);
    assert_eq!(p.lock().for_uid.len(), 0);
}
