//! The share of one principal in the line that all customers' creates wait in for a uid (#571), on
//! the customers' own handle, whose controller program gives 50 in a second. The clock stands still
//! but while every task waits.

use std::future::pending;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use futures_util::future::join_all;
use tokio::time::Instant;
use torngat_seam::bounds::{UIDS_A_SECOND, UIDS_WAITED_FOR};
use torngat_store::Store;

use super::*;
use crate::AppState;
use crate::creates::with_new_uid;
use crate::routes::Side;
use crate::testing::{operator, person, service_account, state_of};

const SECOND: Duration = Duration::from_secs(1);

type Create<'a, T = Uuid> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

struct Env {
    st: AppState,
    store: Store,
    _dir: tempfile::TempDir,
}

impl Env {
    /// Nobody waits for a uid, and none was given.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = state_of(Side::Tenant, &store, dir.path());
        tokio::time::pause();
        Self {
            st,
            store,
            _dir: dir,
        }
    }

    /// Those of this second are all given.
    async fn all_given() -> Self {
        let e = Self::new().await;
        for _ in 0..UIDS_A_SECOND {
            e.st.seam.new_uid().await.unwrap().used();
        }
        e
    }

    fn create<'a>(&'a self, by: &'a Principal) -> Create<'a> {
        Box::pin(with_new_uid(&self.st, by, |uid| async move {
            uid.used();
            Ok(uid.uid())
        }))
    }

    /// `n` creates of `by` that wait for their uids now.
    fn wait<'a>(&'a self, by: &'a Principal, n: usize) -> Vec<Create<'a>> {
        let mut creates: Vec<_> = (0..n).map(|_| self.create(by)).collect();
        assert!(creates.iter_mut().all(|c| begin(c).is_pending()));
        creates
    }

    fn waiting(&self) -> Vec<u32> {
        waiting(&self.st.places)
    }
}

/// How many creates of each principal wait for a uid, the fewest first.
pub(super) fn waiting(places: &Places) -> Vec<u32> {
    let st = places.lock();
    let mut each: Vec<_> = st.for_uid.values().map(|s| s.creates).collect();
    each.sort_unstable();
    each
}

/// Runs `create` until it waits, without the clock.
fn begin<T>(create: &mut Create<'_, T>) -> Poll<Result<T, ApiError>> {
    let mut nobody = Context::from_waker(Waker::noop());
    create.as_mut().poll(&mut nobody)
}

/// The whole share of `who`, by creates that get no answer, until they are dropped: they are not run
/// again, so nor does their time end.
pub(super) fn whole_share(places: &Places, who: &Principal) -> Vec<Create<'static, ()>> {
    let hold = |_| {
        let (places, who) = (places.clone(), who.clone());
        let mut create: Create<'static, ()> =
            Box::pin(async move { places.wait_for_uid(&who, pending()).await });
        assert!(begin(&mut create).is_pending());
        create
    };
    (0..UID_SHARE).map(hold).collect()
}

/// The figures: half of what the line moves in a second, a tenth of the line, and as long as the line
/// is at its fullest.
#[test]
fn the_share_of_the_uid_line_is_pinned() {
    assert_eq!((UID_SHARE, UID_WITHIN), (25, 5 * SECOND));
    assert_eq!(2 * UID_SHARE, UIDS_A_SECOND);
    assert_eq!(10 * UID_SHARE, UIDS_WAITED_FOR);
    assert_eq!(
        UID_WITHIN,
        SECOND * (UIDS_WAITED_FOR / UIDS_A_SECOND) as u32
    );
}

/// All that one principal may send at once are made when nobody else waits: past its share they wait,
/// none is refused.
#[tokio::test]
async fn as_many_creates_as_one_principal_may_send_all_get_a_uid() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    let from = Instant::now();
    let creates = (0..MAX_PER_PRINCIPAL).map(|_| e.create(&ann));
    for made in join_all(creates).await {
        made.unwrap();
    }
    let took = from.elapsed();
    assert!(took < 3 * SECOND, "{took:?}");
    assert_eq!(e.waiting(), [0; 0]);
    e.store.shutdown().await.unwrap();
}

/// No more than the share ask for a uid at once, whichever of its sessions a person comes with; the
/// next ones ask in the order they came, each once another has its answer.
#[tokio::test]
async fn one_principal_holds_at_most_its_share_of_the_uid_line() {
    let p = Places::default();
    let ann = person(1, "ann");
    let Principal::User(mut again) = ann.clone() else {
        panic!("a person");
    };
    again.until += Duration::from_secs(60);
    again.groups_are_names = true;
    let again = Principal::User(again);
    let asked = Mutex::new(Vec::new());
    let mut creates: Vec<Create<'_, ()>> = (0..UID_SHARE + 3)
        .map(|i| {
            let (by, p, asked) = ([&ann, &again][i % 2], &p, &asked);
            let ask = async move {
                asked.lock().unwrap().push(i);
                pending().await
            };
            Box::pin(p.wait_for_uid(by, ask)) as _
        })
        .collect();
    for ended in 0..=3 {
        assert!(creates.iter_mut().all(|c| begin(c).is_pending()));
        let all: Vec<_> = (0..UID_SHARE + ended).collect();
        assert_eq!(*asked.lock().unwrap(), all);
        assert_eq!(waiting(&p), [(UID_SHARE + 3 - ended) as u32]);
        drop(creates.remove(0));
    }
}

/// With many more creates of one principal than its share, another one waits behind the share alone,
/// and gets its uid with the next second's: a person of its name at another provider, a service
/// account, an administrator key.
#[tokio::test]
async fn another_principal_is_served_meanwhile() {
    let e = Env::all_given().await;
    let ann = person(1, "ann");
    let from = Instant::now();
    let hers = e.wait(&ann, MAX_PER_PRINCIPAL as usize);
    let others = [person(2, "ann"), service_account(1), key(1)];
    let theirs: Vec<_> = others.iter().flat_map(|by| e.wait(by, 1)).collect();
    assert_eq!(e.waiting(), [1, 1, 1, MAX_PER_PRINCIPAL]);
    let theirs = theirs.into_iter().map(async |create| {
        create.await.unwrap();
        from.elapsed()
    });
    let (hers, theirs) = tokio::join!(join_all(hers), join_all(theirs));
    assert!(hers.iter().all(Result::is_ok), "{hers:?}");
    for took in theirs {
        assert!(took < 2 * SECOND, "{took:?}");
    }
    assert!(from.elapsed() > 2 * SECOND, "hers take longer");
    e.store.shutdown().await.unwrap();
}

/// The wait ends at its limit, for the share and for a uid once it is asked for; the log's next line
/// counts it.
#[tokio::test(start_paused = true)]
async fn the_wait_for_a_uid_ends_at_its_limit() {
    let p = Places::default();
    let [ann, bob] = ["ann", "bob"].map(|who| person(1, who));
    let _hers = whole_share(&p, &ann);
    for who in [&ann, &bob] {
        let from = Instant::now();
        let answer = p.wait_for_uid(who, pending::<()>()).await;
        assert!(matches!(answer, Err(ApiError::NoUid)), "{answer:?}");
        let took = from.elapsed();
        assert!(took >= UID_WITHIN && took < UID_WITHIN + SECOND, "{took:?}");
    }
    assert_eq!(waiting(&p), [UID_SHARE as u32], "of bob nothing is left");
    let said = p.take_summary().unwrap();
    assert_eq!((said.no_uid, said.over_own, said.busy), (2, 0, 0));
}

/// A create that is cut while it waits gives back what it had, its turn or its wait for one, and the
/// last one leaves nothing.
#[tokio::test]
async fn a_create_cut_while_it_waits_gives_its_share_back() {
    let e = Env::all_given().await;
    let ann = person(1, "ann");
    let mut hers = e.wait(&ann, UID_SHARE + 3);
    // One that waits for the share, the last; then one that asks, whose turn is the next one's.
    hers.pop();
    drop(hers.remove(0));
    assert_eq!(e.waiting(), [UID_SHARE as u32 + 1]);
    for made in join_all(hers).await {
        made.unwrap();
    }
    assert_eq!(e.waiting(), [0; 0]);
    let mut hers = whole_share(&e.st.places, &ann);
    let mut late = e.wait(&ann, 2);
    drop(hers.split_off(1));
    drop(late.pop());
    drop(hers);
    assert_eq!(e.waiting(), [1]);
    drop(late);
    assert_eq!(e.waiting(), [0; 0]);
    e.store.shutdown().await.unwrap();
}

/// A create holds nothing of the share while it writes. Refused its uid it waits for a second one as
/// it did for the first: when that takes too long it is not written again.
#[tokio::test]
async fn the_second_uid_of_a_create_is_in_the_share_too() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    for taken in [false, true] {
        let (writes, held) = (AtomicU32::new(0), Mutex::new(Vec::new()));
        let write = |uid: torngat_seam::NewUid| {
            let first = writes.fetch_add(1, Ordering::Relaxed) == 0;
            assert_eq!(e.waiting(), [0; 0]);
            if first && taken {
                *held.lock().unwrap() = whole_share(&e.st.places, &ann);
            }
            let made = if first {
                Err(ApiError::NoUid)
            } else {
                Ok(uid.uid())
            };
            async { made }
        };
        let made = with_new_uid(&e.st, &ann, write).await;
        assert_eq!(made.is_ok(), !taken, "{made:?}");
        assert_eq!(writes.into_inner(), if taken { 1 } else { 2 });
    }
    e.store.shutdown().await.unwrap();
}

/// The operators' side makes its uids itself, in no line: as many creates as it can serve get theirs
/// without the clock.
#[tokio::test]
async fn the_operators_creates_wait_in_no_line() {
    let mut e = Env::new().await;
    e.st = crate::testing::given_to(Side::Platform, e.st);
    let ann = operator(1, "ann");
    let from = Instant::now();
    let creates = (0..OPERATORS_MAX_REQUESTS).map(|_| e.create(&ann));
    for made in join_all(creates).await {
        made.unwrap();
    }
    assert_eq!(from.elapsed(), Duration::ZERO);
    e.store.shutdown().await.unwrap();
}
