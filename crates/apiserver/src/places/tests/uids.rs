//! The share of one principal in the line that all customers' creates wait in for a uid (#571), on
//! the customers' own handle, whose controller program gives 50 in a second. The clock stands still
//! but while every task waits, except over the socket.

use std::future::pending;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use futures_util::future::join_all;
use tokio::sync::oneshot;
use tokio::time::Instant;
use torngat_seam::Seam;
use torngat_seam::bounds::{UIDS_A_SECOND, UIDS_UNSPENT, UIDS_WAITED_FOR};
use torngat_store::Store;

use super::*;
use crate::AppState;
use crate::creates::with_new_uid;
use crate::routes::Side;
use crate::testing::{operator, person, service_account, state_of, state_over_socket_of};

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
        create(&self.st, by)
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

fn create<'a>(st: &'a AppState, by: &'a Principal) -> Create<'a> {
    Box::pin(with_new_uid(st, by, |uid| async move {
        uid.used();
        Ok(uid.uid())
    }))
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

/// Lets the other tasks run until each of them waits, without the clock.
async fn settle() {
    for _ in 0..1000 {
        tokio::task::yield_now().await;
    }
}

/// Holds the whole share of `who`, by creates that asked: each until what is returned for it is
/// dropped, its answer.
pub(super) fn whole_share(places: &Places, who: &Principal) -> Vec<oneshot::Sender<()>> {
    let hold = |_| {
        let (answer, answered) = oneshot::channel();
        let mut create: Create<'_, _> = Box::pin(places.wait_for_uid(who, answered));
        assert!(begin(&mut create).is_pending());
        answer
    };
    (0..UID_SHARE).map(hold).collect()
}

/// The figures: half of what the line moves in a second, a tenth of the line, and a second more than
/// the last of a full line waits. The uids that creates leave unused, twice as many as there are
/// requests at most (`Spares` keeps one for half as long as the controller program), are far from as
/// many as it keeps.
#[test]
fn the_share_of_the_uid_line_is_pinned() {
    assert_eq!((UID_SHARE, UID_WITHIN), (25, 6 * SECOND));
    assert_eq!(2 * UID_SHARE, UIDS_A_SECOND);
    assert_eq!(10 * UID_SHARE, UIDS_WAITED_FOR);
    let last = SECOND * (UIDS_WAITED_FOR / UIDS_A_SECOND) as u32;
    assert_eq!(UID_WITHIN, last + SECOND);
    assert!(2 * (MAX_REQUESTS as usize) < UIDS_UNSPENT / 4);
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
/// next ones ask in the order they came, each once another's ask is over: that its request was cut
/// does not free its turn.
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
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (mut answers, mut creates) = (Vec::new(), Vec::new());
    for i in 0..UID_SHARE + 3 {
        let (answer, answered) = oneshot::channel::<()>();
        let asked = asked.clone();
        let ask = async move {
            asked.lock().unwrap().push(i);
            answered.await
        };
        let create: Create<'_, _> = Box::pin(p.wait_for_uid([&ann, &again][i % 2], ask));
        answers.push(answer);
        creates.push(create);
    }
    for ended in 0..=3 {
        let all: Vec<_> = (0..UID_SHARE + ended).collect();
        let wait = [(UID_SHARE + 3 - ended) as u32];
        for cut in [false, true] {
            if cut {
                drop(creates.remove(0));
            }
            assert!(creates.iter_mut().all(|c| begin(c).is_pending()));
            settle().await;
            assert_eq!(*asked.lock().unwrap(), all, "cut: {cut}");
            assert_eq!(waiting(&p), wait, "cut: {cut}");
        }
        drop(answers.remove(0));
        settle().await;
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
/// counts it. What was asked keeps its turn until it is answered.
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
    assert_eq!(waiting(&p), [1, UID_SHARE as u32]);
    let said = p.take_summary().unwrap();
    assert_eq!((said.no_uid, said.over_own, said.busy), (2, 0, 0));
}

/// A create that is cut while it waits for its turn gives that back at once; one that asked, once its
/// ask is over. The last one leaves nothing.
#[tokio::test]
async fn a_create_cut_while_it_waits_gives_its_share_back() {
    let e = Env::all_given().await;
    let ann = person(1, "ann");
    let mut hers = e.wait(&ann, UID_SHARE + 3);
    // One that waits for its turn, the last; then one that asks.
    hers.pop();
    assert_eq!(e.waiting(), [UID_SHARE as u32 + 2]);
    drop(hers.remove(0));
    assert_eq!(e.waiting(), [UID_SHARE as u32 + 2]);
    for made in join_all(hers).await {
        made.unwrap();
    }
    settle().await;
    assert_eq!(e.waiting(), [0; 0]);
    let answers = whole_share(&e.st.places, &ann);
    let mut late = e.wait(&ann, 2);
    drop(late.pop());
    drop(answers);
    settle().await;
    assert_eq!(e.waiting(), [1]);
    drop(late);
    assert_eq!(e.waiting(), [0; 0]);
    e.store.shutdown().await.unwrap();
}

/// A create cut at any point between its ask for a uid and the answer, over the socket between the two
/// programs, loses none: each uid that was given and not used is one the next create gets.
#[tokio::test]
async fn a_create_cut_while_its_uid_is_on_its_way_loses_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::testing::open_store(dir.path()).await;
    let gives = Seam::serving(store.clone(), None);
    let (st, over) = state_over_socket_of(Side::Tenant, &store, dir.path(), gives.clone()).await;
    let ann = person(1, "ann");
    let (mut lost, mut taken) = (Vec::new(), 0);
    // Two at each point, fewer in all than are given in a second.
    for point in 0..20 {
        let mut creates = [create(&st, &ann), create(&st, &ann)];
        assert!(creates.iter_mut().all(|c| begin(c).is_pending()));
        for _ in 0..point * 10 {
            tokio::task::yield_now().await;
        }
        drop(creates);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !waiting(&st.places).is_empty() {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        lost.push(gives.uids_unspent() - taken - st.seam.uids_spare());
        // The next point's creates ask for new ones.
        while st.seam.uids_spare() > 0 {
            st.seam.new_uid().await.unwrap().used();
        }
        taken = gives.uids_unspent();
    }
    assert_eq!(lost, [0; 20]);
    assert_eq!(taken, 40, "each create asked");
    drop(over);
    store.shutdown().await.unwrap();
}

/// However many creates are cut, one after another, no more uids are given for them than wait at once;
/// one that comes after its create's time is over is the next one's too.
#[tokio::test]
async fn cut_creates_do_not_fill_the_issued_set() {
    let e = Env::new().await;
    let ann = person(1, "ann");
    for _ in 0..100 {
        drop(e.wait(&ann, UID_SHARE));
        tokio::time::sleep(SECOND).await;
        assert_eq!(e.waiting(), [0; 0]);
        assert_eq!(e.st.seam.uids_spare(), UID_SHARE);
        assert_eq!(e.st.seam.uids_unspent(), UID_SHARE);
    }
    let asks = e.st.clone();
    let late = async move {
        let uid = asks.seam.fresh_uid().await;
        tokio::time::sleep(UID_WITHIN + SECOND).await;
        uid
    };
    let answer = e.st.places.wait_for_uid(&ann, late).await;
    assert!(matches!(answer, Err(ApiError::NoUid)), "{answer:?}");
    assert_eq!(e.st.seam.uids_spare(), UID_SHARE);
    tokio::time::sleep(2 * SECOND).await;
    assert_eq!(e.waiting(), [0; 0]);
    assert_eq!(e.st.seam.uids_spare(), UID_SHARE + 1);
    assert_eq!(e.st.seam.uids_unspent(), UID_SHARE + 1);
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
