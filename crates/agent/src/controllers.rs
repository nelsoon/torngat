//! Which controller the node dials, and what it keeps of its controllers. Pure decisions, and the
//! two small files they read and write.
//!
//! - **The list** (`<data>/controllers.json`): the controllers the leader sends every node in its
//!   `Sync` stream (kind `CONTROLLERS`, JSON of [`torngat_api::node::ControllerList`]). Taken only
//!   from a complete comparison and the changes after it, checked ([`take_list`]: a list that
//!   fails is ignored whole and logged), written whole (0600, a temporary file, a rename, the
//!   directory synced: [`crate::replace_private`]). Read again when the agent starts.
//! - **A round** ([`Round`]): the candidates the node tries, in order, before it waits: its own
//!   control endpoint while it runs the controller's services; the controller of its last complete
//!   comparison; the rest of its list from a place taken from its name (so that nodes spread over
//!   the controllers when every one is tried); the address of its `node.json` when the list lacks
//!   it (it may be a DNS name). On a controller, its own entry of the list is left out: its own
//!   endpoint stands for it. A controller that does not lead refuses with a hint ([`refusal`]):
//!   the hinted address is dialed next, at once, and is never written anywhere (not to the list
//!   file); a round follows at most as many hints as it had candidates. A hinted controller that
//!   served a complete comparison becomes the last controller, in memory only, as any other
//!   would. A session that was served and then refused with a hint (the leader moved) starts the
//!   next round with the hint, at once. A hinted leader that cannot serve yet (`UNAVAILABLE` with
//!   a retry hint: its index is not ready just after it took over) is dialed again before the
//!   round goes on, at 0.5 s doubling, each wait spread at random over the upper half of its
//!   step, within its retry hint and at most [`HINTED_RETRY_MAX`] for each time it is followed;
//!   a hint named again right after keeps its wait ([`Round::retry_hinted`]). Not covered: a
//!   round told A, then B, then A again starts A's wait over (at most one wait per hint followed,
//!   so bounded by the round's candidates).
//! - **The fence** (`<data>/sync-fence.json`, [`Fence`]): the store history and the highest
//!   revision the node applied in it (taken in from its stream, #503: at or above what its passes
//!   acted on, which may still be behind). A comparison of that history made at a lower revision (a
//!   leader deposed but not yet told, which the node meets after a restart) is refused: the node
//!   acts on nothing it says. A comparison of another history (a restore) starts the fence again.
//! - **A leader out of reach** ([`OutOfReach`]): said once a minute, with its node and address.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use torngat_proto::leader::{LEADER, LEADER_ADDRESS, NOT_LEADER, RETRY_AFTER};
/// The control protocol numbers a node speaks ([`Follow::speaks`]).
pub use torngat_proto::protocol::Speaks;

/// The list's file, in the node's data directory.
pub const LIST_FILE: &str = "controllers.json";

/// The fence's file, in the node's data directory.
pub const FENCE_FILE: &str = "sync-fence.json";

/// How the node follows the leader ([`crate::AgentConfig::follow`]).
#[derive(Debug, Clone)]
pub struct Follow {
    /// The node's name: where its round starts in the list ([`start_of`]).
    pub node: String,
    /// The node's data directory: [`LIST_FILE`] and [`FENCE_FILE`] are kept there.
    pub dir: PathBuf,
    /// This node's own control endpoint (`host:port`), tried first while it runs the controller's
    /// services; `None` on a node that never runs them.
    pub own: Option<String>,
    /// Loopback addresses are taken in a list and a hint: only for tests that run every
    /// controller on one machine. `false` in `torngatd`.
    pub loopback: bool,
    /// This node is a member of the store, a controller or a standby (`node.json` has a member
    /// section when the daemon starts): it takes its stream from the leader and never dials a
    /// voter for it (Q175 a, Q206 b).
    pub member: bool,
    /// The control protocol numbers the node speaks: [`Speaks::THIS_RELEASE`] in `torngatd`;
    /// another only in tests, for a node of another release (Q203 b).
    #[doc(hidden)]
    pub speaks: Speaks,
}

// ---------- the list ----------

impl Follow {
    /// The node whose entry its list leaves out: this node's on a controller, whose own endpoint
    /// stands for it ([`Round::new`]).
    pub fn but(&self) -> Option<&str> {
        self.own.as_ref().map(|_| self.node.as_str())
    }
}

/// A controller of the list as the node keeps it: its control endpoint, and whether it serves
/// nodes their `Sync` stream though it may not lead (`ListedController::streams`, #144 7d).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    pub address: SocketAddr,
    pub streams: bool,
}

/// The control endpoints of `list`.
pub fn addresses(list: &[Listed]) -> Vec<SocketAddr> {
    list.iter().map(|c| c.address).collect()
}

/// The control endpoints of a list sent by the controller, if it passes its checks
/// ([`torngat_api::node::ControllerList::addresses`]); why not, otherwise.
pub fn take_list(json: &[u8], loopback: bool) -> Result<Vec<SocketAddr>, String> {
    take_marked_but(json, loopback, None).map(|l| addresses(&l))
}

/// [`take_list`] with each entry's mark, the entry of node `but` left out.
pub fn take_marked_but(
    json: &[u8],
    loopback: bool,
    but: Option<&str>,
) -> Result<Vec<Listed>, String> {
    // The kind of a JSON error only, never its text (which can quote what was sent).
    let list: torngat_api::node::ControllerList = serde_json::from_slice(json)
        .map_err(|e| format!("not a controller list ({:?})", e.classify()))?;
    list.addresses(loopback).map_err(|e| e.to_string())?;
    Ok(list
        .controllers
        .iter()
        .filter(|c| c.kind == torngat_api::node::ListedKind::Controller)
        .filter(|c| Some(c.node.as_str()) != but)
        .map(|c| Listed {
            address: c.address,
            streams: c.streams,
        })
        .collect())
}

/// The largest list file read: sixteen entries are well under a KiB each. Also the bound of the
/// fence and of the roles' file ([`crate::roles`]).
const MAX_FILE: u64 = 64 * 1024;

/// Reads `path` if it is a file of at most [`MAX_FILE`] bytes; `None` when there is none.
pub(crate) fn read_small(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut data = Vec::new();
    f.take(MAX_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE {
        return Err(std::io::Error::other(
            "larger than a list, a fence or roles can be",
        ));
    }
    Ok(Some(data))
}

/// The list kept in `dir`, checked again as when it was taken; empty when there is none, or when
/// it cannot be read or fails its checks (logged: the node then dials as without a list).
pub fn read_list(dir: &Path, loopback: bool) -> Vec<SocketAddr> {
    read_list_but(dir, loopback, None)
}

/// [`read_list`], the entry of node `but` left out.
pub fn read_list_but(dir: &Path, loopback: bool, but: Option<&str>) -> Vec<SocketAddr> {
    addresses(&read_marked_but(dir, loopback, but))
}

/// [`read_list_but`], with each entry's mark: the file is the list as it was sent.
pub fn read_marked_but(dir: &Path, loopback: bool, but: Option<&str>) -> Vec<Listed> {
    let path = dir.join(LIST_FILE);
    match read_small(&path) {
        Ok(None) => Vec::new(),
        Ok(Some(json)) => take_marked_but(&json, loopback, but).unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e,
                "the list of controllers kept here cannot be used: ignored");
            Vec::new()
        }),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e,
                "the list of controllers kept here cannot be read: ignored");
            Vec::new()
        }
    }
}

/// Keeps `json` (a list [`take_list`] took) in `dir`, replacing the one there whole.
pub fn write_list(dir: &Path, json: &[u8]) -> std::io::Result<()> {
    crate::replace_private(&dir.join(LIST_FILE), json)
}

// ---------- a round ----------

/// The place in a list of `n` where the node `name` starts: the same for one node every time,
/// spread over the controllers for many nodes.
pub fn start_of(name: &str, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    // FNV-1a: stable across releases and machines, unlike the standard library's hasher.
    let h = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    (h % n as u64) as usize
}

/// The first wait before a hinted leader that is not ready yet is dialed again, before its spread;
/// each next one is twice the last ([`Round::retry_hinted`]).
pub const HINTED_FIRST_WAIT: Duration = Duration::from_millis(500);

/// The longest a round keeps dialing a hinted leader that is not ready yet, whatever its retry
/// hint says.
pub const HINTED_RETRY_MAX: Duration = Duration::from_secs(10);

/// The candidates of one round, in order, and the hints it may still follow.
#[derive(Debug, Clone)]
pub struct Round {
    queue: VecDeque<String>,
    /// Hints it may still follow.
    hints: usize,
    /// The hint followed last, and its retries while it is not ready yet.
    hinted: Option<Hinted>,
    /// The candidates that answered `UNAVAILABLE` in this round, not as the refusal of a
    /// controller that does not lead ([`Round::after_answer`]): no hint leads back to one of them.
    answered: Vec<String>,
}

#[derive(Debug, Clone)]
struct Hinted {
    addr: String,
    /// Dialed again until then: set at its first answer that it is not ready.
    until: Option<Instant>,
    /// The wait before it is dialed again next, before its spread.
    wait: Duration,
}

impl Round {
    /// The round of node `name`: `own` (its own control endpoint, while it runs the controller's
    /// services), `last` (the controller of its last complete comparison), `list` from
    /// [`start_of`], then `configured` (its `node.json` address) unless the list holds it. Each
    /// address once.
    pub fn new(
        name: &str,
        own: Option<&str>,
        last: Option<&str>,
        list: &[SocketAddr],
        configured: Option<&str>,
    ) -> Self {
        let start = start_of(name, list.len());
        let listed = list
            .iter()
            .cycle()
            .skip(start)
            .take(list.len())
            .map(SocketAddr::to_string);
        let mut queue: VecDeque<String> = VecDeque::new();
        for a in own
            .map(str::to_owned)
            .into_iter()
            .chain(last.map(str::to_owned))
            .chain(listed)
            .chain(configured.map(str::to_owned))
        {
            if !queue.contains(&a) {
                queue.push_back(a);
            }
        }
        Self {
            hints: queue.len(),
            queue,
            hinted: None,
            answered: Vec::new(),
        }
    }

    /// What a call made once does after `addr` answered `status` (an error). The refusal of a
    /// controller that does not lead: its hint is followed, if it carries a usable one, and `addr`
    /// is never noted (it may lead later in the round, or learn the leader). Any other
    /// `UNAVAILABLE` (a leader whose store does not answer, one cut off from its quorum that still
    /// takes itself for the leader, a call cut on the way): `addr` is noted, so that a hint back
    /// to it is not followed in this round (#250): the followers that name it do not send
    /// the call back there. A connection that cannot be made gives no answer and is not noted.
    /// Whether the round goes on (`false`: any other answer, the call's).
    pub fn after_answer(&mut self, addr: &str, status: &tonic::Status, loopback: bool) -> bool {
        match refusal(status, loopback) {
            Some(r) => {
                if let Some(hint) = r.address {
                    self.follow(hint);
                }
                true
            }
            None if status.code() == tonic::Code::Unavailable => {
                self.answered.push(addr.to_owned());
                true
            }
            None => false,
        }
    }

    /// Dials `hint` next, at once, if the round may still follow a hint and `hint` was not noted
    /// in it ([`Round::after_answer`]). Whether it will. The hint held last, followed again, keeps
    /// its waits ([`Round::retry_hinted`]); another hint replaces them, so A, then B, then A again
    /// starts A's over.
    pub fn follow(&mut self, hint: SocketAddr) -> bool {
        let addr = hint.to_string();
        if self.hints == 0 || self.answered.contains(&addr) {
            return false;
        }
        self.hints -= 1;
        self.queue.push_front(addr.clone());
        if self.hinted.as_ref().is_none_or(|h| h.addr != addr) {
            self.hinted = Some(Hinted {
                addr,
                until: None,
                wait: HINTED_FIRST_WAIT,
            });
        }
        true
    }

    /// After `addr` gave no session, with `status`, at `now`: if `addr` is the hint followed last
    /// and says that it cannot serve yet (`UNAVAILABLE` with a retry hint, not the refusal of a
    /// controller that does not lead: a leader whose index is not ready just after it took over),
    /// it is dialed again next, after the wait returned. The waits start at [`HINTED_FIRST_WAIT`]
    /// and double, each spread by `random` over its upper half (`[w/2, w)`, as
    /// [`crate::backoff::phase`]: nodes a leader change sent to one controller do not all dial it
    /// again at once), within its retry hint from its first such answer, at most
    /// [`HINTED_RETRY_MAX`]; then (`None`) the round goes on, as for any other answer.
    pub fn retry_hinted(
        &mut self,
        addr: &str,
        status: &tonic::Status,
        now: Instant,
        random: u64,
    ) -> Option<Duration> {
        let h = self.hinted.as_mut().filter(|h| h.addr == addr)?;
        let md = status.metadata();
        if status.code() != tonic::Code::Unavailable || md.get(NOT_LEADER).is_some() {
            return None;
        }
        let hint = md
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .map(Duration::from_millis)?;
        let until = *h.until.get_or_insert(now + hint.min(HINTED_RETRY_MAX));
        let half = h.wait / 2;
        let wait = half + crate::backoff::phase(h.wait - half, random);
        if now + wait > until {
            return None;
        }
        h.wait = h.wait.saturating_mul(2);
        self.queue.push_front(h.addr.clone());
        Some(wait)
    }

    /// What the round does after `addr` gave no session (no complete comparison), which ended
    /// with `status` (`None`: no answer of the controller, such as a connection that failed), at
    /// `now`: the refusal of a controller that does not lead has its hint followed
    /// ([`Round::follow`]); otherwise the hint followed last that cannot serve yet is dialed again
    /// after a wait ([`Round::retry_hinted`]); otherwise the next candidate. The agent's round and
    /// the load tool's fake nodes decide alike with it.
    pub fn after_session(
        &mut self,
        addr: &str,
        status: Option<&tonic::Status>,
        loopback: bool,
        now: Instant,
        random: u64,
    ) -> AfterSession {
        let Some(s) = status else {
            return AfterSession::Next;
        };
        if let Some(refusal) = refusal(s, loopback) {
            let followed = refusal.address.is_some_and(|a| self.follow(a));
            return AfterSession::Refused { refusal, followed };
        }
        match self.retry_hinted(addr, s, now, random) {
            Some(wait) => AfterSession::Again(wait),
            None => AfterSession::Next,
        }
    }
}

/// What a round does after a candidate gave no session ([`Round::after_session`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterSession {
    /// The same candidate again, after this wait: the leader a hint named cannot serve yet.
    Again(Duration),
    /// A controller that does not lead: what it said of the leader, and whether its hint is
    /// dialed next.
    Refused { refusal: Refusal, followed: bool },
    /// The next candidate.
    Next,
}

/// The candidates in turn; `None` once the round is over.
impl Iterator for Round {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        self.queue.pop_front()
    }
}

// ---------- the refusal of a controller that does not lead ----------

/// What a controller that does not lead said of the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The leader's node, as sent (checked as a name).
    pub leader: Option<torngat_api::Name>,
    /// The leader's control endpoint, if sent and one a controller may have (as an address of a
    /// list).
    pub address: Option<SocketAddr>,
}

/// The refusal in `status`, if it is one of a controller that does not lead (`UNAVAILABLE` with
/// `torngat-not-leader`). A leader or an address that is not of its form is left out.
pub fn refusal(status: &tonic::Status, loopback: bool) -> Option<Refusal> {
    let md = status.metadata();
    if status.code() != tonic::Code::Unavailable || md.get(NOT_LEADER).is_none() {
        return None;
    }
    let text = |k: &str| md.get(k).and_then(|v| v.to_str().ok());
    let address = text(LEADER_ADDRESS)
        .and_then(|a| a.parse::<SocketAddr>().ok())
        .filter(|a| torngat_api::node::ControllerList::endpoint(*a, loopback));
    Some(Refusal {
        leader: text(LEADER).and_then(|n| torngat_api::Name::new(n).ok()),
        address,
    })
}

// ---------- a leader out of reach ----------

/// How often a leader the node cannot reach is said.
pub const SAY_EVERY: Duration = Duration::from_secs(60);

/// Says a leader out of reach at most once per [`SAY_EVERY`].
#[derive(Debug, Default)]
pub struct OutOfReach {
    last: Option<Instant>,
}

impl OutOfReach {
    /// Whether to say it now.
    pub fn due(&mut self, now: Instant) -> bool {
        spaced(&mut self.last, now, SAY_EVERY)
    }
}

/// Least time between two sessions, or streams, opened at once ([`QuickWait`]), because a leader
/// moved or a controller asked for a new comparison; a closer one waits as after any other end.
pub(crate) const QUICK_SPACING: Duration = Duration::from_secs(15);

/// When the node last opened a session or a stream at once, for a moved leader or for a new
/// comparison a controller asked for (the leader, or the voter that serves its stream, #144 7d):
/// at most once per [`QUICK_SPACING`], whatever the reason and whichever controller (one timer
/// for all, so a session that ended with two of them takes one zero wait, not one each; Q152 a,
/// Q173 a).
#[derive(Debug, Default)]
pub struct QuickWait(Option<Instant>);

impl QuickWait {
    /// Whether the next session, or stream, opens at once, after one that `asked` for it (it
    /// ended with a moved leader or a request for a new comparison); otherwise it waits as usual.
    pub fn at_once(&mut self, asked: bool, now: Instant) -> bool {
        asked && spaced(&mut self.0, now, QUICK_SPACING)
    }
}

// ---------- the stream from a voter (#144 7d) ----------

/// The controller whose `Sync` stream node `name` takes, from its list (the entry of its own
/// controller left out): among the entries marked `streams`, in the list's order, the one at
/// [`start_of`] (the same for one node every time, spread over the voters for many nodes).
/// `None`, the stream on the session's controller (the leader), when no entry is marked, when the
/// one chosen is `session` (the socket address the session's connection reached, compared as a
/// socket address: another spelling of it is the same), or when it is `held` back. A controller
/// the session reached at an address its list does not hold is not recognised.
pub fn choose(
    name: &str,
    list: &[Listed],
    session: SocketAddr,
    held: impl Fn(SocketAddr) -> bool,
) -> Option<SocketAddr> {
    let marked: Vec<SocketAddr> = list
        .iter()
        .filter(|c| c.streams)
        .map(|c| c.address)
        .collect();
    let chosen = *marked.get(start_of(name, marked.len()))?;
    (chosen != session && !held(chosen)).then_some(chosen)
}

/// [`choose`] for the node of `follow` in a session whose connection reached `session`; none at
/// all on a member of the store (Q175 a: a voter would refuse it; Q206 b: it does not dial one):
/// a node the daemon said is one ([`Follow::member`]), whose list leaves its own entry out
/// ([`Follow::but`]: a controller's), or that the leader `told` to join as one since the agent
/// started ([`told_to_join`]).
pub fn voter_of(
    follow: &Follow,
    told: bool,
    list: &[Listed],
    session: SocketAddr,
    held: impl Fn(SocketAddr) -> bool,
) -> Option<SocketAddr> {
    if follow.member || told || follow.but().is_some() {
        return None;
    }
    choose(&follow.node, list, session, held)
}

/// Whether the member instruction the leader sends the node (`json`, none when it sends none)
/// tells it to join the store as a member: it then takes its stream from the leader. One that
/// does not decode counts as one (in doubt, a member).
pub fn told_to_join(json: Option<&[u8]>) -> bool {
    json.is_some_and(|j| {
        serde_json::from_slice::<torngat_api::node::MemberInstruction>(j)
            .map_or(true, |i| i.action == torngat_api::node::MemberAction::Join)
    })
}

/// The longest a node waits for a voter's stream to open (its connection, TLS and the answer to
/// `Sync`), before it takes the stream from the leader: the session's other calls wait for it.
pub const VOTER_OPEN: Duration = Duration::from_secs(5);

/// The longest a voter's stream that opened may take to complete its comparison (Q218 a), before
/// the node gives it up and takes its stream from the leader, that voter held back: a voter that
/// accepts the stream and then sends nothing holds the node's handlers back no longer. Each new
/// stream on a voter (a new comparison asked there) has its own.
pub const VOTER_COMPARE: Duration = Duration::from_secs(30);

/// How long a voter that gave the node no stream is not chosen again, before its random part
/// ([`HoldBack`]).
pub const HOLD_BACK: Duration = Duration::from_secs(60);

/// The most the random part adds to [`HOLD_BACK`], so that the nodes of a voter that stopped do
/// not all come back to it together.
pub const HOLD_BACK_SPREAD: Duration = Duration::from_secs(30);

/// The voters that gave the node no stream lately, each until when it is not chosen.
#[derive(Debug, Default)]
pub struct HoldBack(Vec<(SocketAddr, Instant)>);

impl HoldBack {
    /// Holds `addr` back from `now` for [`HOLD_BACK`] and a part of [`HOLD_BACK_SPREAD`] drawn
    /// from `random`.
    pub fn hold(&mut self, addr: SocketAddr, now: Instant, random: u64) {
        self.0.retain(|(a, until)| *a != addr && *until > now);
        let until = now + HOLD_BACK + crate::backoff::phase(HOLD_BACK_SPREAD, random);
        self.0.push((addr, until));
    }

    /// Whether `addr` is held back at `now`.
    pub fn held(&self, addr: SocketAddr, now: Instant) -> bool {
        self.0.iter().any(|(a, until)| *a == addr && *until > now)
    }
}

/// What a node does when the stream a voter serves it ends, or does not open (#144 7d).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterVoter {
    /// A new stream on the same voter, at once.
    Again,
    /// The stream from the leader, at once, in the same session (Q33 a: no slow wait, no hint
    /// followed); that voter is held back.
    Leader,
}

/// What follows the end of a voter's stream: a new stream there only for a new comparison asked
/// (`compare_again`: by the voter, or by the node for a gap) and only if the node's one
/// allowance for doing something at once allows it now (Q173 a: shared with a moved leader and a
/// leader's "compare again"); for any other reason, or with the allowance spent, the leader.
pub fn after_voter(compare_again: bool, quick: &mut QuickWait, now: Instant) -> AfterVoter {
    if quick.at_once(compare_again, now) {
        AfterVoter::Again
    } else {
        AfterVoter::Leader
    }
}

/// Whether a session that ended with a moved leader (`moved`) and/or a request for a new
/// comparison (`compare_again`) asks for the next one at once ([`QuickWait::at_once`]): either.
pub fn asked(moved: bool, compare_again: bool) -> bool {
    moved || compare_again
}

/// Whether something done at most once per `every` may be done at `now`: not within `every` of
/// `last`, the last time it was, which then becomes `now`.
pub fn spaced(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < every) {
        return false;
    }
    *last = Some(now);
    true
}

/// The leader the last refused heartbeat of a session named, shared with its heartbeat task: a
/// heartbeat that succeeds clears it (that controller serves: the hint is stale), one that fails
/// without a hint leaves it.
#[derive(Debug, Clone, Default)]
pub struct BeatHint(std::sync::Arc<std::sync::Mutex<Option<SocketAddr>>>);

impl BeatHint {
    /// Notes the outcome of a heartbeat.
    pub fn note<T>(&self, beat: &Result<T, tonic::Status>, loopback: bool) {
        let hint = match beat {
            Ok(_) => None,
            Err(e) => match refusal(e, loopback).and_then(|r| r.address) {
                Some(a) => Some(a),
                None => return,
            },
        };
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hint;
    }

    /// The leader the last refused heartbeat named, unless one succeeded since.
    pub fn get(&self) -> Option<SocketAddr> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

// ---------- the fence ----------

/// The store history the node last applied and the highest revision it applied in it (taken in
/// from its stream; its passes may act on it later).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub history: Vec<u8>,
    pub revision: u64,
}

/// The fence file's format version.
pub const FENCE_VERSION: u32 = 1;

/// The fence file: `{"version":1,"history":"<hex>","revision":<n>}`.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceFile {
    version: u32,
    history: String,
    revision: u64,
}

impl Fence {
    /// Refuses a comparison of `history` made at `revision`: one of the fence's history below
    /// its revision.
    pub fn refuses(&self, history: &[u8], revision: u64) -> bool {
        self.history == history && revision < self.revision
    }

    /// The fence after applying `revision` of `history`: raised in the same history, started
    /// again in another one.
    pub fn after(fence: Option<&Fence>, history: &[u8], revision: u64) -> Fence {
        match fence {
            Some(f) if f.history == history => Fence {
                history: f.history.clone(),
                revision: f.revision.max(revision),
            },
            _ => Fence {
                history: history.to_vec(),
                revision,
            },
        }
    }

    /// Its file's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let file = FenceFile {
            version: FENCE_VERSION,
            history: self.history.iter().map(|b| format!("{b:02x}")).collect(),
            revision: self.revision,
        };
        serde_json::to_vec(&file).unwrap_or_default()
    }

    /// A fence file's bytes; `None` for any other version or shape (a history of 1 to 32 bytes in
    /// lowercase hex).
    pub fn decode(data: &[u8]) -> Option<Fence> {
        let f: FenceFile = serde_json::from_slice(data).ok()?;
        let hex = f.history.as_bytes();
        if f.version != FENCE_VERSION
            || hex.is_empty()
            || !hex.len().is_multiple_of(2)
            || hex.len() > 2 * torngat_proto::sync::MAX_HISTORY_BYTES
        {
            return None;
        }
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let history = hex
            .chunks(2)
            .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
            .collect::<Option<Vec<u8>>>()?;
        Some(Fence {
            history,
            revision: f.revision,
        })
    }
}

/// The fence kept in `dir`; `None` when there is none, or (logged) when it cannot be read or is
/// not of its form: the node then takes the next comparison as its first.
pub fn read_fence(dir: &Path) -> Option<Fence> {
    let path = dir.join(FENCE_FILE);
    match read_small(&path) {
        Ok(None) => None,
        Ok(Some(data)) => {
            let f = Fence::decode(&data);
            if f.is_none() {
                tracing::error!(path = %path.display(),
                    "the sync fence kept here is not of its form: ignored");
            }
            f
        }
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e,
                "the sync fence kept here cannot be read: ignored");
            None
        }
    }
}

/// Keeps `fence` in `dir`, replacing the one there whole.
pub fn write_fence(dir: &Path, fence: &Fence) -> std::io::Result<()> {
    crate::replace_private(&dir.join(FENCE_FILE), &fence.encode())
}

#[cfg(test)]
mod tests;
