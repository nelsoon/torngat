//! The scheduler's state on its way to the operators' API (`status.scheduler`, #571 AS-3; owner's
//! decision Q570 a), protocol 16: the scheduling program says it to the controller program on a
//! stream of its own socket (`Scheduling.State`, [`crate::client::Client::report_scheduler`]), the
//! controller program keeps the last word in memory ([`SchedulerSays`]), and a program that serves
//! node reads asks for it (`Scheduler.State`, [`crate::Seam::scheduler_state`]). While this controller
//! leads and no scheduling program is there, the controller program says that itself, in the answer
//! and in its log ([`SchedulerSays::follow`]). Display only: nothing decides from it, and it is never
//! stored.

use std::sync::Arc;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::watch;
use torngat_api::node::{SCHEDULER_NOT_RUNNING, SchedulerRunState, SchedulerStatus};
use torngat_proto::seam::v1;

use crate::wire::{Wire, WireError, refused, unknown};

/// How long the scheduling program is away before it is said not to run, and how long its call
/// must last to count as one that is there: more than its restart (2 s).
const AWAY_AFTER: Duration = Duration::from_secs(5);

/// How often the controller program looks whether it leads ([`SchedulerSays::follow`]).
const LOOK_EVERY: Duration = Duration::from_millis(500);

/// The least time between two states the server takes of one call: the next waits unread, so that
/// a scheduling program that says too much is slowed down, not queued.
pub(crate) const TAKEN_EVERY: Duration = Duration::from_millis(50);

/// The least time between two states the client sends; the changes between are coalesced.
pub(crate) const SAID_EVERY: Duration = Duration::from_millis(100);

/// How long the client waits for a change before it says the state again: the server drops one that
/// fails its checks, as a pause whose time is ahead of its clock, which may pass them later.
pub(crate) const SAID_AGAIN: Duration = Duration::from_secs(5);

/// The least time between two warnings of one kind: of states that failed their checks, and of a
/// scheduling program that is not there.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// Most characters of a pause's reason.
const MAX_REASON: usize = 64;

/// How far ahead of the controller program's wall clock a pause's time may be.
const SINCE_AHEAD: Duration = Duration::from_secs(5);

/// A moment, on this process's clock and on the wall clock.
type Moment = (Instant, OffsetDateTime);

fn now() -> Moment {
    (Instant::now(), OffsetDateTime::now_utc())
}

/// Whether to warn again at `now`, at most every [`WARN_EVERY`], of what was last warned of at
/// `last`.
fn due(last: &mut Option<Instant>, now: Instant) -> bool {
    let due = last.is_none_or(|w| now.saturating_duration_since(w) >= WARN_EVERY);
    if due {
        *last = Some(now);
    }
    due
}

/// What the scheduling program last said, and since when none is there.
#[derive(Debug)]
struct Told {
    /// The number of the last call: a newer one replaces the older.
    call: u64,
    /// When the call open began; `None`: no call is open.
    open: Option<Instant>,
    /// When a scheduling program was last there: the end of the last call that lasted
    /// [`AWAY_AFTER`], or this controller program's start. A shorter call does not move it, so a
    /// program that ends again and again after it called is away.
    there: Moment,
    /// Since when this controller has led, as [`SchedulerSays::follow`] last saw; `None`: it does
    /// not.
    led: Option<Moment>,
    said: Option<SchedulerStatus>,
    warned: Option<Instant>,
}

impl Told {
    /// Call `call` ended at `now`, unless a newer one replaced it.
    fn ended(&mut self, call: u64, now: Moment) {
        if self.call != call {
            return;
        }
        self.said = None;
        if let Some(began) = self.open.take()
            && now.0.saturating_duration_since(began) >= AWAY_AFTER
        {
            self.there = now;
        }
    }

    /// A call came at `now`, in place of the one open: its number. Nothing is said until it does.
    fn came(&mut self, now: Moment) -> u64 {
        self.ended(self.call, now);
        self.call += 1;
        self.open = Some(now.0);
        self.call
    }

    /// This controller takes itself for the leader at `now`, or not.
    fn leads(&mut self, leads: bool, now: Moment) {
        self.led = leads.then(|| self.led.unwrap_or(now));
    }

    /// Since when a controller that leads has had no scheduling program at `now`, if that is for
    /// [`AWAY_AFTER`] or more: counted from the latest of its lead's beginning, this controller
    /// program's start and the last time one was there, so that neither a new lead nor a restart
    /// shows it.
    fn away(&self, now: Moment) -> Option<Moment> {
        let since = self.there.max(self.led?);
        let long = now.0.saturating_duration_since(since.0) >= AWAY_AFTER;
        (self.open.is_none() && long).then_some(since)
    }

    /// What is shown at `now`: what the open call said; without one, for [`AWAY_AFTER`] nothing,
    /// then that no scheduling program runs, since when ([`Told::away`]). A time is never ahead of
    /// `now`: after a step back of the wall clock who asks would refuse it.
    fn shown(&self, now: Moment) -> Option<SchedulerStatus> {
        let away = self.away(now).map(|(_, since)| SchedulerStatus {
            state: SchedulerRunState::Paused,
            reason: Some(SCHEDULER_NOT_RUNNING.into()),
            since: Some(since),
        });
        // `said` is of the open call alone.
        let mut shown = away.or_else(|| self.said.clone())?;
        shown.since = shown.since.map(|s| s.min(now.1));
        Some(shown)
    }
}

/// What the controller program knows of its scheduling program's state. In memory only; clones
/// share it. The handle of the scheduling socket's server takes the state in, the handles that
/// answer [`crate::Seam::scheduler_state`] give it out: each is given the same one
/// ([`crate::Seam::with_scheduler_says`]).
#[derive(Debug, Clone)]
pub struct SchedulerSays(Arc<watch::Sender<Told>>);

impl Default for SchedulerSays {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(Told {
            call: 0,
            open: None,
            there: now(),
            led: None,
            said: None,
            warned: None,
        })))
    }
}

impl SchedulerSays {
    /// A new call: it ends when what this gives is dropped.
    pub(crate) fn came(&self) -> Call {
        let mut number = 0;
        self.0.send_modify(|t| number = t.came(now()));
        Call {
            says: self.clone(),
            number,
        }
    }

    /// Follows whether this controller `leads`, for as long as it is polled, and warns once a minute
    /// while it does and has no scheduling program.
    pub(crate) async fn follow(&self, leads: impl Fn() -> bool) -> std::convert::Infallible {
        let mut warned = None;
        loop {
            let now = now();
            // No waiter is woken: `replaced` waits for a call.
            self.0.send_if_modified(|t| {
                t.leads(leads(), now);
                false
            });
            let away = self.0.borrow().away(now);
            if let Some((since, _)) = away
                && due(&mut warned, now.0)
            {
                tracing::warn!(
                    for_s = now.0.saturating_duration_since(since).as_secs(),
                    "this controller leads and has no scheduling program: nothing is placed and no \
                     delete finishes until it is back (said once a minute)"
                );
            }
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }

    /// What is shown now, on a controller that leads.
    pub(crate) fn shown(&self) -> Option<SchedulerStatus> {
        self.0.borrow().shown(now())
    }

    /// How many calls came.
    #[cfg(test)]
    pub(crate) fn calls(&self) -> u64 {
        self.0.borrow().call
    }
}

/// A `Scheduling.State` call open on the scheduling socket.
#[derive(Debug)]
pub(crate) struct Call {
    says: SchedulerSays,
    number: u64,
}

impl Call {
    /// Takes in `state`, unless a newer call replaced this one. One that fails its checks is
    /// dropped, what was said before stays, and it is warned of at most once a minute.
    pub(crate) fn said(&self, state: v1::SchedulerState) {
        let state = <Option<SchedulerStatus>>::from_wire(state);
        self.says.0.send_modify(|t| {
            if t.call != self.number {
                return;
            }
            match state {
                Ok(s) => t.said = s,
                Err(e) => {
                    if due(&mut t.warned, Instant::now()) {
                        tracing::warn!(
                            error = %e,
                            "the scheduling program said a state that fails its checks: not shown"
                        );
                    }
                }
            }
        });
    }

    /// Completes once a newer call replaced this one.
    pub(crate) async fn replaced(&self) {
        // Its sender is held here: it does not end.
        let mut told = self.says.0.subscribe();
        let _ = told.wait_for(|t| t.call != self.number).await;
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.says.0.send_modify(|t| t.ended(self.number, now()));
    }
}

/// A pause's time as it crosses: milliseconds since the Unix epoch, 0 for none.
fn unix_ms(since: Option<OffsetDateTime>) -> i64 {
    since.map_or(0, |t| {
        i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
    })
}

/// Why a pause was not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Unchecked {
    #[error("a reason that is not a lowercase token of at most 64 characters")]
    Reason,
    #[error("a time before 1970, more than 5 s ahead of this program's clock, or not a time")]
    Since,
}

/// A pause another program says, checked at `now` (the reader's wall clock): its reason is a
/// lowercase token (`a` to `z`, `0` to `9`, `_`) of 1 to [`MAX_REASON`] characters, and its time is
/// not before the Unix epoch (an earlier year may not be written in the API's format) nor more than
/// [`SINCE_AHEAD`] ahead of `now`.
fn paused(
    reason: String,
    since_unix_ms: i64,
    now: OffsetDateTime,
) -> Result<SchedulerStatus, Unchecked> {
    let token = |r: &str| {
        (1..=MAX_REASON).contains(&r.len())
            && r.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    if !token(&reason) {
        return Err(Unchecked::Reason);
    }
    if since_unix_ms < 0 {
        return Err(Unchecked::Since);
    }
    let since = OffsetDateTime::from_unix_timestamp_nanos(i128::from(since_unix_ms) * 1_000_000)
        .map_err(|_| Unchecked::Since)?;
    if since > now + SINCE_AHEAD {
        return Err(Unchecked::Since);
    }
    Ok(SchedulerStatus {
        state: SchedulerRunState::Paused,
        reason: Some(reason),
        since: Some(since),
    })
}

/// `None`: this controller's scheduler does not lead, or said nothing yet. A state this version does
/// not know is sent unset, and an unset one is refused. What comes is checked as input from another
/// program: a pause as [`paused`] says.
impl Wire for Option<SchedulerStatus> {
    type Message = v1::SchedulerState;
    fn to_wire(self) -> v1::SchedulerState {
        use v1::scheduler_state::State;
        let state = match self {
            None => Some(State::None(v1::Unit {})),
            Some(s) => match s.state {
                SchedulerRunState::Placing => Some(State::Placing(v1::Unit {})),
                SchedulerRunState::Paused => Some(State::Paused(v1::SchedulerPaused {
                    reason: s.reason.unwrap_or_default(),
                    since_unix_ms: unix_ms(s.since),
                })),
                SchedulerRunState::Unknown => None,
            },
        };
        v1::SchedulerState { state }
    }
    fn from_wire(m: v1::SchedulerState) -> Result<Self, WireError> {
        use v1::scheduler_state::State;
        Ok(
            match m.state.ok_or_else(|| unknown("the scheduler's state"))? {
                State::None(_) => None,
                State::Placing(_) => Some(SchedulerStatus {
                    state: SchedulerRunState::Placing,
                    reason: None,
                    since: None,
                }),
                State::Paused(p) => Some(
                    paused(p.reason, p.since_unix_ms, OffsetDateTime::now_utc())
                        .map_err(|e| refused(e.to_string()))?,
                ),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// What is shown at each moment: nothing for the first seconds without a scheduling program,
    /// then that none runs, since the last time one was there; what an open call said; nothing from
    /// a new call before it says something. A call too short does not count as one that was there.
    #[test]
    fn what_is_shown_follows_the_calls() {
        let (t0, w0) = now();
        let at = |s: u64| (t0 + Duration::from_secs(s), w0 + Duration::from_secs(s));
        let away = |s: u64| {
            Some(SchedulerStatus {
                state: SchedulerRunState::Paused,
                reason: Some(SCHEDULER_NOT_RUNNING.into()),
                since: Some(at(s).1),
            })
        };
        let placing = Some(SchedulerStatus {
            state: SchedulerRunState::Placing,
            reason: None,
            since: None,
        });
        let mut t = Told {
            call: 0,
            open: None,
            there: at(0),
            led: Some(at(0)),
            said: None,
            warned: None,
        };
        assert_eq!(t.shown(at(4)), None);
        assert_eq!(t.shown(at(5)), away(0));
        let first = t.came(at(10));
        assert_eq!(t.shown(at(30)), None, "it said nothing yet");
        t.said = placing.clone();
        assert_eq!(t.shown(at(30)), placing);
        t.ended(first, at(40));
        assert_eq!(t.shown(at(44)), None);
        assert_eq!(t.shown(at(45)), away(40));
        // Two seconds are not a program that is there.
        let short = t.came(at(50));
        t.ended(short, at(52));
        assert_eq!(t.shown(at(53)), away(40));
        // Replaced: the older's end counts for nothing, nor does what it said.
        let old = t.came(at(60));
        t.said = placing;
        let new = t.came(at(70));
        assert_eq!(t.shown(at(71)), None);
        t.ended(old, at(80));
        assert!(t.open.is_some());
        t.ended(new, at(90));
        assert_eq!(t.shown(at(100)), away(90));
        // The wall clock stepped back by a minute: no time shown is ahead of it.
        let back = (at(100).0, at(40).1);
        assert_eq!(t.shown(back), away(40));
        t.came(at(100));
        t.said = away(95);
        assert_eq!(t.shown(back), away(40));
        assert_eq!(t.shown(at(100)), away(95));
    }

    /// #144 S2-8c (spec-144-s2-8 section 17), here since #571 AS-3: what is shown of the scheduler,
    /// case by case. The 5 s of a scheduling program that is away are counted from the latest of the
    /// controller program's start, the new lead and the end of the last call that stayed (fails
    /// first without the lead: a new leader showed it at once, since before its lead).
    #[test]
    fn a_scheduling_program_is_away_only_when_it_does_not_call() {
        let (t0, w0) = now();
        let at = |s: u64| (t0 + Duration::from_secs(s), w0 + Duration::from_secs(s));
        // It was there until `there`; at `now`, on a controller that has led since `led`.
        let shows = |now, led: Option<u64>, t: &mut Told| {
            t.leads(false, at(0));
            if let Some(led) = led {
                t.leads(true, at(led));
                t.leads(true, at(now));
            }
            t.shown(at(now))
        };
        let last = |there| Told {
            call: 0,
            open: None,
            there: at(there),
            led: None,
            said: None,
            warned: None,
        };
        let away = |since| {
            Some(SchedulerStatus {
                state: SchedulerRunState::Paused,
                reason: Some(SCHEDULER_NOT_RUNNING.into()),
                since: Some(at(since).1),
            })
        };
        let says = Some(SchedulerStatus {
            state: SchedulerRunState::Placing,
            reason: None,
            since: None,
        });
        // It does not lead: nothing, however long none was there.
        assert_eq!(shows(1000, None, &mut last(10)), None);
        // Never called: from the controller program's start, or the lead's if later.
        let mut never = last(10);
        assert_eq!(shows(14, Some(10), &mut never), None);
        assert_eq!(shows(15, Some(10), &mut never), away(10));
        assert_eq!(shows(104, Some(100), &mut never), None);
        assert_eq!(shows(105, Some(100), &mut never), away(100));
        // Its last call ended.
        let mut ended = last(200);
        assert_eq!(shows(204, Some(100), &mut ended), None);
        assert_eq!(shows(205, Some(100), &mut ended), away(200));
        // A new lead after a call that ended long ago.
        assert_eq!(shows(304, Some(300), &mut ended), None);
        assert_eq!(shows(305, Some(300), &mut ended), away(300));
        // One that calls: its word, for as long as its call is open.
        ended.came(at(310));
        ended.said = says.clone();
        assert_eq!(shows(900, Some(100), &mut ended), says);
        // A program that ends again and again (fails first: each call began the 5 s again): it
        // stayed until 400, then calls that live 1 s every 3 s. Between them it is away since 400,
        // one beginning, from 405 on; while a call is open, its word.
        let mut t = last(10);
        let call = t.came(at(300));
        t.ended(call, at(400));
        for n in 0..90 {
            let came = 402 + 3 * n;
            let between = if came < 405 { None } else { away(400) };
            assert_eq!(
                shows(came, Some(100), &mut t),
                between,
                "before the call at {came}"
            );
            let call = t.came(at(came));
            t.said = says.clone();
            assert_eq!(shows(came, Some(100), &mut t), says);
            t.ended(call, at(came + 1));
        }
        // One replaced by a newer call: the older one had stayed, so the newer one's early end
        // counts from the change.
        let mut t = last(10);
        let older = t.came(at(800));
        let newer = t.came(at(900));
        t.ended(older, at(900));
        assert!(t.open.is_some());
        t.ended(newer, at(901));
        assert_eq!(shows(904, Some(100), &mut t), None);
        assert_eq!(shows(905, Some(100), &mut t), away(900));
    }

    /// States that fail their checks are warned of once a minute, and the warning's error repeats
    /// none of what the other program said.
    #[test]
    fn a_failing_state_is_warned_of_once_a_minute_without_its_text() {
        let mut last = None;
        let zero = Instant::now();
        let warned =
            [0, 1, 59, 60, 61, 119, 120].map(|s| due(&mut last, zero + Duration::from_secs(s)));
        assert_eq!(warned, [true, false, false, true, false, false, true]);
        for (reason, since_unix_ms) in [("Quokka 4242", 1), ("quokka", -4242)] {
            let state = Some(v1::scheduler_state::State::Paused(v1::SchedulerPaused {
                reason: reason.into(),
                since_unix_ms,
            }));
            let error = <Option<SchedulerStatus>>::from_wire(v1::SchedulerState { state })
                .unwrap_err()
                .to_string();
            assert!(!error.to_lowercase().contains("quokka"), "{error}");
            assert!(!error.contains("4242"), "{error}");
        }
    }

    /// A state crosses as it is, to the millisecond; one left unset, or a pause whose reason or
    /// time the other program may not say, is refused.
    #[test]
    fn a_state_crosses_checked() {
        let paused = |reason: &str, since_unix_ms| v1::SchedulerState {
            state: Some(v1::scheduler_state::State::Paused(v1::SchedulerPaused {
                reason: reason.into(),
                since_unix_ms,
            })),
        };
        let since = OffsetDateTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        let status = |state, reason: Option<&str>, since| {
            Some(SchedulerStatus {
                state,
                reason: reason.map(str::to_owned),
                since,
            })
        };
        for s in [
            None,
            status(SchedulerRunState::Placing, None, None),
            status(
                SchedulerRunState::Paused,
                Some("waiting_for_nodes"),
                Some(since),
            ),
        ] {
            let back = <Option<SchedulerStatus>>::from_wire(s.clone().to_wire()).unwrap();
            assert_eq!(back, s);
        }
        let later = unix_ms(Some(OffsetDateTime::now_utc() + Duration::from_secs(60)));
        for bad in [
            v1::SchedulerState { state: None },
            paused("", 1),
            paused("Waiting", 1),
            paused("a b", 1),
            paused(&"a".repeat(MAX_REASON + 1), 1),
            paused("waiting_for_nodes", -1),
            paused("waiting_for_nodes", later),
        ] {
            let read = <Option<SchedulerStatus>>::from_wire(bad.clone());
            assert!(read.is_err(), "{bad:?}");
        }
    }

    /// S7 of spec-144-s2-8, here since #571 AS-3: a pause's checks one by one, at a fixed clock.
    #[test]
    fn a_state_is_checked_as_input_from_another_program() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let ms = now.unix_timestamp() * 1000;
        let checked = |reason: &str, since| paused(reason.into(), since, now);
        assert_eq!(
            checked("a_1", ms + 5000),
            Ok(SchedulerStatus {
                state: SchedulerRunState::Paused,
                reason: Some("a_1".into()),
                since: Some(now + Duration::from_secs(5))
            })
        );
        assert_eq!(checked(&"a".repeat(64), ms).map(|_| ()), Ok(()));
        for (reason, since) in [
            (&*"a".repeat(65), ms),
            ("A", ms),
            ("a-b", ms),
            ("a b", ms),
            ("", ms),
            ("é", ms),
        ] {
            assert_eq!(checked(reason, since), Err(Unchecked::Reason), "{reason}");
        }
        assert_eq!(checked("a", ms + 5001), Err(Unchecked::Since));
        assert_eq!(checked("a", i64::MAX), Err(Unchecked::Since));
        // Before the Unix epoch (a negative year may not be written in RFC 3339).
        for before in [-1, i64::MIN, -62_200_000_000_000] {
            assert_eq!(checked("a", before), Err(Unchecked::Since), "{before}");
        }
        assert_eq!(checked("a", 0).map(|_| ()), Ok(()));
    }
}
