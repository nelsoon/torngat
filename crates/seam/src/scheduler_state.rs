//! The scheduler's state on its way to the operators' API (`status.scheduler`, #571 AS-3; owner's
//! decision Q570 a), protocol 16: the scheduling program says it to the controller program on a
//! stream of its own socket (`Scheduling.State`, [`crate::client::Client::report_scheduler`]), the
//! controller program keeps the last word in memory ([`SchedulerSays`]), and a program that serves
//! node reads asks for it (`Scheduler.State`, [`crate::Seam::scheduler_state`]). Display only:
//! nothing decides from it, and it is never stored. No program does either yet: until the switch
//! the liveness stream carries the state ([`crate::heard`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::watch;
use torngat_api::node::{SCHEDULER_NOT_RUNNING, SchedulerRunState, SchedulerStatus};
use torngat_proto::seam::v1;

use crate::heard;
use crate::wire::{Wire, WireError, refused, unknown};

/// How long the scheduling program is away before it is said not to run, and how long its call
/// must last to count as one that is there: the liveness stream's.
const AWAY_AFTER: Duration = heard::TIMING.away_after;

/// The least time between two states the server takes of one call: the next waits unread, so that
/// a scheduling program that says too much is slowed down, not queued.
pub(crate) const TAKEN_EVERY: Duration = Duration::from_millis(50);

/// The least time between two states the client sends; the changes between are coalesced.
pub(crate) const SAID_EVERY: Duration = Duration::from_millis(100);

/// How long the client waits for a change before it says the state again: the server drops one that
/// fails its checks, as a pause whose time is ahead of its clock, which may pass them later.
pub(crate) const SAID_AGAIN: Duration = Duration::from_secs(5);

/// The least time between two warnings of states that failed their checks.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// A moment, on this process's clock and on the wall clock.
type Moment = (Instant, OffsetDateTime);

fn now() -> Moment {
    (Instant::now(), OffsetDateTime::now_utc())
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

    /// What is shown at `now` on a controller that leads: what the open call said; without one, for
    /// [`AWAY_AFTER`] nothing, then that no scheduling program runs, since when. A time is never
    /// ahead of `now`: after a step back of the wall clock who asks would refuse it.
    fn shown(&self, now: Moment) -> Option<SchedulerStatus> {
        let away = now.0.saturating_duration_since(self.there.0) >= AWAY_AFTER;
        let mut shown = if self.open.is_some() {
            self.said.clone()
        } else {
            away.then(|| SchedulerStatus {
                state: SchedulerRunState::Paused,
                reason: Some(SCHEDULER_NOT_RUNNING.into()),
                since: Some(self.there.1),
            })
        }?;
        shown.since = shown.since.map(|s| s.min(now.1));
        Some(shown)
    }

    /// Whether to warn at `now` of a state that failed its checks: once each [`WARN_EVERY`].
    fn warns(&mut self, now: Instant) -> bool {
        let due = self
            .warned
            .is_none_or(|w| now.saturating_duration_since(w) >= WARN_EVERY);
        if due {
            self.warned = Some(now);
        }
        due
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

    /// What is shown now on a controller that leads.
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
                    if t.warns(Instant::now()) {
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

/// `None`: this controller's scheduler does not lead, or said nothing yet. A state this version does
/// not know is sent unset, and an unset one is refused. What comes is checked as input from another
/// program: a pause as [`heard::paused`] says.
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
                    since_unix_ms: heard::unix_ms(s.since),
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
                    heard::paused(p.reason, p.since_unix_ms, OffsetDateTime::now_utc())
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

    /// States that fail their checks are warned of once a minute, and the warning's error repeats
    /// none of what the other program said.
    #[test]
    fn a_failing_state_is_warned_of_once_a_minute_without_its_text() {
        let mut t = Told {
            call: 0,
            open: None,
            there: now(),
            said: None,
            warned: None,
        };
        let zero = Instant::now();
        let warned = [0, 1, 59, 60, 61, 119, 120].map(|s| t.warns(zero + Duration::from_secs(s)));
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
        let later = heard::unix_ms(Some(OffsetDateTime::now_utc() + Duration::from_secs(60)));
        for bad in [
            v1::SchedulerState { state: None },
            paused("", 1),
            paused("Waiting", 1),
            paused("a b", 1),
            paused(&"a".repeat(heard::MAX_REASON + 1), 1),
            paused("waiting_for_nodes", -1),
            paused("waiting_for_nodes", later),
        ] {
            let read = <Option<SchedulerStatus>>::from_wire(bad.clone());
            assert!(read.is_err(), "{bad:?}");
        }
    }
}
