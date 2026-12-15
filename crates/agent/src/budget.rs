//! The node's side of the controller's write budget (#158): what a session does when the
//! controller refuses one of its reports (`ReportInstance`, `ReportPool`, `ReportVolume`) because
//! the node made too many store writes.
//!
//! - The refusal is `RESOURCE_EXHAUSTED`, with how long to wait in
//!   [`torngat_proto::leader::RETRY_AFTER`]. The session goes on: the report is not marked as
//!   sent, so a later pass sends the latest state of its object, not the one refused.
//! - The wait is the hint through [`crate::sync::accepted_retry_hint`] (60 s at most), [`NO_HINT`]
//!   when absent or shorter, plus up to a quarter of it at random, so that nodes refused together
//!   do not come back together. No charged report is sent before it is over.
//! - A report that gives something back (an instance being deleted, a volume `deleted` or closed,
//!   a pool `released`) is sent all the same: the controller never refuses those for the budget.
//! - `CANCELLED` on a report (the controller cut a call at its server timeout) is taken as a
//!   refusal with no hint.
//! - Nothing else waits for it: a refused report delays no start and no stop.
//!
//! `Register` is not covered: a failed `Register` of the status loop is logged and sent again, as
//! before.

use std::time::Duration;

use tokio::time::Instant;
use torngat_proto::leader::RETRY_AFTER;

/// The wait after a refusal that names none (or names less), and after `CANCELLED`: the
/// controller's own floor.
pub const NO_HINT: Duration = Duration::from_secs(1);

/// The reports of one session held back after a refusal, and how many were refused.
#[derive(Debug, Default)]
pub struct HeldBack {
    until: Option<Instant>,
    refusals: u64,
}

impl HeldBack {
    /// Whether a report may be sent at `now`: one that gives back always, a charged one once no
    /// wait is running.
    pub fn allows(&self, gives_back: bool, now: Instant) -> bool {
        gives_back || self.until.is_none_or(|u| u <= now)
    }

    /// When charged reports may be sent again, while they are held back.
    pub fn until(&self) -> Option<Instant> {
        self.until
    }

    /// The wait is over: the caller makes a pass, which sends the latest state.
    pub fn release(&mut self) {
        self.until = None;
    }

    /// How many reports the controller refused in this session.
    pub fn refusals(&self) -> u64 {
        self.refusals
    }

    /// Takes the answer `status` to a report sent at `now`: whether it is a refusal for the budget
    /// (`RESOURCE_EXHAUSTED`, or `CANCELLED`). If so, charged reports are held back for the wait
    /// (see the module), `random` choosing its spread; a wait already running is never shortened.
    pub fn refused(&mut self, status: &tonic::Status, now: Instant, random: u64) -> bool {
        let wait = match status.code() {
            tonic::Code::ResourceExhausted => hint(status),
            tonic::Code::Cancelled => NO_HINT,
            _ => return false,
        };
        let until = now + wait + crate::backoff::phase(wait / 4, random);
        if self.until.is_none() {
            tracing::info!(
                wait_ms = u64::try_from((until - now).as_millis()).unwrap_or(u64::MAX),
                "the controller refused a report: reports wait"
            );
        }
        self.until = Some(self.until.map_or(until, |u| u.max(until)));
        self.refusals += 1;
        true
    }
}

/// The wait `status` asks for: its hint, accepted as [`crate::sync::accepted_retry_hint`] does,
/// at least [`NO_HINT`].
fn hint(status: &tonic::Status) -> Duration {
    status
        .metadata()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .map_or(NO_HINT, crate::sync::accepted_retry_hint)
        .max(NO_HINT)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn exhausted(hint: Option<&str>) -> tonic::Status {
        let mut s = tonic::Status::resource_exhausted("too many writes");
        if let Some(h) = hint {
            s.metadata_mut().insert(RETRY_AFTER, h.parse().unwrap());
        }
        s
    }

    /// The wait after `status`, at the shortest (`random` 0) and the longest (`u64::MAX`).
    fn waits(status: &tonic::Status) -> (Duration, Duration) {
        let now = Instant::now();
        let at = |random| {
            let mut h = HeldBack::default();
            assert!(h.refused(status, now, random));
            h.until().unwrap() - now
        };
        (at(0), at(u64::MAX))
    }

    #[test]
    fn the_wait_is_the_hint_cut_to_a_minute_with_up_to_a_quarter_more() {
        let ms = Duration::from_millis;
        assert_eq!(waits(&exhausted(Some("4000"))).0, ms(4000));
        let (short, long) = waits(&exhausted(Some("4000")));
        assert!(long > short && long < ms(5000), "{long:?}");
        // Cut to 60 s.
        let (short, long) = waits(&exhausted(Some("3600000")));
        assert_eq!(short, ms(60_000));
        assert!(long < ms(75_000));
        // Absent, not a number, or below the floor: 1 s.
        for h in [None, Some("soon"), Some("0"), Some("200")] {
            let (short, long) = waits(&exhausted(h));
            assert_eq!(short, NO_HINT, "{h:?}");
            assert!(long < ms(1250), "{h:?}");
        }
        // The server's cut: as no hint.
        assert_eq!(waits(&tonic::Status::cancelled("timeout")).0, NO_HINT);
    }

    #[test]
    fn only_a_refusal_holds_back_and_giving_back_is_never_held() {
        let now = Instant::now();
        let mut h = HeldBack::default();
        for s in [
            tonic::Status::unavailable("x"),
            tonic::Status::not_found("x"),
            tonic::Status::internal("x"),
        ] {
            assert!(!h.refused(&s, now, 0));
        }
        assert_eq!((h.until(), h.refusals()), (None, 0));
        assert!(h.allows(false, now));
        assert!(h.refused(&exhausted(Some("2000")), now, 0));
        assert!(!h.allows(false, now + Duration::from_millis(1999)));
        assert!(h.allows(true, now));
        assert!(h.allows(false, now + Duration::from_millis(2000)));
        // A shorter wait does not cut a longer one.
        assert!(h.refused(&tonic::Status::cancelled("x"), now, 0));
        assert_eq!(h.until(), Some(now + Duration::from_millis(2000)));
        assert_eq!(h.refusals(), 2);
        h.release();
        assert!(h.allows(false, now));
    }
}
