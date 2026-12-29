//! The node's side of the controller's write budget (#158): what a session does when the
//! controller refuses one of its reports (`ReportInstance`, `ReportPool`, `ReportVolume`,
//! `ReportImage`) or its `Register` because the node made too many store writes.
//!
//! - The refusal is `RESOURCE_EXHAUSTED` **with** how long to wait in
//!   [`torngat_proto::leader::RETRY_AFTER`]. The session goes on: the report is not marked as
//!   sent, so a later pass sends the latest state of its object, not the one refused.
//!   `RESOURCE_EXHAUSTED` without that header is not a refusal for the budget (tonic gives that
//!   code itself, e.g. to a message too large): handled as before.
//! - The wait is the hint through [`crate::sync::accepted_retry_hint`] (60 s at most), at least
//!   [`NO_HINT`] (also when the header does not read as a number), plus up to a quarter of it at
//!   random, so that nodes refused together do not come back together. No charged report is sent
//!   before it is over.
//! - A report that gives something back (an instance reported stopped that newly confirms its
//!   delete, a volume `deleted` or closed, a pool `released`) is sent all the same: the controller
//!   never refuses those for the budget.
//! - `CANCELLED` on a report (the controller cut a call at its server timeout) is taken as a
//!   refusal with no hint, except the [`CANCELLED_IN_A_ROW`]th in a row with no report taken in
//!   between: that one is handled as before (it ends the session), so that a controller that cuts
//!   every call does not keep the node in a session that does nothing.
//! - Nothing else waits for it: a refused report delays no start and no stop, except a volume's
//!   first format, which waits for its `format_started` report (about a second in this release,
//!   as the controller's hint is 1 s; at most 75 s if a controller asks for more).
//!
//! `Register`, refused the same way (`RESOURCE_EXHAUSTED` with the hint; owner's decision of
//! 2026-12-19), waits as long ([`wait_after`]):
//!
//! - at a session's start, it is sent again on the same connection once the wait is over, at
//!   most [`REGISTER_RESENDS`] times; refused once more, or failed in any other way, it ends the
//!   session as before, and the node comes back by its backoff. Nothing else of the session
//!   (heartbeats, `Sync`, reports) starts meanwhile: the node is not heard for the waits.
//! - in the status loop, nothing is sent before the wait is over; then the latest status is,
//!   the full inventory included when the refused `Register` was a full look's (it is looked at
//!   again once the wait is over, not a period later). That wait also delays a `Register` the
//!   controller would take as exempt, such as the one that ends the wait of a removal of the
//!   node's controller role, by up to the hint. After a failure that passes by
//!   itself (a store that does not answer, a conflict) it is sent again too, after the waits between
//!   connections ([`crate::backoff`]: at random under 1 s, then 2 s, up to 20 s). After any other
//!   failure, only at the next change or the next look.

use std::time::Duration;

use tokio::time::Instant;
use torngat_proto::leader::RETRY_AFTER;

/// The wait after a refusal that names none (or names less), and after `CANCELLED`: the
/// controller's own floor.
pub const NO_HINT: Duration = Duration::from_secs(1);

/// Times a session's first `Register`, refused for the budget, is sent again after its wait.
pub const REGISTER_RESENDS: u32 = 3;

/// The `CANCELLED` answer, counted in a row with no report taken in between, that is no longer
/// taken as a refusal ([`HeldBack::refused`]): five, about five seconds of cut calls at least.
pub const CANCELLED_IN_A_ROW: u32 = 5;

/// The reports of one session held back after a refusal, and how many were refused.
#[derive(Debug, Default)]
pub struct HeldBack {
    until: Option<Instant>,
    refusals: u64,
    /// `CANCELLED` answers since the last report taken.
    cancelled: u32,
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

    /// How many reports the controller refused in this session (logged when a hold starts).
    #[cfg(test)]
    fn refusals(&self) -> u64 {
        self.refusals
    }

    /// The controller took a report.
    pub fn taken(&mut self) {
        self.cancelled = 0;
    }

    /// Takes the answer `status` to a report sent at `now`: whether it is a refusal for the budget
    /// (`RESOURCE_EXHAUSTED` with its hint, or `CANCELLED` short of [`CANCELLED_IN_A_ROW`]). If
    /// so, charged reports are held back for the wait (see the module), `random` choosing its
    /// spread; a wait already running is never shortened.
    pub fn refused(&mut self, status: &tonic::Status, now: Instant, random: u64) -> bool {
        let wait = match status.code() {
            tonic::Code::ResourceExhausted => match hint(status) {
                Some(w) => w,
                None => return false,
            },
            tonic::Code::Cancelled => {
                self.cancelled = self.cancelled.saturating_add(1);
                if self.cancelled >= CANCELLED_IN_A_ROW {
                    return false;
                }
                NO_HINT
            }
            _ => return false,
        };
        let until = now + spread(wait, random);
        self.refusals += 1;
        if self.until.is_none() {
            tracing::info!(
                wait_ms = u64::try_from((until - now).as_millis()).unwrap_or(u64::MAX),
                refusals = self.refusals,
                "the controller refused a report: reports wait"
            );
        }
        self.until = Some(self.until.map_or(until, |u| u.max(until)));
        true
    }
}

/// How long to wait after `status`, a refusal for the budget (`RESOURCE_EXHAUSTED` with its hint),
/// as after a refused report: the hint as [`crate::sync::accepted_retry_hint`] takes it, at least
/// [`NO_HINT`], plus up to a quarter at random (`random`). `None`: not such a refusal.
pub fn wait_after(status: &tonic::Status, random: u64) -> Option<Duration> {
    if status.code() != tonic::Code::ResourceExhausted {
        return None;
    }
    hint(status).map(|wait| spread(wait, random))
}

/// `wait`, plus up to a quarter of it chosen by `random`, so that nodes refused together do not
/// come back together.
fn spread(wait: Duration, random: u64) -> Duration {
    wait + crate::backoff::phase(wait / 4, random)
}

/// The wait `status` asks for, if it carries a hint: accepted as
/// [`crate::sync::accepted_retry_hint`] does, at least [`NO_HINT`].
fn hint(status: &tonic::Status) -> Option<Duration> {
    let sent = status.metadata().get(RETRY_AFTER)?;
    let wait = sent
        .to_str()
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(NO_HINT, crate::sync::accepted_retry_hint);
    Some(wait.max(NO_HINT))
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
        // Not a number, or below the floor: 1 s.
        for h in [Some("soon"), Some("0"), Some("200")] {
            let (short, long) = waits(&exhausted(h));
            assert_eq!(short, NO_HINT, "{h:?}");
            assert!(long < ms(1250), "{h:?}");
        }
        // The server's cut: as no hint.
        assert_eq!(waits(&tonic::Status::cancelled("timeout")).0, NO_HINT);
    }

    /// #158: a refused `Register` waits as a refused report does: the hint, at least a second, at
    /// most a minute, plus up to a quarter; only `RESOURCE_EXHAUSTED` with its hint (a `CANCELLED`
    /// `Register` is not taken as a refusal: it ends a session's start as before).
    #[test]
    fn a_refused_register_waits_as_a_report_does() {
        let ms = Duration::from_millis;
        for (status, (short, long)) in [
            (exhausted(Some("4000")), waits(&exhausted(Some("4000")))),
            (
                exhausted(Some("3600000")),
                waits(&exhausted(Some("3600000"))),
            ),
            (exhausted(Some("soon")), waits(&exhausted(Some("soon")))),
        ] {
            assert_eq!(wait_after(&status, 0), Some(short));
            assert_eq!(wait_after(&status, u64::MAX), Some(long));
        }
        assert_eq!(wait_after(&exhausted(Some("4000")), 0), Some(ms(4000)));
        for status in [
            exhausted(None),
            tonic::Status::cancelled("Timeout expired"),
            tonic::Status::unavailable("x"),
        ] {
            assert_eq!(wait_after(&status, 0), None, "{status:?}");
        }
    }

    /// `RESOURCE_EXHAUSTED` without the header is not the budget's (tonic's own, for a message
    /// too large): not a refusal, nothing held back.
    #[test]
    fn resource_exhausted_without_a_hint_is_not_a_refusal() {
        let mut h = HeldBack::default();
        assert!(!h.refused(&exhausted(None), Instant::now(), 0));
        assert_eq!((h.until(), h.refusals()), (None, 0));
    }

    /// The fifth `CANCELLED` in a row is not a refusal (the session ends on it); a report taken in
    /// between starts the count again.
    #[test]
    fn cancelled_in_a_row_stops_being_a_refusal() {
        let cut = tonic::Status::cancelled("Timeout expired");
        let now = Instant::now();
        let mut h = HeldBack::default();
        for _ in 1..CANCELLED_IN_A_ROW {
            assert!(h.refused(&cut, now, 0));
        }
        h.taken();
        for _ in 1..CANCELLED_IN_A_ROW {
            assert!(h.refused(&cut, now, 0));
        }
        // A refusal with a hint does not start the count again.
        assert!(h.refused(&exhausted(Some("1000")), now, 0));
        assert!(!h.refused(&cut, now, 0));
        assert_eq!(h.refusals(), 2 * u64::from(CANCELLED_IN_A_ROW - 1) + 1);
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
