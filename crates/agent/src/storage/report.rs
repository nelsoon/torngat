//! Sending the reports of pools and volumes to the controller.

use torngat_api::storage::Volume;
use torngat_proto::v1::{ReportResponse, VolumeReport};
use uuid::Uuid;

use crate::AgentError;
use crate::budget::HeldBack;

/// Whether `r` gives back the volume `v` as the controller holds it: its blocks gone, its grant
/// over, or closed while the controller has it open.
fn volume_gives_back(v: &Volume, r: &VolumeReport) -> bool {
    r.deleted || r.released || (v.status.is_open() && !r.open)
}

/// Sends the report `r` of volume `v` ([`report`]). While it says that a format started and the
/// controller does not hold that of `v` yet, it is sent even when it is the last one sent (a
/// controller that dropped it): a format waits for its record, so the report goes again at each
/// pass until it is stored.
pub(super) async fn report_volume<F>(
    sent: &mut Option<VolumeReport>,
    v: &Volume,
    r: VolumeReport,
    holdback: &mut HeldBack,
    send: impl FnOnce(VolumeReport) -> F,
) -> Result<(), AgentError>
where
    F: std::future::Future<Output = Result<tonic::Response<ReportResponse>, tonic::Status>>,
{
    if r.format_started && !v.status.format_started {
        *sent = None;
    }
    let gives_back = volume_gives_back(v, &r);
    report(sent, v.metadata.uid, r, gives_back, holdback, send).await
}

/// Sends `r` of object `uid` unless it was the last one `sent`, or `holdback` holds it back (it
/// does not hold back one that `gives_back`). A report that the controller refused concerns that
/// object only: the others go on. One refused for the write budget is not marked as sent.
pub(super) async fn report<R: PartialEq + Clone, F>(
    sent: &mut Option<R>,
    uid: Uuid,
    r: R,
    gives_back: bool,
    holdback: &mut HeldBack,
    send: impl FnOnce(R) -> F,
) -> Result<(), AgentError>
where
    F: std::future::Future<Output = Result<tonic::Response<ReportResponse>, tonic::Status>>,
{
    use tonic::Code;
    let now = tokio::time::Instant::now;
    if sent.as_ref() == Some(&r) || !holdback.allows(gives_back, now()) {
        return Ok(());
    }
    match send(r.clone()).await {
        Ok(_) => {
            holdback.taken();
            *sent = Some(r);
            Ok(())
        }
        Err(s) if holdback.refused(&s, now(), crate::backoff::spread_seed()) => Ok(()),
        Err(s)
            if matches!(
                s.code(),
                Code::InvalidArgument
                    | Code::PermissionDenied
                    | Code::NotFound
                    | Code::FailedPrecondition
            ) =>
        {
            tracing::warn!(%uid, status = %s, "report rejected");
            Ok(())
        }
        Err(s) => Err(s.into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::storage::testing::{self, exhausted, object};
    use torngat_api::storage::VolumeUse;

    /// What [`report`] does with a send that answers `answer`: its result, whether `send` was
    /// called, and whether the report is now marked as sent.
    async fn sent_with(
        holdback: &mut HeldBack,
        gives_back: bool,
        answer: Result<(), tonic::Status>,
    ) -> (bool, bool, bool) {
        let mut sent = None;
        let uid = Uuid::now_v7();
        let called = std::cell::Cell::new(false);
        let r = report(&mut sent, uid, 1u8, gives_back, holdback, |_| {
            called.set(true);
            std::future::ready(answer.map(|()| tonic::Response::new(ReportResponse {})))
        })
        .await;
        (r.is_ok(), called.get(), sent.is_some())
    }

    /// A report that a format started is sent again at each pass until the controller has stored
    /// it, also when the report is the same as the last one sent (a controller that dropped the
    /// first one); once stored, it is not sent again.
    #[tokio::test]
    async fn format_started_is_sent_again_until_it_is_stored() {
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready"}),
        );
        let r = VolumeReport {
            format_started: true,
            ..Default::default()
        };
        let mut sent = None;
        let mut holdback = HeldBack::default();
        // One pass, as `reconcile` sends a volume's report: whether `send` was called.
        let mut pass = async |v: &Volume| {
            let called = std::cell::Cell::new(false);
            report_volume(&mut sent, v, r.clone(), &mut holdback, |_| {
                called.set(true);
                std::future::ready(Ok(tonic::Response::new(ReportResponse {})))
            })
            .await
            .unwrap();
            called.get()
        };
        assert!(pass(&v).await, "the first report");
        // The controller dropped it: its volume still has no record.
        assert!(pass(&v).await, "sent again");
        assert!(pass(&v).await, "and again, until stored");
        v.status.format_started = true;
        assert!(!pass(&v).await, "stored: not sent again");
    }

    /// A pool or volume report refused for the write budget (or cut by the controller's timeout)
    /// does not end the session and is not marked as sent; until the hint is over, no charged
    /// report is sent, and one that gives back is.
    #[tokio::test(start_paused = true)]
    async fn a_refused_storage_report_keeps_the_session_and_holds_back_the_charged_ones() {
        let mut h = HeldBack::default();
        assert_eq!(
            sent_with(&mut h, false, Err(exhausted("5000"))).await,
            (true, true, false)
        );
        assert_eq!(sent_with(&mut h, false, Ok(())).await, (true, false, false));
        assert_eq!(sent_with(&mut h, true, Ok(())).await, (true, true, true));
        tokio::time::advance(std::time::Duration::from_millis(6250)).await;
        assert_eq!(sent_with(&mut h, false, Ok(())).await, (true, true, true));
        let mut h = HeldBack::default();
        assert_eq!(
            sent_with(&mut h, false, Err(tonic::Status::cancelled("cut"))).await,
            (true, true, false)
        );
        assert!(h.until().is_some());
        // Any other error still ends the session, as before.
        let mut h = HeldBack::default();
        let r = sent_with(&mut h, false, Err(tonic::Status::unavailable("x"))).await;
        assert_eq!(r, (false, true, false));
        assert!(h.until().is_none());
    }

    /// A volume report gives back once its blocks are gone, or once it is closed while the
    /// controller has it open; a pool's once it is `released` (in [`Storage::reconcile`]).
    #[test]
    fn a_volume_gives_back_when_deleted_or_closed() {
        let mut v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "ready"}),
        );
        testing::grant(&mut v, VolumeUse::Instance(Uuid::from_u128(1)));
        v.status.grants[0].open = true;
        let r = |deleted, open| VolumeReport {
            deleted,
            open,
            ..Default::default()
        };
        assert!(volume_gives_back(&v, &r(false, false)));
        assert!(!volume_gives_back(&v, &r(false, true)));
        assert!(volume_gives_back(&v, &r(true, false)));
        v.status.grants[0].open = false;
        assert!(!volume_gives_back(&v, &r(false, false)));
        assert!(!volume_gives_back(&v, &r(false, true)));
        assert!(volume_gives_back(&v, &r(true, false)));
    }
}
