#![allow(clippy::unwrap_used)]
use super::*;

const S: fn(u64) -> Duration = Duration::from_secs;

fn wall() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap()
}

fn stored(state: ReachabilityState) -> Reachability {
    Reachability {
        state,
        since: OffsetDateTime::UNIX_EPOCH,
        last_seen: None,
    }
}

/// The decision of the pass for one node, on a controlled clock: `offline` only after 60 s of
/// silence and 60 s of leading, with the last heartbeat as `last_seen`; `online` once heard again;
/// nothing written while the stored state holds.
#[test]
fn the_pass_writes_only_a_change() {
    use ReachabilityState::*;
    let t0 = Instant::now();
    let at = |s: u64| (t0 + S(s), wall());
    let heard = Some(t0);
    let online_ = stored(Online);
    let offline_ = stored(Offline);
    // Heard 59 s ago: nothing, whatever the stored state but `offline`.
    for s in [None, Some(&online_)] {
        assert_eq!(change(s, heard, t0, at(59)), None, "{s:?}");
    }
    // Silent for 60 s, and led as long: `offline`, last seen 60 s before the write.
    let to = change(Some(&online_), heard, t0, at(60)).unwrap();
    assert_eq!(to.state, Offline);
    assert_eq!(to.since, wall());
    assert_eq!(to.last_seen, Some(wall() - time::Duration::seconds(60)));
    // Also from no state or a state of a later release.
    for s in [None, Some(stored(Unknown))] {
        let to = change(s.as_ref(), heard, t0, at(61)).unwrap();
        assert_eq!(to.state, Offline);
    }
    // Already `offline`: nothing.
    assert_eq!(change(Some(&offline_), heard, t0, at(600)), None);
    // Led for less than 60 s: nothing, heard or never heard.
    let led = t0 + S(100);
    for h in [heard, None] {
        assert_eq!(change(Some(&online_), h, led, at(159)), None);
    }
    // Never heard by this leader, led 60 s: `offline` with no `last_seen`.
    let to = change(Some(&online_), None, led, at(160)).unwrap();
    assert_eq!((to.state, to.last_seen), (Offline, None));
    // Heard again: `online`, with no `last_seen`.
    let back = Some(t0 + S(300));
    let to = change(Some(&offline_), back, t0, at(301)).unwrap();
    assert_eq!(
        to,
        Reachability {
            state: Online,
            since: wall(),
            last_seen: None
        }
    );
    // A later state heard: `online`; no state heard: left to `Register`.
    let to = change(Some(&stored(Unknown)), back, t0, at(301)).unwrap();
    assert_eq!(to.state, Online);
    assert_eq!(change(None, back, t0, at(301)), None);
}

/// Round 1 (S1): `last_seen` comes only from a heartbeat of the current lead. One this controller
/// heard in an earlier lead, maybe hours ago, is not shown; the node is still `offline`. Round 2:
/// nor does such a heartbeat make an `offline` node `online` again.
#[test]
fn last_seen_is_from_the_current_lead_only() {
    let t0 = Instant::now();
    let led = t0 + S(3600);
    let online_ = stored(ReachabilityState::Online);
    let to = change(Some(&online_), Some(t0), led, (led + S(60), wall())).unwrap();
    assert_eq!((to.state, to.last_seen), (ReachabilityState::Offline, None));
    // Heard at the very start of the lead: shown.
    let to = change(Some(&online_), Some(led), led, (led + S(60), wall())).unwrap();
    assert_eq!(to.last_seen, Some(wall() - time::Duration::seconds(60)));
    // Heard 10 s before this lead began, 20 s ago: not heard in this lead, so still `offline`.
    let offline_ = stored(ReachabilityState::Offline);
    let before = Some(led - S(10));
    assert_eq!(
        change(Some(&offline_), before, led, (led + S(10), wall())),
        None
    );
    // Heard 1 s into it: `online`.
    let to = change(
        Some(&offline_),
        Some(led + S(1)),
        led,
        (led + S(10), wall()),
    )
    .unwrap();
    assert_eq!(to.state, ReachabilityState::Online);
}

/// `Register` writes `online` from its arrival unless the stored state is already `online`, which
/// it carries over (its `since` included), so that a registration writes nothing new for it.
#[test]
fn a_registration_is_online() {
    use ReachabilityState::*;
    let kept = stored(Online);
    assert_eq!(online(Some(&kept), wall()), kept);
    for s in [None, Some(stored(Offline)), Some(stored(Unknown))] {
        let r = online(s.as_ref(), wall());
        assert_eq!((r.state, r.since, r.last_seen), (Online, wall(), None));
    }
}
