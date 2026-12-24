//! When the agent connects to its controller again, and where in their period its periodic calls
//! start, so that a fleet of nodes does not call the controller in step.
//!
//! - Before each connection attempt the agent waits a random time between zero and a cap ("full
//!   jitter"): the cap starts at [`Policy::first`], doubles after each attempt up to
//!   [`Policy::max`], and goes back to [`Policy::first`] only after a session that received its
//!   first comparison and then lasted [`Policy::healthy`]. The daemon's first attempt waits
//!   too, so that nodes started together do not arrive together.
//! - Periodic calls (the heartbeat, the inventory) start at a random point of their period
//!   ([`phase`]); the period itself does not change.
//!
//! The functions here are pure: the random value is an argument, [`spread_seed`] gives one.

use std::time::Duration;

/// The first wait after something of an instance failed (its QEMU, asked; its process, ended).
pub const FAILED_FIRST: Duration = Duration::from_secs(10);
/// The longest such wait. After as long without a failure, the waits begin again at the first.
pub const FAILED_MAX: Duration = Duration::from_secs(300);

/// The wait after a failure: doubled from `last`, the wait of the one before if it was recent.
pub fn after_failure(last: Option<Duration>) -> Duration {
    last.map_or(FAILED_FIRST, |w| (w * 2).min(FAILED_MAX))
}

/// How the agent waits between connection attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// The cap at start and after a healthy session.
    pub first: Duration,
    /// The largest cap.
    pub max: Duration,
    /// A session that received its first comparison and then lasted this long was healthy.
    pub healthy: Duration,
    /// Added to the wait after a round that ended for the control protocol (no number in common
    /// with the controller, or its numbers not of their form): a node not served for its number
    /// tries again no sooner than this.
    pub refused: Duration,
}

impl Policy {
    /// The agent's: 1 s doubling to 20 s, reset after a session that got its set and lasted 2
    /// minutes. The largest cap keeps a node's worst wait about what it was with the fixed waits
    /// this replaced (10 s at most, about 19 s from a restart to the last node back), while the
    /// randomness spreads the nodes instead of sending them back in waves; at 5,000 nodes against a
    /// controller that is down it still keeps the attempts to about 500 a second, which the
    /// control endpoint's queue absorbs. A longer cap belongs with admission on the controller and
    /// a retry hint (the controller sends one, `torngat-retry-after-ms`; the agent reads it only
    /// to dial again a hinted leader that cannot serve yet,
    /// [`crate::controllers::Round::retry_hinted`], not for these waits). The reset rule keeps a
    /// controller that fails again soon after it starts from bringing every node back at the
    /// shortest wait. A round refused for the control protocol waits a minute more: an update ends
    /// it, not a retry.
    pub const AGENT: Policy = Policy {
        first: Duration::from_secs(1),
        max: Duration::from_secs(20),
        healthy: Duration::from_secs(120),
        refused: Duration::from_secs(60),
    };
}

impl Default for Policy {
    fn default() -> Self {
        Self::AGENT
    }
}

/// The waits of one agent: the state the policy keeps between connection attempts.
#[derive(Debug, Clone)]
pub struct Backoff {
    policy: Policy,
    cap: Duration,
    drawn_under: Duration,
}

/// The smallest first cap: a policy asking for less gets this, so that a zero cap, which doubling
/// keeps at zero, cannot make the agent reconnect in a loop with no wait.
pub const MIN_FIRST: Duration = Duration::from_millis(100);

impl Backoff {
    /// The waits of `policy`, with its first cap at least [`MIN_FIRST`] and its largest cap at
    /// least its first.
    pub fn new(policy: Policy) -> Self {
        let first = policy.first.max(MIN_FIRST);
        let policy = Policy {
            first,
            max: policy.max.max(first),
            ..policy
        };
        Self {
            policy,
            cap: first,
            drawn_under: first,
        }
    }

    /// The cap the next wait is drawn under.
    pub fn cap(&self) -> Duration {
        self.cap
    }

    /// The cap the last wait from [`Backoff::next`] was drawn under (the first cap before any).
    pub fn drawn_under(&self) -> Duration {
        self.drawn_under
    }

    /// The wait before the next connection attempt, drawn from `random`. `held` is how long the
    /// session that just ended lasted after its first comparison (`None`: it
    /// received none, or this is the first attempt).
    pub fn next(&mut self, held: Option<Duration>, random: u64) -> Duration {
        if held.is_some_and(|h| h >= self.policy.healthy) {
            self.cap = self.policy.first;
        }
        self.drawn_under = self.cap;
        let wait = phase(self.cap, random);
        self.cap = self.cap.saturating_mul(2).min(self.policy.max);
        wait
    }
}

/// A point within `period` chosen by `random`: uniform over `[0, period)` for a uniform `random`.
pub fn phase(period: Duration, random: u64) -> Duration {
    // period × random / 2^64, which is below `period`; periods beyond 584 years count as that.
    let period = u128::from(u64::try_from(period.as_nanos()).unwrap_or(u64::MAX));
    let nanos = (period * u128::from(random)) >> 64;
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// A value that differs from node to node and from call to call, to spread nodes' waits and
/// phases ([`Backoff::next`], [`phase`]). **Not for secrets**: it comes from the operating system,
/// but when the system cannot give one (not expected on Linux) the clock and process id stand in,
/// which anyone can guess. Keys, tokens and anything else secret come from the operating system's
/// source through the crates that already do it (`torngat-keys`, `torngat-pki`), never from here.
pub fn spread_seed() -> u64 {
    getrandom::u64().unwrap_or_else(|_| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        splitmix64(now.as_nanos() as u64 ^ (u64::from(std::process::id()) << 32))
    })
}

/// A bijective mix of `x` (SplitMix64's finalizer), so that close inputs give distant outputs.
fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn the_agents_policy_is_pinned() {
        assert_eq!(
            Policy::AGENT,
            Policy {
                first: S(1),
                max: S(20),
                healthy: S(120),
                refused: S(60),
            }
        );
        assert_eq!(Policy::default(), Policy::AGENT);
    }

    #[test]
    fn a_phase_stays_within_its_period() {
        assert_eq!(phase(S(2), 0), Duration::ZERO);
        assert_eq!(phase(S(2), u64::MAX / 2 + 1), S(1));
        assert!(phase(S(2), u64::MAX) < S(2));
        assert!(phase(S(2), u64::MAX) > S(2) - Duration::from_nanos(2));
        assert_eq!(phase(Duration::ZERO, u64::MAX), Duration::ZERO);
        // The largest periods do not overflow.
        assert!(phase(Duration::MAX, u64::MAX) <= Duration::MAX);
    }

    /// The caps the waits are drawn under, from the first attempt on, with no healthy session.
    #[test]
    fn the_cap_starts_at_one_second_and_doubles_to_twenty_seconds() {
        let mut b = Backoff::new(Policy::AGENT);
        let mut caps = vec![];
        for _ in 0..9 {
            caps.push(b.cap().as_secs());
            // The largest draw is just below the cap it was drawn under.
            let cap = b.cap();
            let w = b.next(None, u64::MAX);
            assert!(
                w < cap && w > cap - Duration::from_millis(1),
                "{w:?} {cap:?}"
            );
        }
        assert_eq!(caps, [1, 2, 4, 8, 16, 20, 20, 20, 20]);
    }

    #[test]
    fn only_a_session_that_got_its_set_and_lasted_resets_the_cap() {
        let grown = || {
            let mut b = Backoff::new(Policy::AGENT);
            for _ in 0..8 {
                b.next(None, 0);
            }
            assert_eq!(b.cap(), S(20));
            b
        };
        // Dropped at once, or without a set however long it lasted: still backing off.
        let mut b = grown();
        b.next(None, 0);
        assert_eq!(b.cap(), S(20));
        let mut b = grown();
        b.next(Some(Duration::ZERO), 0);
        assert_eq!(b.cap(), S(20));
        // Lasted just less than two minutes after its set: not yet healthy.
        let mut b = grown();
        b.next(Some(S(120) - Duration::from_millis(1)), 0);
        assert_eq!(b.cap(), S(20));
        // Healthy: this wait is drawn under the first cap again, and the next under twice that.
        let mut b = grown();
        let w = b.next(Some(S(120)), u64::MAX);
        assert!(w < S(1), "{w:?}");
        assert_eq!(b.cap(), S(2));
        let mut b = grown();
        b.next(Some(S(3600)), 0);
        assert_eq!(b.cap(), S(2));
    }

    #[test]
    fn another_policy_can_be_given() {
        let p = Policy {
            first: Duration::from_millis(100),
            max: Duration::from_millis(300),
            healthy: S(1),
            refused: S(1),
        };
        let mut b = Backoff::new(p);
        let caps: Vec<_> = (0..4)
            .map(|_| {
                let c = b.cap();
                b.next(None, 0);
                c.as_millis()
            })
            .collect();
        assert_eq!(caps, [100, 200, 300, 300]);
        b.next(Some(S(1)), 0);
        assert_eq!(b.cap(), Duration::from_millis(200));
    }

    #[test]
    fn a_zero_policy_still_waits() {
        let zero = Policy {
            first: Duration::ZERO,
            max: Duration::ZERO,
            healthy: Duration::ZERO,
            refused: Duration::ZERO,
        };
        let mut b = Backoff::new(zero);
        for held in [None, Some(Duration::ZERO), Some(S(1)), None] {
            assert_eq!(b.cap(), MIN_FIRST);
            let w = b.next(held, u64::MAX);
            assert!(w > MIN_FIRST - Duration::from_millis(1), "{w:?}");
        }
        // A first cap above the largest: the largest is raised to it.
        let mut b = Backoff::new(Policy {
            first: S(2),
            max: S(1),
            healthy: S(1),
            refused: S(1),
        });
        b.next(None, 0);
        assert_eq!(b.cap(), S(2));
    }

    /// Evenly spaced random values give evenly spaced waits: the mapping does not bunch them.
    #[test]
    fn waits_are_spread_evenly_over_the_cap() {
        const N: u64 = 1000;
        let mut buckets = [0u32; 10];
        for i in 0..N {
            // The middle of the i-th of N equal slices of the values.
            let w = phase(S(10), i * (u64::MAX / N) + u64::MAX / N / 2);
            buckets[usize::try_from(w.as_secs()).unwrap()] += 1;
        }
        assert_eq!(buckets, [100; 10]);
    }

    /// The system's values spread the waits: every tenth of the cap gets some, and the mean is
    /// close to half the cap (bounds far outside what chance gives for 10,000 draws).
    #[test]
    fn random_waits_are_spread_over_the_cap() {
        const N: u32 = 10_000;
        let mut buckets = [0u32; 10];
        let mut total = Duration::ZERO;
        for _ in 0..N {
            let w = phase(S(10), spread_seed());
            assert!(w < S(10));
            buckets[usize::try_from(w.as_secs()).unwrap()] += 1;
            total += w;
        }
        for b in buckets {
            assert!((800..1200).contains(&b), "{buckets:?}");
        }
        let mean = total / N;
        assert!(mean > Duration::from_millis(4800) && mean < S(5) + Duration::from_millis(200));
    }

    #[test]
    fn the_stand_in_mix_spreads_close_inputs() {
        assert_ne!(splitmix64(1), splitmix64(2));
        assert!((splitmix64(1) ^ splitmix64(2)).count_ones() > 16);
    }
}
