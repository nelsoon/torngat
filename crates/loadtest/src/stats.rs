//! What a run measured: latency histograms that merge across processes, counters, and the
//! failures the checks found, per phase.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Buckets per power of two: a value is kept within 1/64 of itself (about 1.6 %).
const SUB: u64 = 64;

/// Most failures a phase keeps word for word; the rest are counted.
const MAX_FAILURES: usize = 200;

/// Latencies in microseconds, in log-linear buckets.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hist {
    buckets: BTreeMap<u32, u64>,
    pub count: u64,
    pub sum_us: u64,
    pub min_us: u64,
    pub max_us: u64,
}

fn bucket(v: u64) -> u32 {
    if v < SUB {
        return v as u32;
    }
    let shift = u64::from(63 - v.leading_zeros()) - SUB.trailing_zeros() as u64;
    let mantissa = v >> shift;
    ((shift + 1) * SUB + mantissa - SUB) as u32
}

/// The smallest value of bucket `b`.
fn lower(b: u32) -> u64 {
    let b = u64::from(b);
    if b < SUB {
        return b;
    }
    (b % SUB + SUB) << (b / SUB - 1)
}

impl Hist {
    pub fn record(&mut self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        *self.buckets.entry(bucket(us)).or_default() += 1;
        self.min_us = if self.count == 0 {
            us
        } else {
            self.min_us.min(us)
        };
        self.max_us = self.max_us.max(us);
        self.count += 1;
        self.sum_us = self.sum_us.saturating_add(us);
    }

    pub fn merge(&mut self, o: &Hist) {
        if o.count == 0 {
            return;
        }
        for (b, n) in &o.buckets {
            *self.buckets.entry(*b).or_default() += n;
        }
        self.min_us = if self.count == 0 {
            o.min_us
        } else {
            self.min_us.min(o.min_us)
        };
        self.max_us = self.max_us.max(o.max_us);
        self.count += o.count;
        self.sum_us = self.sum_us.saturating_add(o.sum_us);
    }

    /// The value at quantile `q` (0 to 1), rounded up to its bucket's end, never above the max.
    pub fn quantile_us(&self, q: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = ((q * self.count as f64).ceil() as u64).clamp(1, self.count);
        let mut seen = 0;
        for (b, n) in &self.buckets {
            seen += n;
            if seen >= rank {
                return (lower(b + 1) - 1).clamp(self.min_us, self.max_us);
            }
        }
        self.max_us
    }
}

/// One phase of a run (between two marks).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Phase {
    pub name: String,
    /// Unix time of its start, in seconds.
    pub start: f64,
    pub secs: f64,
    pub hists: BTreeMap<String, Hist>,
    pub counts: BTreeMap<String, u64>,
    /// Events per second (unix second → count), to see waves: connection attempts, first sets.
    #[serde(default)]
    pub series: BTreeMap<String, BTreeMap<u64, u64>>,
    /// The most calls in flight at once, per kind.
    #[serde(default)]
    pub peaks: BTreeMap<String, u64>,
    /// What the checks found wrong (the first [`MAX_FAILURES`]; `counts["failures"]` has all).
    pub failures: Vec<String>,
}

impl Phase {
    pub fn merge(&mut self, o: &Phase) {
        if self.name.is_empty() {
            self.name.clone_from(&o.name);
        }
        self.start = if self.start == 0.0 {
            o.start
        } else {
            self.start.min(o.start)
        };
        self.secs = self.secs.max(o.secs);
        for (k, h) in &o.hists {
            self.hists.entry(k.clone()).or_default().merge(h);
        }
        for (k, n) in &o.counts {
            *self.counts.entry(k.clone()).or_default() += n;
        }
        for (k, sec) in &o.series {
            let mine = self.series.entry(k.clone()).or_default();
            for (t, n) in sec {
                *mine.entry(*t).or_default() += n;
            }
        }
        for (k, n) in &o.peaks {
            // Processes peak at different moments: their sum bounds the peak from above.
            *self.peaks.entry(k.clone()).or_default() += n;
        }
        for f in &o.failures {
            if self.failures.len() < MAX_FAILURES {
                self.failures.push(f.clone());
            }
        }
    }

    /// A table: per histogram its count, median, 99th percentile and maximum; then the counters
    /// and the failures.
    pub fn text(&self) -> String {
        use std::fmt::Write;
        let ms = |us: u64| us as f64 / 1000.0;
        let mut s = format!("== phase {} ({:.0} s)\n", self.name, self.secs);
        let _ = writeln!(
            s,
            "{:<34} {:>9} {:>10} {:>10} {:>10} {:>10}",
            "latency (ms)", "count", "median", "p99", "p99.9", "max"
        );
        for (k, h) in &self.hists {
            let _ = writeln!(
                s,
                "{:<34} {:>9} {:>10.1} {:>10.1} {:>10.1} {:>10.1}",
                k,
                h.count,
                ms(h.quantile_us(0.5)),
                ms(h.quantile_us(0.99)),
                ms(h.quantile_us(0.999)),
                ms(h.max_us)
            );
        }
        for (k, n) in &self.counts {
            let _ = writeln!(s, "{k:<34} {n:>9}");
        }
        for (k, n) in &self.peaks {
            let _ = writeln!(s, "{:<34} {n:>9}", format!("peak in flight {k}"));
        }
        for (k, sec) in &self.series {
            let peak = sec.values().max().copied().unwrap_or(0);
            let busy = sec.values().filter(|n| **n > 0).count();
            let _ = writeln!(
                s,
                "{:<34} {peak:>9} in its busiest second, {busy} seconds with any",
                format!("per second {k}")
            );
        }
        for f in &self.failures {
            let _ = writeln!(s, "FAILURE {f}");
        }
        s
    }
}

/// The phase being measured, shared by every fake node.
#[derive(Debug, Default)]
pub struct Stats(Mutex<Phase>);

impl Stats {
    fn with<T>(&self, f: impl FnOnce(&mut Phase) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn time(&self, what: &str, d: Duration) {
        self.with(|p| match p.hists.get_mut(what) {
            Some(h) => h.record(d),
            None => {
                let mut h = Hist::default();
                h.record(d);
                p.hists.insert(what.to_owned(), h);
            }
        });
    }

    pub fn count(&self, what: &str) {
        self.add(what, 1);
    }

    /// How many `what` the current phase counted so far (tests: a condition to wait on).
    #[cfg(test)]
    pub fn counted(&self, what: &str) -> u64 {
        self.with(|p| p.counts.get(what).copied().unwrap_or(0))
    }

    pub fn add(&self, what: &str, n: u64) {
        self.with(|p| match p.counts.get_mut(what) {
            Some(c) => *c += n,
            None => {
                p.counts.insert(what.to_owned(), n);
            }
        });
    }

    /// One `what` now, counted in its second.
    pub fn tick(&self, what: &str) {
        let sec = unix_now() as u64;
        self.with(|p| {
            *p.series
                .entry(what.to_owned())
                .or_default()
                .entry(sec)
                .or_default() += 1;
        });
    }

    /// `n` calls of `what` are in flight now: kept if it is the most this phase.
    pub fn in_flight(&self, what: &str, n: u64) {
        self.with(|p| {
            let peak = p.peaks.entry(what.to_owned()).or_default();
            *peak = (*peak).max(n);
        });
    }

    /// A check failed: always counted, kept word for word up to a bound.
    pub fn fail(&self, what: String) {
        tracing::error!(failure = %what, "check failed");
        self.with(|p| {
            *p.counts.entry("failures".into()).or_default() += 1;
            if p.failures.len() < MAX_FAILURES {
                p.failures.push(what);
            }
        });
    }

    /// Ends the current phase and starts `next`: the one that ended.
    pub fn rotate(&self, next: &str) -> Phase {
        let now = unix_now();
        self.with(|p| {
            let mut done = std::mem::take(p);
            done.secs = now - done.start;
            p.name = next.to_owned();
            p.start = now;
            done
        })
    }
}

pub fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_keep_values_within_their_precision() {
        for v in [
            0,
            1,
            63,
            64,
            65,
            127,
            128,
            130,
            1_000,
            123_456,
            9_876_543_210,
        ] {
            let b = bucket(v);
            assert!(lower(b) <= v && v < lower(b + 1), "{v} in bucket {b}");
            assert!(
                lower(b + 1) - lower(b) <= v / SUB + 1,
                "{v}: bucket too wide"
            );
        }
        for b in 0..2000 {
            assert_eq!(bucket(lower(b)), b);
        }
    }

    #[test]
    fn quantiles_merge_across_histograms() {
        let ms = Duration::from_millis;
        let (mut a, mut b) = (Hist::default(), Hist::default());
        for i in 1..=99 {
            a.record(ms(i));
        }
        b.record(ms(5_000));
        a.merge(&b);
        assert_eq!(a.count, 100);
        let median = a.quantile_us(0.5);
        assert!((49_000..=51_000).contains(&median), "{median}");
        let p99 = a.quantile_us(0.99);
        assert!((98_000..=100_000).contains(&p99), "{p99}");
        assert_eq!(a.quantile_us(1.0), 5_000_000);
        assert_eq!((a.min_us, a.max_us), (1_000, 5_000_000));
    }

    #[test]
    fn a_phase_merges_its_counts_and_keeps_failures_bounded() {
        let s = Stats::default();
        s.count("x");
        s.time("t", Duration::from_millis(3));
        for i in 0..(MAX_FAILURES + 5) {
            s.fail(format!("f{i}"));
        }
        let mut p = s.rotate("next");
        let q = p.clone();
        p.merge(&q);
        assert_eq!(p.counts["x"], 2);
        assert_eq!(p.counts["failures"], 2 * (MAX_FAILURES as u64 + 5));
        assert_eq!(p.failures.len(), MAX_FAILURES);
        assert_eq!(p.hists["t"].count, 2);
        assert!(p.text().contains("FAILURE f0"));
    }
}
