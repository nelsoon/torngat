//! Formats running in this process: at most one per volume, and a daemon stop waits for them
//! instead of cutting them (a cut format leaves a header that is neither blank nor usable).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use tokio::sync::watch;
use uuid::Uuid;

/// The formats of this process ([`Formats::process`]).
static PROCESS: LazyLock<Formats> = LazyLock::new(Formats::default);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct State {
    running: BTreeSet<Uuid>,
    /// No new format starts.
    stopping: bool,
}

#[derive(Debug)]
pub struct Formats(watch::Sender<State>);

impl Default for Formats {
    fn default() -> Self {
        Self(watch::Sender::new(State::default()))
    }
}

/// Why a format did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStarted {
    Stopping,
    /// One of the same volume runs.
    Running,
}

impl NotStarted {
    pub fn message(self) -> &'static str {
        match self {
            Self::Stopping => "the node is stopping: the volume is formatted after it starts again",
            Self::Running => "the volume is being formatted",
        }
    }
}

/// A running format: it ends when this is dropped.
#[derive(Debug)]
pub struct FormatRunning<'a> {
    formats: &'a Formats,
    uid: Uuid,
}

impl Drop for FormatRunning<'_> {
    fn drop(&mut self) {
        self.formats.0.send_modify(|s| {
            s.running.remove(&self.uid);
        });
    }
}

impl Formats {
    /// The formats of this process: those the agent's storage runs.
    pub fn process() -> &'static Self {
        &PROCESS
    }

    /// A format of volume `uid` starts, unless one runs or the process is stopping.
    pub fn start(&self, uid: Uuid) -> Result<FormatRunning<'_>, NotStarted> {
        let mut why = None;
        self.0.send_if_modified(|s| {
            if s.stopping {
                why = Some(NotStarted::Stopping);
            } else if !s.running.insert(uid) {
                why = Some(NotStarted::Running);
            }
            why.is_none()
        });
        match why {
            Some(w) => Err(w),
            None => Ok(FormatRunning { formats: self, uid }),
        }
    }

    /// Whether a format of volume `uid` runs.
    pub fn running(&self, uid: Uuid) -> bool {
        self.0.borrow().running.contains(&uid)
    }

    /// Starts no new format, and waits for the running ones to end.
    pub async fn stop(&self) {
        self.0.send_modify(|s| s.stopping = true);
        // The sender lives as long as `self`: the wait ends only when nothing runs.
        let _ = self.0.subscribe().wait_for(|s| s.running.is_empty()).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_stop_waits_for_running_formats_and_starts_no_new_one() {
        let f = Formats::default();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let running = f.start(a).unwrap();
        assert!(f.running(a) && !f.running(b));
        // One at a time per volume.
        assert_eq!(f.start(a).unwrap_err(), NotStarted::Running);
        let other = f.start(b).unwrap();
        drop(other);

        let stop = f.stop();
        tokio::pin!(stop);
        // Still running: the stop waits.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut stop)
                .await
                .is_err()
        );
        assert_eq!(f.start(b).unwrap_err(), NotStarted::Stopping);
        drop(running);
        tokio::time::timeout(Duration::from_secs(5), stop)
            .await
            .unwrap();
        assert_eq!(f.start(a).unwrap_err(), NotStarted::Stopping);
    }

    #[tokio::test]
    async fn a_stop_with_nothing_running_ends_at_once() {
        let f = Formats::default();
        drop(f.start(Uuid::now_v7()).unwrap());
        tokio::time::timeout(Duration::from_secs(5), f.stop())
            .await
            .unwrap();
    }
}
