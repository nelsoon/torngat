//! The customers' API's listener for browsers (#558), under a name and with a certificate of the
//! operator's ([`crate::sites`]).
//!
//! It is open only while this controller leads. All controllers' addresses stand under the one name,
//! and a browser goes on to the next address when one refuses the connection, never after an answer: so
//! one that does not lead refuses, and answers nothing. When the lead is lost the listener is closed, and
//! every connection made through it within [`STOP_GRACE`], answered or not: a browser that kept one would
//! go on asking here.

use std::net::SocketAddr;
use std::time::Duration;

use torngat_apiserver::{AppState, CustomersApi};
use torngat_controller::Stop;
use torngat_members::leader::{Current, Lead};

use crate::api_program::{Serves, api_listener};
use crate::sites::Certificate;

/// How often it looks whether this controller leads.
const LOOK: Duration = Duration::from_millis(250);

/// How long until it tries again to open a listener that did not open, or ended.
const AGAIN: Duration = Duration::from_secs(10);

pub(super) struct Browsers {
    pub at: SocketAddr,
    pub api: CustomersApi,
    pub certificate: Certificate,
    pub state: AppState,
    pub current: Current,
}

/// Whether the listener is to be open, `now` that it is or is not. It opens once a quorum confirmed this
/// controller as the leader, stays while a confirmation is late, and closes when the lead is lost.
fn is_open(now: bool, lead: Lead) -> bool {
    match lead {
        Lead::Serving => true,
        Lead::Waiting => now,
        Lead::Lost => false,
    }
}

impl Browsers {
    /// Opens and closes it until `stop`, then once its connections ended. A listener that cannot be
    /// opened is said and tried again: the other listeners go on without it.
    pub(super) async fn run(mut self, stop: Stop) {
        while !stop.is_requested() {
            let mut wait = LOOK;
            if let Some(slot) = self.certificate.look()
                && is_open(false, self.current.lead())
            {
                let (close, closing) = Stop::new();
                let serves = Serves::Browsers(self.api.clone());
                match api_listener(self.at, serves, slot, self.state.clone(), closing) {
                    Ok(served) => {
                        tracing::info!(at = %self.at, "this controller leads: open to browsers");
                        let mut served = std::pin::pin!(served);
                        let ended = tokio::select! {
                            r = &mut served => Some(r),
                            () = self.until_lost() => None,
                            () = stop.clone().requested() => None,
                        };
                        if let Some(ended) = ended {
                            tracing::error!(?ended, "the listener for browsers ended by itself");
                            wait = AGAIN;
                        } else {
                            close.send_replace(true);
                            let _ = served.await;
                            tracing::info!(at = %self.at, "closed to browsers");
                        }
                    }
                    Err(error) => {
                        tracing::error!(%error, "browsers cannot be served: the listener is not open");
                        wait = AGAIN;
                    }
                }
            }
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stop.clone().requested() => {}
            }
        }
    }

    /// Once the lead is lost. Meanwhile the certificate is kept as its files are.
    async fn until_lost(&mut self) {
        while is_open(true, self.current.lead()) {
            tokio::time::sleep(LOOK).await;
            self.certificate.look();
        }
    }
}

#[cfg(test)]
mod tests;
