//! Tests only: the test provider ([`torngat_oidc::testing::Double`]) that vouches for whoever it is asked for,
//! for `torngat-loadtest people sign-in`. It has no page and asks nobody anything.
//!
//! ```text
//! people-provider DIR
//! ```
//!
//! It listens on a free port of 127.0.0.1, writes its authority into `DIR/ca.pem` and then its address into
//! `DIR/address`, and runs until it is stopped. `GET /mint?client=CLIENT&sub=PERSON&nonce=NONCE` is answered
//! with `{"id_token": "..."}`, good for a day, whose `groups` is `people`. Whoever reaches the port can be
//! anybody at every organization that trusts this provider: only for organizations of a test, with nothing
//! in them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use torngat_oidc::testing::{Answer, Double, ISSUER};

/// How long its tokens last: the longest that an organization accepts one.
const LASTS: u64 = 86_400;

#[tokio::main]
async fn main() {
    let dir = std::env::args().nth(1).expect("a directory");
    let dir = std::path::PathBuf::from(dir);
    let double = Double::start().await;
    double.answers_by(|double, asked, _| {
        let query = asked.strip_prefix("/mint?")?;
        // The load tool's own values, none of which needs an escape.
        let of = |name: &str| {
            let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
            pairs.find(|(n, _)| *n == name).map(|(_, value)| value)
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = now.as_secs();
        let token = double.token(&json!({
            "iss": ISSUER, "aud": of("client")?, "sub": of("sub")?, "nonce": of("nonce")?,
            "iat": now, "exp": now + LASTS, "groups": ["people"],
        }));
        let body = json!({ "id_token": token }).to_string();
        // The double answers one request on a connection.
        let head = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        Some(Answer::Raw([head, body].concat().into_bytes()))
    });
    std::fs::write(dir.join("ca.pem"), double.ca()).unwrap();
    std::fs::write(dir.join("address"), double.address().to_string()).unwrap();
    std::future::pending::<()>().await;
}
