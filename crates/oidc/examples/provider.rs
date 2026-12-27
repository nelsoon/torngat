//! Tests only: the test provider ([`torngat_oidc::testing::Double`]) with a page where people sign in,
//! for a browser and the real programs (`scripts/sign-in-check.sh`). Everybody is `ann` there.
//!
//! ```text
//! provider ORIGIN CLIENT REDIRECT DIR
//! ```
//!
//! `ORIGIN` is the origin of the pages that may read its answers, `CLIENT` the one client, without a
//! secret, and `REDIRECT` its one return address, compared to the letter. It writes its authority into
//! `DIR/ca.pem`, then its address into `DIR/address`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use torngat_oidc::testing::{Answer, DISCOVERY, Double, ISSUER, KEYS};

type Fields = HashMap<String, String>;

/// The fields of a form or a query.
fn fields(text: &str) -> Fields {
    let plain = |text: &str| {
        let text = text.replace('+', " ");
        let mut parts = text.split('%');
        let mut bytes = parts.next().unwrap_or_default().as_bytes().to_vec();
        for part in parts {
            let (code, rest) = part.split_at(2);
            bytes.push(u8::from_str_radix(code, 16).unwrap());
            bytes.extend(rest.as_bytes());
        }
        String::from_utf8(bytes).unwrap()
    };
    let pair = |pair: &str| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (plain(name), plain(value))
    };
    text.split('&').map(pair).collect()
}

struct Provider {
    origin: String,
    client: String,
    redirect: String,
    /// What was asked with for each code that was not used yet.
    codes: Mutex<HashMap<String, Fields>>,
}

impl Provider {
    fn of_page(&self, status: &str, body: &Value) -> Answer {
        let (origin, body) = (&self.origin, body.to_string());
        let head = format!(
            "HTTP/1.1 {status}\r\nAccess-Control-Allow-Origin: {origin}\r\nContent-Type: \
             application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        Answer::Raw([head, body].concat().into_bytes())
    }

    /// The person signs in, and the browser goes back with a code.
    fn sign_in(&self, asked: Fields) -> Answer {
        let is = |name: &str, value: &str| asked.get(name).is_some_and(|v| v == value);
        let fits = is("client_id", &self.client)
            && is("redirect_uri", &self.redirect)
            && is("response_type", "code")
            && is("code_challenge_method", "S256");
        if !fits {
            return Answer::Raw(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec());
        }
        let mut codes = self.codes.lock().unwrap();
        let code = format!("code-{}", codes.len());
        let to = format!("{}?code={code}&state={}", self.redirect, asked["state"]);
        codes.insert(code, asked);
        let head = format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
        Answer::Raw(head.into_bytes())
    }

    fn token(&self, double: &Double, form: &Fields) -> Answer {
        let of = |name: &str| form.get(name).map_or("", String::as_str);
        // Used up, also by one who does not have its verifier.
        let mut codes = self.codes.lock().unwrap();
        let asked = codes.insert(of("code").to_owned(), Fields::new());
        drop(codes);
        let asked = asked.unwrap_or_default();
        let hash = digest(&SHA256, of("code_verifier").as_bytes());
        let hash = URL_SAFE_NO_PAD.encode(hash);
        let fits = of("grant_type") == "authorization_code"
            && of("client_id") == self.client
            && of("redirect_uri") == self.redirect
            && asked.get("code_challenge") == Some(&hash);
        if !fits {
            return self.of_page("400 Bad Request", &json!({"error": "invalid_grant"}));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = double.token(&json!({
            "iss": ISSUER, "aud": self.client, "sub": "ann", "iat": now, "exp": now + 600,
            "nonce": asked.get("nonce"),
        }));
        let given = json!({"id_token": token, "access_token": "none", "token_type": "Bearer"});
        self.of_page("200 OK", &given)
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [origin, client, redirect, dir] = <[String; 4]>::try_from(args).expect("four arguments");
    let provider = Provider {
        origin,
        client,
        redirect,
        codes: Mutex::default(),
    };
    let double = Double::start().await;
    double.answers_by(move |double, asked, body| {
        let (path, query) = asked.split_once('?').unwrap_or((asked, ""));
        match path {
            DISCOVERY => {
                let described = json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "jwks_uri": format!("https://keys.test{KEYS}"),
                    "id_token_signing_alg_values_supported": ["ES256"],
                });
                Some(provider.of_page("200 OK", &described))
            }
            "/authorize" => Some(provider.sign_in(fields(query))),
            "/token" => Some(provider.token(double, &fields(body))),
            _ => None,
        }
    });
    let dir = std::path::Path::new(&dir);
    std::fs::write(dir.join("ca.pem"), double.ca()).unwrap();
    std::fs::write(dir.join("address"), double.address().to_string()).unwrap();
    std::future::pending::<()>().await;
}
