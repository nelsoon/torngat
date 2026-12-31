//! `torngat login --user` and `--super-admin`: this command is let in with a passkey of a local user of an
//! organization, or of its super admin, for when nobody can sign in at an identity provider, or there is
//! none yet.
//!
//! The passkey is shown on the platform's sign-in page, which gets a code for it and posts that to this
//! command, on this machine's loopback address. The code is of no use without the secret whose hash the page
//! was opened with, and that stays in memory; the API gives the session for both.
//!
//! Stated limit: other users of this machine can see the address the browser is opened with. They can send
//! codes that do not hold, which are waited past; and one who gets the person to open such a page for a
//! port of their own, at any time, is let in if the passkey is shown there. To a command that waits
//! for a local user, another one of the same organization can send a code for their own passkey, and it is then
//! signed in as them: it says as whom, and does not replace the session of another person.

use tokio::time::{Instant, timeout_at};

use super::*;
use crate::output::one_line;
use crate::session::NotSignedIn;

/// Signs in as the `account` of `organization`, on the sign-in's `page` ([`page_at`]).
pub(super) async fn login(
    cli: &Cli,
    a: &LoginArgs,
    (organization, account): (&Name, Account),
    page: &str,
) -> Result<(), String> {
    let place = session::of_account(cli, organization, account)?;
    // What can be refused is refused before the person is sent to a browser.
    let api = Client::anonymous(&cli.api, None, ClusterCa::read(&ca_file(cli))?)?;
    place.is_free_for_account(&api, organization, account)?;
    let takes = session::takes_codes(&api, organization, account).await;
    takes.map_err(|e| format!("no passkey was asked for: {e}"))?;

    let listener = Listener::bind(RedirectHost::Address, &a.redirect_port).await?;
    let secret = random()?;
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(secret.expose()));
    let (_, port) = listener.authority.rsplit_once(':').unwrap_or_default();
    let (of, whose) = match account {
        Account::SuperAdmin => ("", "a passkey of its super admin"),
        Account::User => ("/user", "your passkey"),
    };
    let url = format!("{page}/#{organization}/program/{port}/{hash}{of}");
    eprintln!(
        "Let this command into {organization} with {whose}, in a browser on this machine:\n{url}"
    );
    a.show(&url);
    let authority = listener.authority.clone();
    let mut codes = listener.listen(Expects::Code { authority });
    let deadline = Instant::now() + WAIT;
    let Told { subject, until, .. } = loop {
        let Ok(Some(code)) = timeout_at(deadline, codes.next()).await else {
            return Err(format!(
                "no passkey was shown within {} minutes: run it again. If the page did not ask to let the \
                 torngat command in, it is of another version than this torngat: tell your operator",
                WAIT.as_secs() / 60
            ));
        };
        let code = code?;
        let kept = place.keep_by_passkey(&api, (organization, account), &code, &secret);
        match kept.await {
            Ok(told) => break told,
            Err(NotSignedIn::ByAny(why)) => return Err(why),
            Err(NotSignedIn::ByThis(why)) => eprintln!(
                "{}. Still waiting: go back in the browser and show the passkey again",
                one_line(&why)
            ),
        }
    };
    let (name, user) = (place.name(), one_line(&subject));
    let who = match account {
        Account::SuperAdmin => "its super admin",
        Account::User => &user,
    };
    print(&format!(
        "signed in to {organization} as {who}, session {name}, until {until}\n"
    ));
    note_a_key_file(cli, name);
    if account == Account::User {
        session::follow(cli, &place).await;
    }
    Ok(())
}

/// The origin of the sign-in page `text`, an `https` one with nothing after it.
pub(super) fn page_at(text: &str) -> Result<String, String> {
    let bad = || {
        "it must be the address of the platform's sign-in page, as https://NAME or \
         https://NAME:PORT"
            .to_owned()
    };
    let read: http::Uri = text.parse().map_err(|_| bad())?;
    let named = read.authority().filter(|at| !at.as_str().contains('@'));
    match (read.scheme_str(), named, read.path_and_query()) {
        (Some("https"), Some(at), Some(rest)) if rest == "/" && !text.contains('#') => {
            Ok(format!("https://{at}"))
        }
        _ => Err(bad()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_sign_in_page_is_an_https_origin_alone() {
        for good in ["https://signin.example.com", "https://signin.example.com/"] {
            assert_eq!(page_at(good).unwrap(), "https://signin.example.com");
        }
        assert_eq!(
            page_at("https://a.test:8443").unwrap(),
            "https://a.test:8443"
        );
        for bad in [
            "",
            "signin.example.com",
            "http://signin.example.com",
            "https://signin.example.com/sso",
            "https://signin.example.com/?a=b",
            "https://signin.example.com/#acme",
            "https://me@signin.example.com",
        ] {
            assert!(page_at(bad).unwrap_err().contains("https://NAME"), "{bad}");
        }
    }
}
