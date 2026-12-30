# Signing in

You sign in with your account at your organization's identity provider, and the command-line client keeps a session of the
platform's own. What you may do then is what the [roles](access.md) given to you allow.

## Sign in

Your organization's administrator gives you a **login file**, and tells you the **fingerprint** of the cluster's CA certificate
another way: on paper, by phone, on a page you know.

```sh
torngat login --file acme-login.json
```

The client shows what the file names and asks you to type `yes` before it contacts anything. **A forged file would hand your
sign-in to somebody else**, so before you do:

- compare the fingerprint with the one you were told, not with one in the message that the file came with;
- the organization must be your own. Another customer of the same cluster could name your identity provider in an
  organization of theirs: you would then work there, and what you put there would be theirs to read;
- the issuer must be the address of the identity provider where you always sign in.

The cluster's CA certificate and the API's address are kept with the session: you give neither again. The client asks no more
when the file names what your session was made with.

- **Two clusters**: sign in to each with its own login file and its own name, `--session NAME`. The sessions work side by side.
- **Your cluster has a new CA certificate**: your operator tells you its fingerprint, and gives you a new login file. Sign in
  with it, `torngat login --file NEW-FILE`, with the same `--session NAME` if you gave one: that is the one step. The client
  says which session the new one replaces. Compare the fingerprint here too: **if only the message with the file told you of a
  new certificate, stop and ask your operator**. Without a login file, run `torngat logout`, compare the new certificate's
  fingerprint with the one your operator told you, and sign in with it (`--ca-file`).

In a script, where nobody can be asked, repeat all three: `--ca-fingerprint sha256:... --issuer https://...
--organization acme`. **Write them yourself, from what you know**: do not run a whole command that somebody sent you.

Without a file, you need the API's address and the CA certificate (as for every command), the **issuer** and a **client id**:

```sh
torngat login --organization acme --issuer https://login.example.com/realms/acme --client-id torngat-acme
```

The client shows an address and opens it in your browser. Sign in there; the browser then says that you can close the
page, and the client says who you are signed in as, and what your provider calls that person: **check that it is you**. You have 5 minutes.

| Option | Meaning | Default |
|---|---|---|
| `--session NAME` | the session's name | the organization's name |
| `--file FILE` | the login file, in place of the organization, the issuer and the client id. One of these, or the API's address (`--api`, `TORNGAT_API`), given as well must be the same | |
| `--scope NAME` | something more to ask the provider for, besides what the login file asks for; again for more. Many providers let the client renew the session only with `offline_access` | none |
| `--no-refresh` | keep nothing to renew the session with: sign in again when your provider's token ends | |
| `--no-browser` | only show the address: open it yourself, on this machine | |
| `--redirect-host localhost` | the browser comes back to `http://localhost`, not `http://127.0.0.1`: what is registered at the provider decides | the login file's, else `127.0.0.1` |
| `--redirect-port PORT` | the port it comes back to, when the provider wants an exact one; again for more, and the first free one is used | the login file's, else any free one |
| `--issuer-ca-file FILE` | one certificate (PEM), the only authority trusted for the provider | the system's |
| `--client-secret-file FILE` | a file with the client's secret, if your provider gives one | none |

- The browser comes back to this machine. If you work on another machine over SSH, choose a port and forward it: connect
  with `ssh -L 8250:127.0.0.1:8250 HOST`, run `torngat login ... --no-browser --redirect-port 8250` there, and open the
  address in your own browser.
- A client secret is kept in the session's file if the session can be renewed. Delete the file you gave when you do not
  need it any more.
- On a machine that other people use, sign in with `--no-browser` and paste the address into a browser that is already
  open. Otherwise they can see the address in the list of running programs. It lets nobody act as you, but somebody
  could finish the sign-in with their own account in your place, and you would then work as them: that is why you check
  the name. The provider may let people choose the name it shows, so also check the first one (`torngat whoami` shows it
  again).
- A session of another person is not replaced: give the new one another name with `--session`, or remove the old one
  first (`torngat --session NAME logout`).

### For each provider

None of these was tried with a real provider yet. What an administrator registers is in
[Identity providers](../admin/identity-providers.md#for-the-command-line-client).

| | Options |
|---|---|
| Microsoft Entra ID | `--redirect-host localhost --scope profile --scope offline_access` |
| Google | `--client-secret-file FILE`; no `offline_access`: a desktop client can always renew |
| Okta | `--scope offline_access`, and `--redirect-port` with the port registered |
| Kanidm | `--redirect-host localhost` |
| Keycloak, Zitadel, others | none; `--scope offline_access` if `torngat login` says that the session cannot be renewed |

## Sign in in a browser

Open the link that your administrator gave you, or the address of the web interface, and write your organization's name if it is not there
yet. Choose **Sign in with your company account**. The page shows the address of your identity provider: **it must be the one where you
always sign in**. Go there, sign in, and you come back signed in.

- Begin at the platform's page each time. An address that somebody sends you, or one that you kept from the way back, begins nothing.
- You have 10 minutes at the identity provider. Keep to one tab: each has its own sign-in.
- "Nobody signs in to acme here with a company account": check the name. If it is right, your administrator did not set this up
  ([For the web interface](../admin/identity-providers.md#for-the-web-interface)): use `torngat login`.
- You have at most eight sessions. One more in a browser ends your oldest one in a browser; with eight of the command line, end one with
  `torngat logout`.
- **With Chrome on Windows, and recent Chrome on macOS**, your session is tied to that browser on that computer, according to Chrome.
  Nothing has to be set up. Whoever copies the session's cookie out of your browser cannot use it elsewhere; who copies all of the
  session's cookies can for about ten minutes. We have not verified this on Windows or macOS ourselves yet. In any other browser a copied
  cookie works until the session ends: sign out when you are done.
- The same goes for a session at another organization, and for the super admin's.
- If you work in several organizations at once, Chrome can make you wait some minutes: it renews the tie of each about every ten minutes,
  and only six in about nine minutes.
- It does not protect you from a program that runs on your own computer and uses your browser.
- What you can do there today is to see who you are signed in as, and to sign out. For the rest, use the `torngat` client.

## Sign in with a passkey

When your organization keeps your account here, with no identity provider, you are a **local user**
([how an administrator makes one](users.md)). You sign in in a browser with a passkey: a security key **with a PIN**, or the
passkey of a phone or a computer. The administrator tells you the address of the page, the organization's name, your user name and a code.

**The first time**, or after a reset:

1. Look at the address in the browser: it must be the one that you were told, to the letter. **Type a code nowhere else.**
2. Choose "Sign in with a passkey", then "I have a code". Type your user name and the code, and give the passkey a name that says where it is
   kept, such as "phone".
3. "Make the passkey", then "Show the new passkey": only then is it yours, and the code is used up. Passkeys that you had before a reset stop
   working.
4. Sign in with it. Then add a second one, on the sign-in page again: "Sign in with a passkey", then "Add another passkey". Keep it in another place: without one, a lost passkey needs a new code.

**Later**: "Sign in with a passkey", then "Sign in with the passkey". Nobody asks for your user name: the passkey says who you are.

- An account has four passkeys at most. An administrator can take one away.
- A code or a passkey that does not work says no more than that: the code can be over, a newer one can have been made, or you can be
  disabled. Ask your administrator.
- **Your passkey suddenly does not work**: an administrator reset or disabled your account, or somebody who acts as one. Ask.

**With the command-line client**, on the machine where your browser is, once you have a passkey:

```sh
torngat login --user --organization acme --sign-in https://signin.example.com
```

1. The client needs the API's address and the cluster's CA certificate, as for every command ([Connect](../admin/cli.md#connect)). `--sign-in` is
   the address of the sign-in page. The API's address must be the one on the network, `https://<controller>:8443`.
2. Your browser opens that page. It says that the torngat command on this computer signs in as you. **If you did not just type the command
   yourself, close the page**: whoever sent you there could do all that you can.
3. Show the passkey. Go back to the terminal: it says as whom you are signed in, and until when.

- The session is named after the organization, or as `--session NAME` says, and is used and ended [as any other](#use-a-session). It lasts as
  long as your organization chose for the command line, and is not renewed: sign in again.
- A session of somebody else is not replaced: the command says so and signs nobody in. Give `--session NAME` to keep both.
- `--no-browser` and `--redirect-port PORT` are as [above](#sign-in), also for a machine that you reach over SSH.
- Do it on a machine that nobody else uses: another user of it could have you open such a page for a command of theirs. If
  they are a local user of your organization too, they could also answer your command with their own passkey, and you would then work as them:
  **check the name that the client says**.
- **If the page shows the usual ways to sign in**, and does not ask to let the command in, the address was cut, or the page is of another
  version than your client: open the whole address that the command shows, or tell your operator. If it speaks of the super admin, the
  end of the address was cut, `/user`.

## Use a session

| To | Run |
|---|---|
| See who the platform takes you for, and until when | `torngat whoami` |
| Choose a session, when you have several | `--session NAME`, or `TORNGAT_SESSION=NAME` |
| Have later commands act in another organization, or with another session | `torngat org switch ORG`, `torngat --session NAME org switch ORG` |
| Sign out: end the session and remove it from this machine | `torngat logout` |

- Without `--session`, the client uses the key file that you name (`--key-file`), else the
  [current session](../admin/cli.md#the-current-session) if you have switched, else the one session there is. The administrator's key
  of who runs the platform, in `~/.config/torngat/admin.pem`, is not used in an organization. If you give both a session and a key file, an option goes before a variable; two options, or
  two variables, are refused.
- A session is of one cluster, whose CA certificate it holds. If the server at its address is not of that cluster, or you give
  another cluster's certificate (`--ca-file`, `TORNGAT_CA_FILE`), the client stops and sends nothing. For a new CA
  certificate of your cluster, see [Sign in](#sign-in).
- To switch to another organization that agreed with yours, run `torngat org switch ORG`
  ([People of other organizations](external-organizations.md#switch-to-another-organization)).
- A session is of one organization, and works only for what is in it. For anything else the client stops and sends
  nothing. Only when your current session is of another organization than the command names does it look for a second one, made of the
  same sign-in.
- Give the address of each controller to `--api`, not one name for all of them: only the one that leads takes a
  sign-in, and the client finds it by trying each.

## How long it lasts

When you sign in, the platform gives the client a session of its own. **It ends 8 hours after the sign-in**, or after what
your organization chose (15 minutes to 24 hours): then sign in again. `torngat login` says until when.

Up to then your identity provider must go on vouching for you. Its sign-in token lasts from a few minutes to some hours, and the client
renews the session by itself a minute before that ends, if your provider gave it what it needs for that. It stays the same session. When
the client cannot renew it, the command says why and asks you to sign in again. `torngat whoami` shows both: `until`, the time of the next
renewal, and in a note the end.

**A script that must run longer uses a [service account](service-accounts.md)**, not a session of yours.

In a browser, a session lasts 1 hour from the sign-in, or as long as your organization chose (15 minutes to 24 hours), and is not
renewed: sign in again. It ends sooner when you sign out, and when your administrator changes or stops the identity provider.

You can have 8 sessions in an organization, of the command line and in browsers together. One more:

- with `torngat login` ends one that waits for its renewal, if there is one, or else the oldest of them, whichever it is;
- in a browser ends the oldest in a browser. If all 8 are of the command line, none ends and the sign-in is refused: sign out of
  one with `torngat logout`.

With the command-line client:

- If a command is stopped, or the connection to your provider is cut, at the very moment the session is renewed, the client does not
  try again: some providers would end your whole sign-in. The session works to its end; then sign in again.
- While the platform is too busy to renew the session, the client uses it as it is, or tries for up to 30 seconds when your provider's
  token has ended. It then says `try again later`: you do not have to sign in again.
- When your organization has as many sessions as it can, the client shows what the platform says and does not try again: sign out where you do
  not need a session, or ask your administrator.
- When the session's file cannot be written (a full disk), the command goes on with a note. The note says so if you will have to sign in again.
- After an update of the client that says that the session's file `has format 1` or `has format 2`, sign in again.

## The super admin

An organization's **super admin** is an account, not a role: it cannot be given to anybody.

Your organization has one account that needs no identity provider ([what it is for](access.md#the-super-admin)). It signs in
in a browser, on a page whose address your platform's operator gives you, such as `https://signin.example.com/#acme`. You need a passkey: a
security key **with a PIN**, or the passkey of a phone or a computer; and Chrome or Edge 116, Firefox 128 or Safari 17.4, or a newer one.

**The first time**, with the code that the operator gave you:

1. Look at the address in the browser: it must be the one that you were told, to the letter. **Type a code nowhere else.**
2. Choose "I have a code for the super admin", type the code, and give the passkey a name that says where it is kept, such as "safe in the office".
3. "Make the passkey": your browser asks for the security key, its PIN and a touch, or for your phone.
4. "Show the new passkey": once more. Only then is it the account's, and the code is used up.
5. Sign in with it, to see that it works.
6. **Add a second passkey now**, and keep it in another place: "Sign in as super admin", then "Add another passkey". You show the
   one that you have, then make the new one.

**Later**: "Sign in as super admin", then "Sign in with the passkey". The session lasts an hour; the page
says when it ends. "Sign out" ends it at once, and so does another sign-in of the account. It is tied to your browser where
[any session](#sign-in-in-a-browser) is.

These pages change nothing yet: for that, use the command-line client.

**With the command-line client**, on the machine where your browser is:

```sh
torngat login --super-admin --organization acme --sign-in https://signin.example.com
```

1. The client needs the API's address and the cluster's CA certificate, as for every command ([Connect](../admin/cli.md#connect)). `--sign-in` is
   the address of the page that your operator told you. The API's address must be the one on the network, `https://<controller>:8443`: the one
   that the client takes if you give none does not work for this.
2. Your browser opens that page. It says that a command on this computer asks for the super admin. **If you did not just type the
   command yourself, close the page**: whoever sent you there would get full control of your organization.
3. Show the passkey. Go back to the terminal: it says until when you are signed in, an hour. Nothing makes it longer: sign in again.

- The session is named `acme-super-admin`, or as `--session NAME` says, and your own session stays as it is. While you have
  another one, commands use that: give `--session acme-super-admin` for this one. It never is the current session. Each command that uses it says "as the super admin of acme".
- It is administrator of the organization. Do what is needed and no more, then `torngat --session acme-super-admin logout`.
- The account has one session: signing in here ends the one in a browser, and the other way round.
- `--no-browser` and `--redirect-port PORT` are as [above](#sign-in), also for a machine that you reach over SSH.
- Do it on a machine that nobody else uses: another user of it could have you open such a page for a command of theirs.

| The page says | What to do |
|---|---|
| This code does not work, or no longer | A code works once, for a day at most if the operator said nothing else, and a newer one ends it. If you had shown the new passkey already, try to sign in with it: it may be ready. Else ask for a new code |
| That took too long | You have a minute for each step. Begin again |
| The usual ways to sign in, though a command sent you there | The address was cut. Run the command again, and open the whole address that it shows |
| This passkey did not open the super admin | Is the name of the organization right? Is this passkey one of the account's? After a recovery none of the earlier ones is |
| Nothing happened yet | The device was not touched, is not there, or has no PIN. Set a PIN on the security key with its maker's program or in your system's settings |
| The platform is busy, or cannot be reached | Try again in a minute |
| Loading. If this text stays, load the page again | The platform is being updated. Load the page again, or wait some minutes |

## The session's file

**Whoever can read the file is you, until the session ends** (8 hours after the sign-in, or as your organization chose). It is `~/.config/torngat/sessions/NAME.json`. Do not copy
it, send it or put it in a backup that others can read.

- The client makes it readable by you alone, and refuses a file or a folder that others can open. If it does, somebody
  may have read it: run `torngat logout`, set the modes the message names (`chmod 700 ~/.config/torngat/sessions`) and
  sign in again.
- `torngat logout` removes the file and ends the session at the platform. If it cannot reach the platform, the file is removed all
  the same, and the command says for how many minutes a copy of it would still work. It also ends with an error when it could not read the file: the session
  may then still work.
- A new sign-in in place of a session ends the old one too.
- `torngat logout` does not tell your identity provider. **If somebody may have a copy of the file, end the sign-in at the provider too**:
  the copy holds what asks your provider for new tokens. It makes no session here: a sign-in needs you in the browser.
- The empty file `NAME.lock` beside it stays: it keeps two commands from renewing the session at the same time.
