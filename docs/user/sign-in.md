# Signing in

**Nobody can sign in yet.** The command that signs you in (`torngat login`) comes in a later version, and the platform
does not read a sign-in yet. This page says how the command-line client keeps a sign-in, a **session**, once there is
one.

## Use a session

| To | Run |
|---|---|
| See who the platform takes you for, and until when | `torngat whoami` |
| Choose a session, when you have several | `--session NAME`, or `TORNGAT_SESSION=NAME` |
| Remove a session from this machine | `torngat logout` |

- Without `--session`, the client uses a key file if there is one (`--key-file`, or `~/.config/torngat/admin.pem`), else
  the one session there is. If you give both a session and a key file, an option goes before a variable; two options, or
  two variables, are refused.
- A session is of one cluster, the one whose CA certificate you signed in with. With another cluster's certificate the
  client stops and sends nothing. If your cluster gets a new CA certificate, sign in again.
- A session is of one organization, and works only for what is in it. For anything else the client stops and sends
  nothing.
- Give the address of each controller to `--api`, not one name for all of them: only the one that leads takes a
  sign-in, and the client finds it by trying each.

## How long it lasts

The platform decides until when it takes your sign-in, often sooner than your identity provider would. The client renews
the session by itself a minute before, if your provider gave it what it needs for that. When it cannot, the command
says why and asks you to sign in again.

- The client compares that time with this machine's clock: keep the clock right. One that is ahead makes the client renew
  the session at every command, and it tells you so.
- If the machine stops at the very moment the session is renewed, the session can be lost: sign in again.

## The session's file

**Whoever can read the file is you, until the sign-in ends.** It is `~/.config/torngat/sessions/NAME.json`. Do not copy
it, send it or put it in a backup that others can read.

- The client makes it readable by you alone, and refuses a file or a folder that others can open. If it does, somebody
  may have read it: run `torngat logout`, set the modes the message names (`chmod 700 ~/.config/torngat/sessions`) and
  sign in again.
- `torngat logout` removes the file and does not tell your identity provider. If somebody may have a copy, end the
  session at the provider too, or ask your administrator to make everybody sign in again.
- The empty file `NAME.lock` beside it stays: it keeps two commands from renewing the session at the same time.
