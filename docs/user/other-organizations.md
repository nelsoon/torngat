# People of other organizations

Two organizations can agree that the people of one may come into the other: a customer and the company that runs their
machines, for example. Each says its half, and neither can say both:

- the organization that they come **to** lets them in;
- their **own** organization lets them out.

**The people who come can do nothing yet.** Both organizations can say their half, and then the people of one can go to the
other. To give them a role there comes in a later version.

```sh
# At acme, whose machines the people of partner are to run:
torngat outside set acme/partner --lets-in

# At partner:
torngat outside set partner/acme --lets-out

torngat outside list --org acme
torngat outside show acme/partner
torngat outside delete acme/partner
```

- An agreement is written `ORG/OTHER`: what `ORG` says of `OTHER`. It takes an `admin` of `ORG`; an `auditor` can read it.
- **LETS IN** and **LETS OUT** say `no`, `waiting` or `agreed`. `waiting` means that the other organization does not say its
  half. **You are not told why**: maybe not yet, maybe not any more, maybe there is no organization of that name. Check the
  name with the people you know there: **what you say of a name that nobody has yet waits for whoever gets that name**. That
  alone gives them nothing: they need a role in your organization too.
- `set` replaces what you said before. To allow both ways, give `--lets-in` and `--lets-out` together.
- `unreadable` means that what is stored is damaged. It lets nobody in or out: `set` it again, or delete it.
- `set` with what you say already changes nothing.
- `delete` takes back both ways at once, whatever the other organization says. It works while your organization is frozen
  too. `set` does not: while you are frozen you cannot end one direction alone, nor agree again.

An organization can let in the people of 32 others, and let its own out to 1,024.

## Go to another organization

Once both have agreed, sign in at your own organization as always ([Signing in](sign-in.md)), then:

```sh
torngat --session partner visit acme         # of the session `partner`, a new one named `acme`
torngat --session acme whoami                # you, with "guest": true
torngat --session acme logout                # leaves acme, and not your own organization
```

- You do not sign in again: the session there is made of the one you have at your own organization, and **ends with it**. When
  you sign out at your own, you are out everywhere. While you can renew your own session, the client renews the other too.
- Give it another name with `--as NAME`.
- You are out at once when your organization changes or stops the identity provider you signed in with, and when either
  organization changes **anything** of what it says of the other: a half taken back, but also the other direction added. That ends
  the visits of the people of both. Where the agreement still holds, or is made again, you visit again: `torngat` does it by
  itself. A console that is open there closes within about a minute.
- `you cannot go to that organization` is one answer for every reason: ask the administrators of both whether each said its
  half (`torngat outside show`), and check the name. From a visit you go nowhere else: use the session at your own.
- 256 sessions of the people of one organization fit in another, 8 of them yours.

## Before you agree

- **You let in who the other organization says is theirs.** It decides who signs in there, with which provider, and how
  safely. Whoever becomes its administrator can use the agreement too.
- **It is about people, and later about service accounts too**: a later version lets you trust service accounts of the other
  organization, one by one. The agreement is the same.
- **An agreement gives nobody anything.** What somebody may do in your organization is what a role that you give them there
  allows, once that can be done.
- **Letting your people out lets them go only where you say**: to that organization, and to no other.
- **You cannot keep them in, nor see who is there.** They are out when their own organization puts them out: when they sign
  out there, or it changes its identity provider. While the platform's operator has frozen their organization, they read and
  change nothing in yours. You put them out by taking back what you said.

## The API

A person's session at another organization is made with the one at their own: `POST /v1/orgs/{org}/visits` with
`{"organization": "acme"}`, where `{org}` is their own. The answer is that of a sign-in, and its token is for `acme` alone.

| Operation | Request |
|---|---|
| List | `GET /v1/orgs/{org}/outsideOrganizations` |
| Read | `GET /v1/orgs/{org}/outsideOrganizations/{other}` |
| Say it, or replace it | `PUT /v1/orgs/{org}/outsideOrganizations/{other}` |
| Take it back | `DELETE /v1/orgs/{org}/outsideOrganizations/{other}` |

```json
{"lets_in": true, "lets_out": false}
```

Both fields are needed. With the `etag` that you read beside them, the request is refused with `409 ABORTED` when somebody
changed it since. `in_state` and `out_state` in the answer are `agreed` or `waiting`, each only when you allow that way;
take a word that you do not know for `waiting`.
