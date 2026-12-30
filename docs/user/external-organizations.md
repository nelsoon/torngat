# External organizations

Two organizations can agree that the people of one may come into the other: a customer and the company that runs their
machines, for example. Each says its half, and neither can say both:

- the organization that they come **to** lets them in;
- their **own** organization lets them out.

Then the people of the one can go to the other, where they may do what a role allows that they are given there.

```sh
# At acme, whose machines the people of partner are to run:
torngat external-org set acme/partner --inbound

# At partner:
torngat external-org set partner/acme --outbound

torngat external-org list --org acme
torngat external-org show acme/partner
torngat external-org delete acme/partner
```

- An agreement is written `ORG/OTHER`: what `ORG` says of `OTHER`. It takes an `admin` of `ORG`; an `auditor` can read it.
- **INBOUND** and **OUTBOUND** say `no`, `waiting` or `agreed`. `waiting` means that the other organization does not say its
  half. **You are not told why**: maybe not yet, maybe not any more, maybe there is no organization of that name. Check the
  name with the people you know there: **what you say of a name that nobody has yet waits for whoever gets that name**. That
  alone gives them nothing: they need a role in your organization too.
- `set` replaces what you said before. To allow both ways, give `--inbound` and `--outbound` together.
- `unreadable` means that what is stored is damaged. It lets nobody in or out: `set` it again, or delete it.
- `set` with what you say already changes nothing.
- `delete` takes back both ways at once, whatever the other organization says. It works while your organization is suspended
  too. `set` does not: while you are suspended you cannot end one direction alone, nor agree again.

An organization can let in the people of 32 others, and let its own out to 1,024.

## Give them a role

Once both have agreed, an `admin` of the organization that they come to gives them roles, as to its own people
([who may do what](access.md)). The name of their organization and a `:` go before the provider, which is the one that they
sign in with **there**:

```sh
torngat access grant editor user:partner:corp/00u1ab2cd --project acme/web
torngat access grant viewer group:partner:corp/9a1c7f40-ops --org acme
torngat access list --project acme/web
torngat access revoke 5b1d7c34-2f0a-4c0e-9c59-7a4a0b8d2e61 --project acme/web
```

- Ask the other organization for the provider's name and the identifier: you cannot look them up, and a person is never named by
  an e-mail address. A provider that is not there is refused. **An identifier that nobody has is not**: check what you were given.
- `FAILED_PRECONDITION`, `have not both agreed`, is one answer for every reason, as `waiting` is.
- **Give a role on one project, not on the organization, and `editor` or less.** A role gives a person of another
  organization all that it gives your own. An `admin` of your organization can let in others, change your identity providers and take
  away the roles of your people, the last `admin` too while your [super admin](access.md#the-super-admin) opens. Give it
  only to who is meant to run your organization.
- **What they made stays when they go**: service accounts and their keys, roles they gave, identity providers, deny rules,
  [local users](users.md). After you end
  an agreement with an organization whose people had `admin`, look through these.
- **A role for a group is for whoever the other organization puts in it.** Who runs its identity provider can put anyone there. An `admin` of
  it can put any of its [local users](users.md#groups) into a group of them, which is named `group:partner:local/UID`.
- **A deny rule about a group holds only those whom they leave in it**, for the same reason. For a rule that must hold, name
  `external:partner`, or the user.
- They never count as your last `admin`: you need one of your own, or a super admin that opens.
- COUNTS in `access list` says `no` once their people may not come any more (`external_not_allowed`), or the provider there is disabled
  or gone. The role stays, and counts again when they may come again or the provider is enabled: take it back if you do not want that.
  A provider that is gone does not come back, also when one is made again under its name: give the role again.
- To hold all of them at once, make a [deny rule](access.md#deny-rules-what-nobody-may-do-whatever-their-roles) for `external:partner`.
  Rules for `all` and `users` hold them too.

```sh
torngat deny-rule create acme/partner-reads-prod --project acme/prod --for external:partner --changes
```

The API takes them in the same places as your own people, with `organization` beside the provider. The body of
`POST /v1/orgs/acme/projects/web/roleBindings`:

```json
{"spec": {"role": "editor", "principal": {"kind": "user", "organization": "partner", "provider": "corp", "id": "00u1ab2cd"}}}
```

The rule above is `POST /v1/orgs/acme/denyRules?deny_rule_id=partner-reads-prod`:

```json
{
  "node": {"kind": "project", "org": "acme", "project": "prod"},
  "spec": {"principals": [{"kind": "external", "organization": "partner"}], "sets": ["changes"]}
}
```

## Switch to another organization

Once both have agreed, sign in at your own organization as always ([Signing in](sign-in.md)), then:

```sh
torngat org switch acme       # makes a session at acme, says as whom, and later commands act there
torngat whoami                # you, with "guest": true
torngat org switch partner    # back at your own organization
```

- The switch is for every terminal of your user on this machine, until the next one. To keep one terminal at another
  organization, set `TORNGAT_SESSION` there to the name of a session: `export TORNGAT_SESSION=acme`.
- Every change says on standard error where it is made, before it is sent: `organization: acme (session acme)`.
- A command that names another organization (`--org`, `ORG/NAME`, `--project ORG/PROJECT`) acts in that one, for that command alone:
  with your own session, or with another switch from it that you made before. If there is none, it stops and sends nothing.
- To leave acme for good, end its session: `torngat --session acme logout`. That does not end the one at your own organization.
  If it was the current one, commands fail until you say where to go on: `torngat org switch partner`.
- What happens when the session is over, and how to have no current session at all, is in
  [The current session](../admin/cli.md#the-current-session).

- You do not sign in again: the session there is made of the one you have at your own organization, and **ends with it**. When
  you sign out at your own, you are out everywhere. A switch lasts until your own session is to be renewed; the client then makes
  another one by itself, until your own ends.
- Give it another name with `--as NAME`. Commands name a session with `--session NAME`.
- You are out at once when your organization changes or stops the identity provider you signed in with, and when either
  organization changes **anything** of what it says of the other: a half taken back, but also the other direction added. That ends
  the switches of the people of both. Where the agreement still holds, or is made again, you switch again: `torngat` does it by
  itself. A console that is open there closes within about a minute.
- `you cannot switch to that organization` is one answer for every reason: ask the administrators of both whether each said its
  half (`torngat external-org show`), and check the name. You are switched from your own organization each time, also when you are at a third one now.
- 256 sessions of the people and the service accounts of one organization fit in another, 8 of them yours.

## Before you agree

- **You let in who the other organization says is theirs.** It decides who signs in there, with which provider, and how
  safely. Whoever becomes its administrator can use the agreement too.
- **It is about people and service accounts.** A service account of the other organization comes only when you
  [trust it](service-accounts.md#trust-another-organizations-service-account), one by one, and its own organization
  [allows it](service-accounts.md#let-it-act-in-another-organization).
- **An agreement gives nobody anything.** What somebody may do in your organization is what a role that you give them there
  allows.
- **Letting your people out lets them go only where you say**: to that organization, and to no other.
- **You cannot keep them in, nor see who is there.** They are out when their own organization puts them out: when they sign
  out there, or it changes its identity provider. While the platform's operator has suspended their organization, they read and
  change nothing in yours. You put them out by taking back what you said.

## The API

A person's session at another organization is made with the one at their own: `POST /v1/orgs/{org}/sessions:switch` with
`{"organization": "acme"}`, where `{org}` is their own. The answer is that of a sign-in, and its token is for `acme` alone.

| Operation | Request |
|---|---|
| List | `GET /v1/orgs/{org}/externalOrganizations` |
| Read | `GET /v1/orgs/{org}/externalOrganizations/{other}` |
| Say it, or replace it | `PUT /v1/orgs/{org}/externalOrganizations/{other}` |
| Take it back | `DELETE /v1/orgs/{org}/externalOrganizations/{other}` |

```json
{"inbound_access": true, "outbound_access": false}
```

Both fields are needed. With the `etag` that you read beside them, the request is refused with `409 ABORTED` when somebody
changed it since. `inbound_state` and `outbound_state` in the answer are `agreed` or `waiting`, each only when you allow that way;
take a word that you do not know for `waiting`.
