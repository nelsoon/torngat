# People of other organizations

Two organizations can agree that the people of one may come into the other: a customer and the company that runs their
machines, for example. Each says its half, and neither can say both:

- the organization that they come **to** lets them in;
- their **own** organization lets them out.

**It does nothing yet.** You can say your half and see whether the other organization says theirs. Nobody of another
organization can come into yours, or be given a role in it: a later version adds that.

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

## Before you agree

- **You let in who the other organization says is theirs.** It decides who signs in there, with which provider, and how
  safely. Whoever becomes its administrator can use the agreement too.
- **It is about people, and later about service accounts too**: a later version lets you trust service accounts of the other
  organization, one by one. The agreement is the same.
- **An agreement gives nobody anything.** What somebody may do in your organization is what a role that you give them there
  allows, once that can be done.
- **Letting your people out lets them go only where you say**: to that organization, and to no other.

## The API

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
