# Identity providers

An **identity provider** is the service where an organization's people already have an account: Keycloak, Microsoft
Entra ID, Google, Okta, Zitadel, Kanidm. An organization can record its own (OpenID Connect), so that its people sign in
to Torngat with that account.

Once one is recorded and a person has a [role](cli.md#roles-and-access), they sign in with
[`torngat login`](../user/sign-in.md). Sign-ins are taken on the customers' API (port 8443).

**Somebody whom you remove at the provider keeps the session they have for a while.** With `torngat login` that is until their last
token of the provider ends, at most 1 hour after it was issued unless you chose another `--max-token-age` (24 hours at most). In a browser it lasts [as long as the organization
says](organizations.md#how-long-a-session-lasts), 1 hour unless it was changed. To stop them at once, do one of these:

- Make a [deny rule](../user/access.md#deny-rules-what-nobody-may-do-whatever-their-roles) about that person that denies
  everything. The session stays, and is refused what the rule denies.
- [Make everybody of that provider sign in again](#when-something-is-wrong): this ends every session, theirs too.

Taking away their own roles is not enough when they are in a group that has one: the session keeps the groups that the
provider named at the sign-in.

## Before you record one

- **Its address must be `https`, on port 443, at a public address.** The controllers fetch the provider's signing keys
  from there. A provider on another port (Keycloak's default is 8443) needs a front, such as a reverse proxy, on port
  443. A provider that only has a private address cannot be used, and no setting changes that.
- **The issuer** is the address the provider puts in its tokens (`iss`). Copy it exactly, with or without its last `/`:
  it is compared byte for byte, and it can never be changed.
- **A client registration of its own.** Register a new application at the provider, for signing in to Torngat and nothing
  else, and give its client id with `--client-id`. Never give the client id of another application, nor one that programs
  use: every token made for it would be accepted. Torngat needs no client secret: do not give it one. (Some providers want one from the
  command-line client: [below](#for-the-command-line-client).)
- If the same provider also gives tokens to CI jobs (GitLab does), the author of a job can have a token made for any
  client id. Such a token counts as an identity of its own: never grant it, or a group it is in, any access.

## Record it

An organization records a provider only while its [super admin](organizations.md#its-super-admin) opens, so make that
first: until then the command is refused, and says what to do. The passkey of that account is made on the pages of the web
interface, so these need [their names](install.md#browsers) before.

```sh
torngat provider create acme/corp --issuer https://login.example.com/realms/acme --client-id torngat-acme
torngat provider list --org acme
torngat provider get acme/corp
```

A provider is written `ORG/PROVIDER`. Options, for `create` and `update`:

| Option | Meaning | Default |
|---|---|---|
| `--client-id ID` | a client id accepted; give the option again for more (at most 4) | none: needed |
| `--web-client-id ID` | the client id that the web interface signs people in with ([below](#for-the-web-interface)); it is accepted beside the others, and counts among the 4 | none: nobody signs in in a browser |
| `--algorithm NAME` | a signature algorithm accepted: `ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; again for more | `ES256` |
| `--subject-claim` | what names a person: `sub` or `oid`. **For `create` only: it never changes** | `sub` |
| `--groups-claim NAME` | the part of a token that lists the person's groups; `""` reads none | `groups` |
| `--groups-are-names true` | the provider names groups by a name that can be given to another group later, not by an id | `false` |
| `--provider-ca FILE` | one certificate (PEM), the only authority trusted when the keys are fetched | the system's |
| `--max-token-age SECONDS` | a token is refused so long after its issue, whatever its own end: 300 to 86400 | `3600` |
| `--scope NAME` | what clients ask for besides `openid`; again for more (at most 8) | none |

An `update` replaces what you give and keeps the rest: to add a client id, give the ones there are too. `update` has
more: `--tokens-not-before` and `--new-keys` (below), `--no-provider-ca` to trust the system's authorities again, and
`--no-scopes` to ask for `openid` alone again, and `--no-web-client-id` to let nobody sign in in a browser.
**Any change of a provider's settings ends the sessions of its people**: they sign in again.

An organization has at most 4 providers, each with another issuer. A name is used once: after `delete` it is never free
again in that organization. `super-admin`, `emergency` and `local` are not names of a provider: they stand for the
organization's super admin and for its [local users](../user/users.md).

## For each provider

| | Algorithm | What names a person | Groups |
|---|---|---|---|
| Microsoft Entra ID | `--algorithm RS256` | `--subject-claim oid --scope profile`: with `sub`, the same person is another one for each client id. **`oid` is in a token only for the scope `profile`**: without it every sign-in is refused (`NO_SUBJECT`). The issuer must be that of your one directory, never the shared `common` address | object ids. A person in more than 200 groups gets a token without the list, which is refused: have the provider send only the groups of this application |
| Google | `--algorithm RS256` | `sub` | none: access is granted to each person |
| Okta | the one your application signs with | `sub` | at most 100 |
| Keycloak | the one the client's settings give | `sub` | what the client's mapper sends: often names, then add `--groups-are-names true` |
| Zitadel | the one your application signs with | `sub` | what you set up there. Its tokens last 12 hours; Torngat refuses them after `--max-token-age` all the same |
| Kanidm | `ES256` | `sub` | each group by its UUID and by its name: grant access to the UUID, as a name can be used again |

## For the command-line client

People sign in with [`torngat login`](../user/sign-in.md): the authorization code flow with PKCE (`S256`), as a native
application. The browser comes back to a port of the person's own machine. In the client registration:

- Make it a **native** (desktop, public) client, without a secret where the provider allows it.
- Register the redirect address `http://127.0.0.1` or `http://localhost`, **without a path**. `torngat login` uses the
  first, or the second with `--redirect-host localhost`, and any free port. Where the provider compares the port, register
  a few, as `http://127.0.0.1:8250`, and tell people to give them with `--redirect-port`.
- To let sessions be renewed, allow refresh tokens. Many providers give one only for the scope `offline_access`.
- A session of `torngat login` lasts 8 hours from the sign-in, or [what the organization chose](organizations.md#how-long-a-session-lasts).
  In that time the client renews it by itself each time the provider's ID token ends, and each renewal asks the provider for a new
  one. **So the ID token's lifetime is how long somebody whom you remove at the provider stays signed in**: 5 minutes to an hour is a good choice.
  Without refresh tokens the session ends with the first ID token.
- The provider needs nothing else for this. The `nonce` that `torngat login` sends is longer than most, 53 characters.

| | At the provider |
|---|---|
| Microsoft Entra ID | platform "Mobile and desktop applications", redirect address `http://localhost`: its port is not compared, its path is. The port of `http://127.0.0.1` is compared, and the portal does not take that address |
| Google | client type "Desktop app": no redirect address to register. It comes with a secret, which people give with `--client-secret-file`; Google itself does not take it for confidential |
| Okta | a native application, with the exact addresses; refresh tokens are given for `offline_access` only |
| Kanidm | a public client, and `kanidm system oauth2 enable-localhost-redirects NAME` |

Then make the **login file** that people sign in with, and give it to them:

```sh
torngat --api https://api-1.example.com:8443,https://api-2.example.com:8443 \
  provider login-file acme/corp --redirect-host localhost > acme-login.json
```

- Give `--api` with the addresses that people reach: the file names them. It also names the cluster CA's fingerprint, the
  organization, the issuer, the client id (`--client-id` if the provider has several), the provider's scopes and the redirect
  address (`--redirect-host`, `--redirect-port`). It holds no secret.
- **Tell people the fingerprint another way than with the file**: the command shows it. The client asks them to compare, and
  somebody who can change the file on its way can change a message beside it.
- Give a client secret, or the certificate of a provider's own authority, apart from the file: people name them with
  `--client-secret-file` and `--issuer-ca-file`.

Without the file, tell people the issuer and the client id, exactly as recorded, and the options they need. A provider that takes the client's
secret only in an `Authorization` header (`client_secret_basic`) is not supported.

## For the web interface

People of the organization sign in in a browser with their own account once you did these two things. No provider was tried with it
yet but the platform's own test one.

1. **At the provider, register this return address, and exactly this one, for a public client:**
   `https://SIGN-IN-NAME/sso/ORGANIZATION/PROVIDER`, such as `https://signin.example.com/sso/acme/corp`. Your operator tells you the name; the
   other two are what you gave to `torngat provider create`. **Never a wildcard** (`https://signin.example.com/*`): with one, another
   customer of the platform could have your people's sign-in sent to them.
2. Give the client id: `torngat provider update acme/corp --web-client-id torngat-acme`.

Then give people the link with your organization's name in it, `https://signin.example.com/#acme`: the page has the name filled in.

- **Use one registration for both, the command line and the web interface, where the provider allows it**: the same person is then
  surely one. Add a web page ("single-page application", public) to the registration that you have, **without a secret**, as a page
  cannot keep one. Then give the client id that is there already.
- Where the provider wants another registration for a web page, give that client id: it is accepted beside the first. Give the two the
  **same settings**: the groups in the token, the signature algorithm, and who may use them.
- **With two client ids, a provider can name one person differently to each.** The person is then two here: they lose their roles when
  they come by the other way, and get around a [deny rule](../user/access.md#deny-rules-what-nobody-may-do-whatever-their-roles) about
  them. For Microsoft Entra ID this is so unless the provider was recorded with `--subject-claim oid`, and the client says so. If it was not,
  use one registration for both, or delete the provider and record it again under another name, and give the roles and rules
  again. At Keycloak and Okta do not choose "pairwise" subjects.
- Turn sign-in by device code off for a client id that the web interface has: neither the pages nor `torngat login` use it, and it
  lets somebody else have a person sign them in.
- A provider that wants a secret of a web client, such as Google: register a client of the kind "Web application" with the return address
  above, and give its client id and [its secret](#the-secret-of-a-web-client).
- **A provider with a certificate of a private authority** (`--provider-ca`): people's browsers must trust that authority too. The setting
  is for the controllers alone.
- **Anybody can then ask where the people of an organization sign in**, by the organization's name: the provider's name,
  issuer, client id and scopes. Where there is nothing to tell, the answer does not say whether there is such an
  organization. After 30 such answers in a minute an address waits for the rest of it, with this question alone.
- A provider that is recorded under another name has another return address: register that one.
- The pages never ask for `offline_access`, also when it is among the scopes: a session in a browser is not renewed.
- When it does not work, the page says "cannot be used from here" and the address to register. The provider does not answer a page
  of another site then (CORS, in the table), is not reached from that browser, wants a secret, or refuses what the page asks for, such as a
  scope. A provider that shows an error itself does not
  know the address or the client. With a secret, see also [what can be wrong with it](#the-secret-of-a-web-client).
- When you change it to another client id, the old one stays among those accepted: give `--client-id` with the ones to keep.

**What to register for a page.** From the providers' documentation or, where the table says so, not confirmed. No sign-in was
tried with a real provider yet; only Google and Microsoft Entra ID were asked what a page of another site can read. The page
itself asks the provider for its description and, unless its client has a secret, for the token, so the provider must let a page
of another site read those two answers (CORS):

| | Registrations | So that a page can ask (CORS) |
|---|---|---|
| Microsoft Entra ID | one: an address of the platform "Single-page application" beside those of "Mobile and desktop applications" | allowed for the token by that kind of address. For the description: yes, asked at the shared addresses (`organizations`, `common`) |
| Keycloak | one public client with all the addresses ("Client authentication" off) | "Web origins" of the client: the origin of the sign-in's pages, such as `https://signin.example.com` |
| Authentik | one public provider with all the addresses. By default each has an issuer of its own, so two do not fit into one record here | from the return addresses, by itself |
| Kanidm | one public client: each has an issuer of its own, so two do not fit into one record here | the token is allowed for everybody. For the description: not confirmed |
| Okta | a "Single-Page Application", client authentication "None". Not confirmed that it takes the command line's addresses too: two if yours does not | add that origin to "Trusted Origins" |
| Zitadel | an application of the type "User Agent". Not confirmed that it takes the command line's addresses too: two if yours does not | allowed for everybody. Not confirmed for your version |
| Google | a "Web application" of its own, beside the one of the command line: it has [a secret](#the-secret-of-a-web-client) | yes (only the description is asked for) |

### The secret of a web client

Some providers, such as Google, finish a sign-in in a browser only for a client that has a secret. Give it to Torngat, which
keeps it encrypted, shows it to nobody and sends it to that provider alone:

```sh
torngat provider web-secret set acme/corp --secret-file client-secret.txt
torngat provider web-secret remove acme/corp
```

- From then on the platform finishes the sign-in in a browser itself: the page hands it the provider's answer, and it asks the provider
  who signed in. People see no difference. The command line is not changed by it, and has a client of its own there.
- **Give a secret only to a client that has one at the provider.** A client without one, a "public" one, goes on without.
- A provider that the platform finishes a sign-in with is asked from the controllers, so they must reach it: a public address, port 443.
- **Sign in once in a browser right after you set a secret or replaced one**: only a sign-in shows that the provider takes it.
- When it does not work, the page says "cannot be used from here". The secret can be `unusable` (below), deleted or past its end at the
  provider, or the provider did not answer the controllers. Your platform's operator finds which in the log of the customers' API:
  `a sign-in with a provider's code was not finished`.
- At most two people of an organization, and eight of the platform, wait for such a provider's answer at once. One more is told that the
  platform is busy.
- Without `--secret-file` it is read on standard input, for a password manager's command, say. It is never an argument: other
  users of the computer could read it there. Delete the file afterwards.
- The provider needs a `--web-client-id`: the secret is that client's. It is 1 to 255 printable ASCII
  characters, spaces among them, on one line.
- The provider must say in its description that it takes a secret in the form of a request: it needs a `token_endpoint`, an
  `https` address on port 443, and `client_secret_post` in `token_endpoint_auth_methods_supported`. Else the secret is refused.
  That is what the provider can do; where it has a setting for each client, set this one to "post" too (`client_secret_post`), not "basic".
  When the provider was changed to do so, fetch the description again with `torngat provider update acme/corp --new-keys`. This is
  not checked for a disabled provider, nor when you send the request on the controller itself.
- `web_client_secret` in the `status` of `torngat provider get` says `set` or `unusable`. **After a change of the
  provider's certificate authority or of its `--web-client-id` it is `unusable`: give the secret again.** So nobody who may change
  the provider, but does not know the secret, can have it sent elsewhere.
- `set` says that the secret was given for the provider as it is, not that it can be opened: if the sealed text was damaged, or was
  sealed under another platform key, it still says `set`. Then give the secret again too.
- The secret is for the provider as it is when it arrives, also if somebody else changed its certificate authority just before. With
  `--etag`, from the `metadata` that you read, it is refused if anything of the provider changed since.
- To replace it, `set` the new one: the old one is gone at once. Deleting the provider deletes it too.
- A secret that got out: make a new one at the provider, delete the old one there, and `set` the new one here.
- After a [restore](backup.md) it is the one of the backup: `set` it again if it was changed since.

## The platform's own providers, for operators

Operators can have providers of their own, beside those of the organizations: at most 4, for signing in to
operate the platform. **Nobody can sign in this way yet**: record them now, and keep using your administrator's key.

```sh
torngat provider create --platform ops --issuer https://login.example.com/realms/ops --client-id torngat-ops
torngat provider list --platform
torngat provider update --platform ops --max-token-age 1800
torngat provider disable --platform ops
```

- Write `--platform PROVIDER` where a command above has `ORG/PROVIDER`. The options and the rules are the same.
  There is no login file for them yet.
- They have nothing to do with an organization's: a platform provider gives nobody access to an organization, and an
  organization's gives nobody access to the platform. The same name or issuer can be used in both.
- **Whoever controls such a provider will be able to sign in as any operator it knows.** Use one that only operators
  administer.
- **Your administrator's keys do not depend on it.** They work with every platform provider stopped or broken. Keep at
  least two keys, in two places.
- They are recorded and changed with an administrator's key only.

## When something is wrong

**The provider's signing key is stolen.** Whoever holds it can sign in as anybody of that provider:

1. **Disable the provider in every organization that uses it**: `torngat provider disable acme/corp`, by an `admin` of the organization or its
   [super admin](organizations.md#its-super-admin). An administrator's key cannot. Each organization has its own record, and
   `disable` stops that one only. **An `admin` who signed in with that same provider adds `--acknowledge-lock-out`**: without it they are
   refused, and the provider is NOT stopped. The super admin does not need it, and no deny rule holds it back. An `admin` can be
   refused by a [deny rule](../user/access.md#deny-rules-what-nobody-may-do-whatever-their-roles): they delete the rule first, or use
   that account. When nobody of the organization can do it now, you can [suspend it](organizations.md#suspend-a-customer) and
   [recover its super admin](organizations.md#when-every-passkey-is-lost).
   If the platform uses the provider too (`torngat provider list --platform`), disable it there, with your administrator's key:
   `torngat provider disable --platform ops`.
2. **Replace the key at the provider**, and see that the stolen one is gone from its key set (the address in `jwks_uri` of
   `ISSUER/.well-known/openid-configuration`). While it is listed there, it is accepted again as soon as you enable.
3. **Check each record**: `torngat provider get acme/corp`, `torngat provider get --platform ops`. `ca`,
   `audiences`, `algorithms`, `max_token_age_seconds`, `groups_claim` and `groups_are_names` must be what you expect.
4. **Enable it again**: `torngat provider enable acme/corp`, `torngat provider enable --platform ops`. The keys are
   fetched again.

`--tokens-not-before` and `--new-keys` do not stop a thief who holds the key: they make new tokens with it, and the key is
fetched again as long as the provider lists it.

| You want | Command |
|---|---|
| Stop everything from this provider now, in this organization | `torngat provider disable acme/corp` |
| Accept it again | `torngat provider enable acme/corp` |
| Make everybody sign in again | `torngat provider update acme/corp --tokens-not-before "$(date -u -d '+60 seconds' +%FT%TZ)"` |
| Throw the held signing keys away, so that they are fetched again | `torngat provider update acme/corp --new-keys` |
| Remove it | `disable`, take back the roles of its users and groups, delete the [deny rules](../user/access.md#deny-rules-what-nobody-may-do-whatever-their-roles) about them, then `torngat provider delete acme/corp` |

- **Give `--tokens-not-before` a time 60 seconds ahead**, as the command above does. The provider's clock can be up to a
  minute ahead of yours, and with the time of now a token it has just made would still pass. For that minute, nobody can
  sign in with this provider. More than 120 seconds after the controller's time is refused: if your time of now is, the
  controller's clock is behind. In an emergency, disable the provider first: no clock holds that back. `date -d` is that of Linux (GNU): elsewhere, write the time yourself, in UTC, as
  `2026-12-22T10:01:00Z`. A time earlier than the one there takes that sign-out back: the command does it, and says so.
- Disabling never has to wait. A deny rule of the organization that denies all changes, or `iam.identityProviders.update`, does refuse it to
  the organization's own `admin` (`403`, with the rule's name), and a damaged rule does too (`503`). The super admin is held
  back by no rule. What makes the keys be fetched again (`enable`, `--new-keys`, another `--provider-ca`,
  `--no-provider-ca`) can be done once a minute for each provider, and an organization can record or delete one provider
  a minute. Too soon, the answer is `RESOURCE_EXHAUSTED` with the seconds to wait.
- **Any `update`, `disable` or `enable` signs that provider's people out at once**, also a harmless change such as
  another `--max-token-age`, and undoing it signs nobody in again. They sign in again. (The
  command-line client cannot do it for them yet.)
- A provider can only be deleted when it is disabled and no role is given to its users or groups any more. The refusal
  names the first ten of these grants, on the organization, a folder or a project: take each back with
  [`torngat access revoke`](cli.md#roles-and-access), and delete the provider again. **Give `admin` to somebody of
  another provider before you take these back.** The grants of a disabled provider count for nothing, so nothing refuses
  to take back the last `admin` among them, and the organization is then left without one.
- `disable` changes nothing else of the provider, whatever another administrator changes at the same moment. If it fails,
  it says that the provider is NOT stopped, or not known to be: run it again. That does not help when the record is
  damaged (next points), nor when the organization is being deleted: its providers cannot be changed any more.
  **Before you enable a provider again, check its record** as in step 3 above.
- When another administrator changes the provider at the same moment, or disables it once more, `enable` does not try
  again: look at the provider first, as it can have been changed for a reason.
- **An `admin` who disables the provider that they signed in with locks themselves out**, and everybody else of it, until the
  [super admin](organizations.md#its-super-admin), or an `admin` of another provider, enables it again. So they are refused it (`409 WOULD_LOCK_OUT`, the provider
  is NOT stopped) until they say that they know it: `disable --acknowledge-lock-out`. **When the provider's signing key is stolen, do say
  it.** The super admin, an `admin` of another provider and a service account are not asked. Nothing asks about another
  change that signs them out for good, such as other client ids.
- **A damaged record.** While a provider's record cannot be read, the organization's people and service accounts are answered
  `UNAVAILABLE`, and nobody signs in with a provider. One thing still works: an `admin` who signed in before, with another provider,
  or a service account that is `admin`, can stop a provider that is not damaged: `torngat provider disable` with its name, as `list`
  does not answer. The [super admin](organizations.md#its-super-admin) is not held back at all.
  The repair needs it, and even for it reading the record and listing the
  organization's providers answer `UNAVAILABLE`, and recording another one is refused with a message that names it. `torngat provider
  delete acme/corp` then refuses too, and gives an etag: give it back with `--etag` to delete the record all the same. The name
  stays taken: record the provider again under another one. While a deny rule is about a user or a group of it, the delete is
  refused with the rule's name: keep a copy of the rule, delete it, and make it again for the new provider. Then give its users
  and groups their roles again: those they had were for the deleted one, and count for nothing.
- **The platform's state cannot be read.** Every change of a platform provider then answers `UNAVAILABLE`, and the log
  (`journalctl -u torngat-controller-platform`) names `iam/platform/state`. **`disable` still works**, and so do `get`,
  `list` and the providers of organizations. If a controller went back to an older version, start the newer one again.
  Otherwise the only way out today is a [restore](backup.md) of a backup made before; report it.

**After a [restore](backup.md)**, a provider that was deleted since the backup is there again, and one that was disabled
since is enabled. Compare `torngat provider list --org` with what you know of each organization, and `torngat provider
list --platform` with the platform's own, and disable those again first.
What was changed since the backup is lost too: a sign-out (`--tokens-not-before`), so that older tokens are accepted
again, and a change of `ca` or of the client ids (`audiences`, `web_client_id`). Check them with `torngat provider get`, and set them again.

## The API

| Operation | Request |
|---|---|
| Create, list | `POST /v1/orgs/{org}/identityProviders?identity_provider_id={name}`, `GET /v1/orgs/{org}/identityProviders` |
| Read, change, delete | `GET`, `PATCH`, `DELETE /v1/orgs/{org}/identityProviders/{name}` |
| Stop it now | `POST /v1/orgs/{org}/identityProviders/{name}:disable`, no body, or `{"acknowledge_lock_out": true}`, which a person who signed in with it must send |
| Accept it again | `POST /v1/orgs/{org}/identityProviders/{name}:enable`, body `{"etag": "..."}`: the `metadata.etag` you read |
| Give the secret of its web client | `POST /v1/orgs/{org}/identityProviders/{name}:setWebClientSecret`, body `{"client_secret": "..."}`, and the `etag` that you read if nobody may have changed the provider since. `503` with `Retry-After` while the provider's description is not there yet |
| Take it away | `POST /v1/orgs/{org}/identityProviders/{name}:removeWebClientSecret`, no body: also in a suspended organization |
| Where people sign in, for the sign-in's pages alone | `GET /v1/orgs/{org}/signIn`, no credential |

The platform's own are at `/v1/platform/identityProviders`, with the same requests but the last three.

A `PATCH` holds only what changes ([Changing an object](../user/README.md#changing-an-object)). Send a change of the
`spec` with the `metadata.etag` you read. Without the etag it is refused (`400`), also while the provider is disabled: an
old copy must not undo a sign-out, nor bring back an old certificate or client id. A `PATCH` never changes `disabled`.
The answer to a change made too soon is `429`, with the seconds to wait in `Retry-After`.

A stop is not refused because of other changes at the same moment: the controller tries it again. If they come between
ten times in a row it answers `409`, and `503` while no controller leads or the store does not answer: send it again
until the answer is `200`.
