# Install a node

1. Set the firmware up: [hardware](hardware.md).
2. Build the image and write it to the system disk: [host image](../../image/README.md). This erases the
   disk. Never use a `--dev` image outside a lab: anyone at the console is root.
3. In the firmware setup, clear the **platform key** only. The machine is then in Setup Mode.
4. Remove any USB stick or disk with a copy of the image. Boot. The first boot creates the root file system. Log in with SSH (DHCP address, key given to
   `build.sh --authorized-keys`; there is no password).
5. Enroll the Secure Boot key, and reboot. **This erases the root file system**, and the SSH host
   keys change:

   ```sh
   torngat-enroll-secure-boot
   reboot
   ```

6. If Secure Boot is not on by itself, turn it on in the firmware setup. Check, then seal. Store the recovery key somewhere else:

   ```sh
   bootctl status
   torngat-seal-root
   ```

7. On your own machine, not on the node, make the administrator's key with the [command-line client](cli.md), and
   keep the file safe: whoever has it administers the cluster.

   ```sh
   torngat admin-key new
   ```

   It writes the key to `~/.config/torngat/admin.pem` (mode 0600) and prints its fingerprint,
   `torngatk1-sha256:...`. Only the fingerprint goes to the node; it is not a secret.

   Set the node up. On the first one:

   ```sh
   torngatd init --name n1 --peer-address <its address> --admin-key torngatk1-sha256:...
   systemctl start torngatd
   ```

   Run it as root: it does the controller's part of its work in `/var/lib/torngat-controller` as the user
   `torngat-controller` by itself. If it stops part-way, it refuses when run again and names the two directories to
   remove, `/var/lib/torngat` and `/var/lib/torngat-controller`.

   Store the recovery code that it shows: it opens [backups](backup.md). Keep the `CA: sha256:...` line it prints:
   clients check the cluster against it (`torngat ca download`, see [Connect](cli.md#connect)). `--peer-address` is where other controllers
   will reach this one: one of this machine's own addresses, which the other controllers can reach. It is required
   and cannot be changed later (see [Nodes](nodes.md)). The `Boot attestation:` line says whether nodes must prove what they booted when they join, and which
   Secure Boot certificates of this machine's boot it accepts (see [Boot attestation](nodes.md#boot-attestation)). With its key in
   the TPM, this node also gets the attestation key it proves its own boot with, as a joining node does; the
   `Attestation key:` line says how it was checked: proven in this TPM when an endorsement certificate can be read
   from it (by a `--tpm-ca` vendor root, or taken on your word when no vendor root signs it or it is not valid now),
   or taken on your word when this TPM has no endorsement certificate. If the TPM has one but it cannot be read,
   `init` stops instead (see [troubleshooting](troubleshooting.md)).

   On the others, see [nodes](nodes.md). `torngatd` starts by itself at every boot from then on.

8. Reboot once. The node must come back without asking for anything.

## Ports

| Port | Where | Use |
|---|---|---|
| 7443/tcp | controller | control connections from nodes (mutual TLS): every node must reach it on every controller |
| 7444/tcp | controller | joining and renewal tokens, on every voting controller: a node may join at any of them, and each controller must reach port 7444 of the others (one that does not lead passes joins on to the leader) |
| 8081/tcp | controller, standby, loopback only | operators' API, with TLS, for the node itself |
| 8443/tcp | controller | customers' API, with TLS: whoever uses projects must reach it on every controller |
| 8446/tcp | controller | customers' API for browsers, with TLS, once you wrote the [names](#browsers) of the web interface: whoever signs in in a browser |
| 443/tcp | controller | the pages of the web interface, once you wrote its [names](#browsers): whoever signs in in a browser |
| 8444/tcp | controller, standby | operators' API, with TLS, for other machines, on the node's peer address: the machine you administer from must reach it on every controller (a standby sends everything but the version on to the controller that leads) |
| 22/tcp | every node | SSH |

Put them on a management network.

## The API

On the controller, `torngatd` serves the API with TLS only, in two parts. There is no plain HTTP. What is in an
organization (`/v1/orgs/...`: projects, instances, volumes, networks, images) is the **customers' API**. What runs the
platform (`/v1/platform/...`: nodes, members, settings, administrator keys, join tokens, pools, volume types, organizations,
backups) is the **operators' API**. The operators' API has two listeners; the customers' API has one, and another [for browsers](#browsers),
which organizations need before they can record an identity provider. Each answers `404` to the paths of the other.
**An administrator's key works on the operators' API alone**: the customers' refuses it with `403`
([what you cannot do in a customer's organization](organizations.md#what-you-cannot-do-in-a-customers-organization)).

| | Customers' API | Operators' API |
|---|---|---|
| Network | port 8443, by default on every IPv4 address of the controller; moved with `--api-tls` | port 8444, on the controller's peer address (`torngat member list` shows it); moved with `--platform-api-tls` |
| Loopback | none | `127.0.0.1:8081` (`--platform-api`) |
| Name in its certificate | `api.torngat` | `platform.torngat` |

- The network listeners cannot be turned off. Clients connect as in [the command-line client](cli.md#connect). If the
  controller has a firewall in front of it, open 8444/tcp from the machines you administer from only; the image itself
  filters no ports.
- The loopback one is for the controller itself and SSH tunnels to it. `torngat` on the controller uses it with no
  option. It takes a loopback address only.
- Both APIs answer on one network address by default. On a
  machine with a network of its own for management, and **with one controller only**, keep the operators' API there and move the
  customers' with `--api-tls`. With several controllers, leave both on the peer address (or on every address): the
  client is given the address of each controller, and only the one that leads does the work.
- A listener of the operators' API that cannot be opened (its port is taken, or its address is not on the machine)
  does not stop the rest: it is tried again every 30 seconds, and the log of the operators' program
  (`journalctl -u torngat-controller-platform`) says `the operators' API does not listen here` with the reason. `torngat node get` does not show it.

**Where an organization has an [identity provider](identity-providers.md), every controller must reach it**: port 443 of its public address,
outward, and a name server that knows its name. The controllers fetch its signing keys themselves; where they cannot, a
sign-in is answered `503`.

With several controllers, each one answers the API. A person's session, a sign-in and a service account's key are taken by the
controller that leads only: any other answers `503` with `Retry-After`, and the client tries the next address that it
has. With an administrator's key, a controller that does not lead the store checks your key, then
sends the client to the network address (port 8444) of the controller that leads, which checks it again and does the
work. That address is the IP address the controllers know the leader by (its peer address, which `torngat member
list` shows) at that port, whatever `--api-tls` and `--platform-api-tls` say: so with several controllers, keep each one's
network listeners on its peer address, at ports 8443 and 8444 (or on every address). The customers' program logs a warning
at start when `--api-tls` does not take that address, and the operators' program when `--platform-api-tls` does not (the warning counts `[::]` as covering IPv4 addresses too, as it does on a host
with the usual `net.ipv6.bindv6only=0`; it does not check that setting, so on a host that sets it to 1, give the
IPv4 address itself). The machine you administer from must reach port 8444 of every controller, not only of the one you give it.
Give the client the address of every controller ([several addresses](cli.md#connect)). An SSH tunnel to the loopback
listener works to the controller that leads only (a controller that does not lead sends the client to the leader's
network address, which the tunnel does not carry, and where the limit on refused requests below applies): `torngat
member list` shows which one leads; after a change of leader, tunnel to the new one. `torngat` run on a controller
that does not lead follows that redirect itself, and works when that machine reaches the leader's port 8444.

To move the customers' network listener to one address, such as the controller's address on the management network, change the
customers' program's command line with a drop-in, on the controller. With several controllers, that address must be
the controller's peer address, at port 8443 (above):

```sh
mkdir -p /etc/systemd/system/torngat-controller-tenant.service.d
cat > /etc/systemd/system/torngat-controller-tenant.service.d/api.conf <<'CONF'
[Service]
ExecStart=
ExecStart=/usr/bin/torngatd tenant --api-tls <management address>:8443
CONF
systemctl daemon-reload
systemctl try-restart torngat-controller-tenant
```

`--api-browsers`, the listener for browsers (next), goes on the same line.

#### Browsers

The web interface is in the release and opens no port until you give it its names. **Without them no customer can use the platform**, and
you cannot do it for them: your own organization `system` is all that works. So write them before your first customer. An
organization records an identity provider only once its [super admin](organizations.md#its-super-admin) opens, and the
passkey of that account is made on these pages and nowhere else. **What it does today**: people sign in there
with their company account, once their organization's administrator [set it up](identity-providers.md#for-the-web-interface); an
organization's [super admin](organizations.md#its-super-admin) gets its passkeys there and signs in; and whoever is signed in
sees who they are and until when. Nothing can be changed there yet: that is the [command-line client](cli.md)'s. It needs three names of your own domain and certificates that browsers trust:

| Name (example) | What answers | Port |
|---|---|---|
| `signin.example.com` | the web program: the pages of the sign-in | 443 |
| `console.example.com` | the web program: the application | 443 |
| `api.example.com` | the customers' API, for those pages | 8446 |

1. In your DNS, give each name the addresses of all controllers. Every controller gives out the pages. For the API only the one that
   leads takes browsers; the others refuse the connection, and the browser goes on to the next address by itself.
2. On every controller, write the same `/etc/torngat/names`, each name as a browser shows it (`https://`, small letters, no `/` at the
   end, the port only when it is not 443). First make the folder and the file, which every program can read:

   ```sh
   install -d -m 0755 /etc/torngat
   install -m 0644 /dev/null /etc/torngat/names
   ```

   ```
   SIGN_IN=https://signin.example.com
   APPLICATION=https://console.example.com
   API=https://api.example.com:8446
   ```

3. On every controller, put the certificate of the API's name, with its chain, and its key in `/etc/torngat/tls/api`:

   ```sh
   install -d -m 0755 /etc/torngat/tls/api
   install -m 0644 fullchain.pem /etc/torngat/tls/api/cert.pem
   install -m 0640 -g torngat-tenant privkey.pem /etc/torngat/tls/api/key.pem
   ```

   And the one of the two names of the pages, with its key, in `/etc/torngat/tls/pages`:

   ```sh
   install -d -m 0755 /etc/torngat/tls/pages
   install -m 0644 pages-fullchain.pem /etc/torngat/tls/pages/cert.pem
   install -m 0640 -g torngat-web pages-privkey.pem /etc/torngat/tls/pages/key.pem
   ```

4. Restart the program, now and after each change of `names` (it is read at the start alone), one controller at a time, and look that it is
   open to browsers. On the controller that leads, both of these say so within some seconds:

   ```sh
   systemctl try-restart torngat-controller-tenant
   journalctl -u torngat-controller-tenant -g 'open to browsers' -n 1
   ss -Hltn 'sport = :8446'
   ```

   Then the web program, on every controller. It opens its port once it has a certificate:

   ```sh
   systemctl restart torngat-web
   ss -Hltn 'sport = :443'
   ```

5. Open the address in `SIGN_IN` in a browser: a page with the title "Sign in" and the buttons "Sign in with your company
   account", "Sign in with a passkey", "Sign in as super admin" and "I have a code for the super admin". Then make a
   [super admin](organizations.md#its-super-admin) for a first organization: its code, its passkey and its sign-in go
   through every part of this.

Good to know:

- **Choose the name in `SIGN_IN` for good.** The passkeys of organizations'
  [super admin accounts](organizations.md#its-super-admin) are bound to it for ever.
- **The certificate of the API's name must not be good for the other two, nor that of the pages for the API's**, so no
  `*.example.com`: it is refused. So who breaks into one of the two programs cannot answer in the place of the other.
- **A new certificate needs no restart**: the files are read every minute. One that is over, for another name, or without its key is not
  taken, and the log says why; the one before stays. From 14 days before its end the log warns once a day
  (`journalctl -u torngat-controller-tenant -u torngat-web`). A key that every user of the machine can read is not taken either.
- Another port for the pages goes into a drop-in of `torngat-web.service`, in two places, as the program may take
  no other: an empty `SocketBindAllow=`, `SocketBindAllow=tcp:<port>`, an empty `ExecStart=` and
  `ExecStart=/usr/bin/torngatd web --listen <address>:<port>`.
- Without `/etc/torngat/names` there is no listener for browsers. With a mistake in that file, or one that the program cannot read, there
  is none either, and the log says why, with the line. The command line and other programs are served all the same.
- Put nothing else on the API's name, and no page that a customer writes anywhere under your domain.
- **A session in Chrome can be tied to its browser**, with nothing to set up: a copied cookie is then refused elsewhere. Chrome makes at most six
  signatures in about nine minutes for all the sites under one domain together, and each session in use needs one about every ten minutes: a
  person who works in three organizations at once has three. If other
  applications under your domain use the same function ("Device Bound Session Credentials"), people can be asked to wait for some
  minutes, and such an application can make them sign in again: use a domain of its own for the platform.
- **Cookies that other sites set for your whole domain** (`Domain=example.com`) go to these names too. If the head of a
  browser's request, cookies among it, is over 16 KiB, the pages answer `431`: remove such cookies, or use a domain that has none.
- **Put no proxy that opens TLS in front of it**: it would see every session, and all browsers would count as one address. A balancer that
  passes connections on (layer 4) works, with a check that connects to port 8446; all browsers then count as one address too, so
  one that is refused ten times in a minute holds back the others.
- **When another controller takes the lead**, at an update or after a failure, a page that is open goes on: the browser's next request
  goes to the new one, and the session is still there. A sign-in under way asks for one more touch of the passkey. The making of a
  passkey begins again, and the code still works.
- **For some seconds no controller leads**, and what somebody presses then ends with "The platform cannot be reached": try again.
- **When the machine of a controller is switched off**, a browser meets an address that does not answer. Chrome goes on to the next
  after a third of a second, Firefox once waits for half a minute, then no more. With two such addresses Chrome waits for more than two
  minutes: take an address out of the DNS when its machine stays off, or use such a balancer, which avoids all of it.
  These waits are for a page that loads. What a page itself asks of the API is given up after 15 seconds, with "The platform cannot be
  reached": try again.
- **While you update the controllers one by one**, a browser can get a page from one and ask another, of the other version, for its
  parts. It then shows "Loading. If this text stays, load the page again.", which helps at once or when the update is over.
- For port 443, a controller needs a second address, as the pages take 443 of the first. Give the program that address and the
  right to a low port in the drop-in above, and write `API=https://api.example.com`:

  ```
  AmbientCapabilities=CAP_NET_BIND_SERVICE
  CapabilityBoundingSet=CAP_NET_BIND_SERVICE
  ExecStart=
  ExecStart=/usr/bin/torngatd tenant --api-browsers <second address>:443
  ```

  And keep the web program to the first address, else the two cannot both have the port: a drop-in of `torngat-web.service` with an empty
  `ExecStart=` and `ExecStart=/usr/bin/torngatd web --listen <first address>:443`.

- What an organization's administrator sets up at the identity provider for these pages is in
  [its own part](identity-providers.md#for-the-web-interface).

The operators' API's listeners are the operators' program's: `--platform-api-tls` and `--platform-api` go in a drop-in
of `torngat-controller-platform.service`, on the line `ExecStart=/usr/bin/torngatd platform ...`. What nodes reach is the
serving program's: `--control` and `--join` go in a drop-in of `torngat-controller-serve.service`, on the line
`ExecStart=/usr/bin/torngatd serve ...`; that program refuses to start with the options of either API. If you set `--control`,
set the same one on the controller program too (`ExecStart=/usr/bin/torngatd controller --control ...`, in a drop-in
of `torngat-controller.service`): a controller whose vote was taken away by a recovery answers nodes there itself.

The controller's store and keys are in the controller program (`torngat-controller.service`, as the user
`torngat-controller`, its data in `/var/lib/torngat-controller`); its control and join endpoints, which nodes reach, are in the serving
program (`torngat-controller-serve.service`, as the user `torngat-serving`, its data in
`/var/lib/torngat-controller-serve`). The scheduling program (`torngat-controller-schedule.service`, as the user
`torngat-scheduling`, with no data and no network) places instances. The customers' program
(`torngat-controller-tenant.service`, as the user `torngat-tenant`, its data in `/var/lib/torngat-controller-tenant`)
answers the customers' API. The operators' program (`torngat-controller-platform.service`, as the user
`torngat-platform`, its data in `/var/lib/torngat-controller-platform`) answers the operators' API. The five run apart from the node's agent
(`torngatd.service`, `torngatd run`). The agent starts, stops and restarts the controller program as the node's
membership asks, and the other four follow it: do not enable or start any of them yourself. Their logs are
`journalctl -u torngat-controller -u torngat-controller-serve -u torngat-controller-schedule -u torngat-controller-platform -u torngat-controller-tenant`.

Listening on every address exposes the customers' API on every network the controller is on.

If the controller has an address on a network that guests can reach (a provider network, or the host's own network),
guests can reach port 8443 too, and the lock-outs described below: use `--api-tls <management address>:8443` as above. The same
holds for port 8446 once there is a listener for browsers: use `--api-browsers <address>:8446`, with the address that your people's
browsers reach. And for port 443 of the pages: `torngatd web --listen <address>:443`, in a drop-in of `torngat-web.service`.
The control and join ports are exposed in the same way.

The network listener of the customers' API presents its certificate, `/var/lib/torngat-controller-tenant/tls/api.pem` (for
`tls/api.key`), issued for the name `api.torngat`; those of the operators' API present
`/var/lib/torngat-controller-platform/tls/platform-api.pem` (for `tls/platform-api.key`), issued for `platform.torngat`. The
cluster's CA signs each at its program's first start.
Clients check the name whatever address they connect to: the certificate of one API is refused where the other is
expected. The controller renews it like its other certificates ([certificates](nodes.md#certificates)). A key without
its certificate gets one at the next start. If the certificate is there without its key, or a file is damaged, the
program that has it does not start and its log names the file: it never serves the API without TLS. Remove the file it
names for a new pair to be made (if both are there, remove both).

On a controller set up with a version before the API had TLS, the first start of this version:

- makes the API's certificate with the cluster's CA (the log says `no API certificate: made one with the cluster CA`);
- opens port 8443 on the network, as above;
- serves the loopback port of the operators' API, 8081, with TLS only. A script that called `http://127.0.0.1:8080` must change to
  `https://127.0.0.1:8081`, trusting `/var/lib/torngat/identity/ca.pem`, for the name `platform.torngat` (with `curl`,
  `--resolve`: [an example](nodes.md#add-a-node)), or to the customers' API with a key or a session of that organization.

If another program holds port 8443 on the controller (for 8444 and 8081, see above), the customers' program
does not start (it is tried again every 2 seconds), and its log says `API on <address>: Address already in use`: free
the port, or move the listener with `--api-tls` as above.

The API answers anyone who reaches the port, then refuses every request of a caller it does not know. An administrator's
key ([Administrator keys](cli.md#administrator-keys)) is taken by the operators' API: the client proves the key in the TLS handshake, with a
certificate, and each request is checked against the keys the cluster keeps (a key just added is taken within a
second; a removed key is refused at once). Port 8443, and no other, takes a person who
[signed in](identity-providers.md) and the key of a service account, in their own organization. On each listener on its own, it
bounds what those callers can hold: at most 256 TLS handshakes in progress (10 seconds each) and 1024 open
connections, a request's headers 64 KiB at most, sent within 10 seconds (an idle connection is closed after 10
seconds). A flood on the network listener does not use up the loopback listener's share.

On the network listener, after 10 refused requests (a client certificate whose key the cluster does not
keep; on the operators' API, none at all too; a session that nobody holds; a sign-in that is refused) within a minute from one address (an
IPv6 address counts with its whole /64), that address gets `429 RESOURCE_EXHAUSTED` ("too many failed
authentications from this address") until the minute has passed, even with the administrator's key. Other machines behind
the same NAT or in the same /64 share that count, so a stray or hostile one there can keep you out of the network
listener a minute at a time. A key that is not known on an organization's route, where a service account's key could be
meant, counts once a minute only; after 120 refusals in a minute that key alone gets the `429`. And one address has at most
8 sessions, 8 keys of service accounts and 4 lists of identity providers read at the same time: a request past that gets
`503 UNAVAILABLE`, is not counted, and can be sent again. A request whose key cannot be checked now (the controller cannot read the cluster's
store, for example when it is cut off from the others: the API answers `503 UNAVAILABLE`, "the caller's key cannot
be checked now: retry"; or it has not caught up with the cluster yet: "this controller has not caught up with the
cluster yet: retry") is not a refused request and does not count: retry it, here or at another controller. The
count clears a minute after its first refused request, and the loopback listener on the controller is not limited.
Requests that are being authenticated do not count, however many there are at once. One address may have 128
requests being authenticated at once on the network listener of a controller; one more gets `429 RESOURCE_EXHAUSTED`
("too many requests from this address are being authenticated at once: retry"). That is not a refused request: it
counts nothing, nothing was done, and you can send it again at once or after a second (it says `Retry-After: 1`).
Machines behind one NAT or in one /64 share those 128 too. The loopback listener has no such cap.
When you are held back (`429`), the way in is the controller that leads (`torngat member list` shows which): the loopback listener of its operators' API
(`torngat` on that controller, or an SSH tunnel to `127.0.0.1:8081`) has no such limit. Only programs on the
controller and SSH users who can open a tunnel to it reach that listener, and they still need an administrator's key.

### Too many requests at once

A controller serves at most 256 requests of the customers' API at once, and one key, account or person may have 128 of them. The operators' API is
counted apart: 128 requests at once, 64 of one key from the network, 32 kept for its loopback listener and 16 for
administrator keys. Customers never take its places. One request more is answered
`429 RESOURCE_EXHAUSTED` with `Retry-After: 1`. Nothing was done, a create or a delete neither: send the same request
again after a second. The message says which limit it was, and a program can read it in `error.details[0].reason`:

| Message | `reason` | What to do |
|---|---|---|
| `too many requests of this key are being served at once by this controller: retry` | `PRINCIPAL_IN_FLIGHT` | your scripts send too much at once with this key: send fewer at a time, or give a script [a key of its own](cli.md#administrator-keys) |
| `this controller is serving as many requests at once as it can: retry` | `API_BUSY` | all callers together fill the controller: wait a little, and look in its log for the keys that send the most |

`torngat` waits and tries once more by itself.

- When the network is full, you still get in on the controller that leads: the loopback listener of its operators' API (`torngat` on that
  controller, or an SSH tunnel to `127.0.0.1:8081`) has its 32 places, which no caller from the
  network can take, and no limit per key. Do not run heavy scripts there: they would fill the places kept for you.
- On a controller that does not lead, the loopback listener does not help: it sends `torngat` on to the leader's network
  address, where no places are kept for you. Go to the controller that leads.
- A place kept for you means that your request is taken, not that it is fast: the member list, the removal of a node or
  a role, and reads of a project can still wait behind other requests.
- `torngat version` is always answered, so it still tells you that a controller is up.
- Customers' instances, volumes,
  images and networks are made at most 50 a second, all customers together, and the creates past that wait for their
  turn. Of one key, account or person at most 25 are in that line at once, so none keeps the others waiting for long. A
  create that waited 6 seconds is answered `503 UNAVAILABLE` with `Retry-After: 1`, `nothing new can be made at this
  moment: this request did nothing, retry`: send it again after a second.
- A create or a node removal whose client went away goes on to its end, and counts until then.
- A request whose data stops coming for 30 seconds is ended with `408 DEADLINE_EXCEEDED`, and so is one, other than a
  part of an image, whose data takes more than 30 seconds in all. Nothing was done; its connection is closed.
- A request counts until its answer was sent. A client that takes nothing of its answer for 30 seconds loses the
  connection, and so does one that nearly stops reading (less than about 10 KiB a second). What the request did stays
  done.
- Each part of an image being uploaded counts as one request for as long as its data keeps coming; an open console does
  not count. Both have [limits of their own](troubleshooting.md#uploads-are-refused) for each organization.
- The limits are per controller and cannot be changed. The controller that leads serves nearly all requests.
- When requests were refused, or more than half of the limit on requests at once was in use, in all or by one key, the
  controller's log says so once a minute, in a line `API requests at once` for each API (`side`): the most requests at
  once in all (`peak`) and of one key (`peak_of_one_key`), how many were refused (`refused_busy`, `refused_one_key`, and
  `refused_no_uid` for creates that waited 6 seconds for their turn), and the three keys refused most, with their
  fingerprints.

### Connections from one address

There is no limit per source on connections or on pending handshakes. One address can keep the network listener full
(256 pending handshakes, renewed every 10 seconds as they time out, or 1024 open silent connections) and so keep every
other client off it, you included. The refusal limit above does not help, because nothing is refused. A flood from many
addresses (cheap with IPv6) can do the same. In both cases the way in is the loopback listener of the controller that leads (`torngat member list` shows which):
`torngat` on that controller, or an SSH tunnel to `127.0.0.1:8081`, which has a budget of its own.
A limit per source is planned.

## What protects the controller

On a node that is a controller, the controller program (`torngat-controller.service`) holds the cluster's keys. It runs
as its own user, `torngat-controller`, with no capabilities, and its directory `/var/lib/torngat-controller` is that
user's alone (mode 0700). Every image also closes the ways other processes on the node could read its memory:

- No process can read another's memory with `ptrace`, `/proc/<pid>/mem` or `process_vm_readv`, root included
  (`kernel.yama.ptrace_scope = 3`). It is set before the root file system is mounted and cannot be lowered until
  the next boot: a debugger (`gdb`, `strace -p`) does not work on the node, for any process.
- The kernel is locked down in confidentiality mode (`lockdown=confidentiality` on the signed command line): root
  cannot read the kernel's memory (`/dev/mem`, `/proc/kcore`).
- No core dumps, no swap: the boot check fails on a node with swap.
- The node daemon, `torngatd.service`, runs as root but bounded to four capabilities (`CAP_NET_ADMIN`,
  `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_IPC_LOCK`), a list of devices, and none of the system calls that debug
  another process or read its memory (`ptrace`, `process_vm_readv`, BPF and the like: they fail with "Operation
  not permitted"), for itself and everything it starts: it cannot open or change files of other users, the
  controller's included. It has no supplementary group but `tss`, which opens the TPM (`/dev/tpmrm0`). Nor can it
  go around the files' modes another way: it cannot watch other users' files (`fanotify`), use the new mount calls
  (`open_tree`, `fsopen` and the like) or make a user namespace, so it makes no idmapped mount (`unshare -U` fails
  under it).
  `systemctl show torngatd -p CapabilityBoundingSet -p SystemCallFilter -p RestrictNamespaces` shows the bound.
- The node daemon and the programs it runs itself are under AppArmor profiles, in enforce mode, which ship with
  the platform extension: `torngat-agent`, and for `lvm`, `cryptsetup`, `zfs`, `ip` and `nft` a second profile
  stacked on it (each access must pass both). They deny the controller's directory, the root's disk, the node's
  password hashes (`/etc/shadow`, `/etc/gshadow` and their backups), old passwords and SSH host keys, the TPM to those five tools, writes to `/etc`,
  `/usr` and `/sys`, every mount but those of network namespaces, and writes
  to kernel settings but three network ones. The daemon does not start when its profile is not loaded.
  `cat /sys/kernel/security/apparmor/profiles` lists them; `cat /proc/$(systemctl show -P MainPID torngatd)/attr/apparmor/current`
  shows the daemon's (`torngat-agent (enforce)`). `torngat-install-extension` restarts the daemon after an install
  so that it runs under the new profiles, except while it is masked for maintenance
  ([The programs of a node](nodes.md#the-programs-of-a-node)): then it says so, and the daemon starts under
  them once unmasked.

A root login (SSH, console) still has every capability: it can read the controller's files, and it keeps another
way to the controller's memory than the three closed above. Through the system manager it can change the
controller's unit (an `LD_PRELOAD` or another `ExecStart` in a drop-in) and restart it, which runs its own code
inside the controller. The system manager and the node daemon have the same way (the daemon is root and can write a
drop-in under `/run/systemd/system`). Whether it can also read that memory with BPF is not verified (the kernel's lockdown may
refuse it). Keep root logins to the people who may hold the cluster's keys. Not covered either:
- the system manager (PID 1) and what it is asked to run: it starts the controller and can start it otherwise, and
  the node daemon can ask it to run a command as any user, the controller's included;
- the node daemon reading the node's disks below the file system (it manages them: encryption, LVM, ZFS), and
  with them the controller's files, on a node whose root is not sealed to its TPM (a key file on the boot
  partition): on a sealed root its profile denies it the root's disk, and the root's key is not readable from it;
- the services the node daemon asks the system manager to start (instances, DHCP, metadata, imports): they are not
  under its profiles;
- a kernel flaw, and whoever holds the machine itself.

Some kernel settings cannot be lowered until the next boot, by anyone: `kernel.yama.ptrace_scope` (3),
`kernel.unprivileged_bpf_disabled` (1) and `kernel.kexec_load_disabled` (1). A file in `/etc/sysctl.d` that sets
them lower has no effect: they are set before the root file system is mounted.

The node daemon only gets a disk whose kind of device was known when it started. A disk of a new kind plugged in
while it runs (one whose driver is loaded only then) is refused to it until `systemctl restart torngatd`.
