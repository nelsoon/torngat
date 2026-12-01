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

7. Set the node up. On the first one:

   ```sh
   torngatd init --name n1
   systemctl start torngatd
   ```

   Store the recovery code that it shows: it opens [backups](backup.md).

   On the others, see [nodes](nodes.md). `torngatd` starts by itself at every boot from then on.

8. Reboot once. The node must come back without asking for anything.

## Ports

| Port | Where | Use |
|---|---|---|
| 7443/tcp | controller | control connections from nodes (mutual TLS) |
| 7444/tcp | controller | joining |
| 8080/tcp | controller, loopback only | API, plain HTTP |
| 8443/tcp | controller | API with TLS, on by default ([below](#the-api-on-the-network)) |
| 22/tcp | every node | SSH |

Put them on a management network.

## The API on the network

On the controller, `torngatd` serves the API with TLS on port 8443, by default on the same addresses as the control
and join endpoints (every IPv4 address of the controller, unless you moved those with `--control`). Clients connect
as in [the command-line client](cli.md#connect). If the controller has a firewall in front of it, open 8443/tcp
from the machines you administer from only; the image itself filters no ports.

To move the API to one address, such as the controller's address on the management network, or to turn its TLS
listener off, change the daemon's command line with a drop-in, on the controller:

```sh
mkdir -p /etc/systemd/system/torngatd.service.d
cat > /etc/systemd/system/torngatd.service.d/api.conf <<'CONF'
[Service]
ExecStart=
ExecStart=/usr/bin/torngatd run --api-tls <management address>:8443
CONF
systemctl daemon-reload
systemctl restart torngatd
```

`--api-tls off` turns it off: the API is then only on the loopback interface (`http://127.0.0.1:8080`). Listening on
every address exposes the API on every network the controller is on.

The listener presents the API's certificate, `/var/lib/torngat/pki/api.pem` (for `pki/api.key`), made from the
cluster's CA by `torngatd init`, or by `torngatd run` at start on a controller set up with an earlier version (the
log says `no API certificate: made one with the cluster CA`). The controller renews it like its other certificates
([certificates](nodes.md#certificates)). If only one of the two files is there, or one is damaged, `torngatd` does not
start and the log names the file: it never serves the API without TLS on the network. Remove the one that is there
for a new pair to be made.

The API answers anyone who reaches the port, then refuses whoever has no valid token. It bounds what those callers
can hold: at most 256 TLS handshakes in progress (10 seconds each) and 1024 open connections, a request's headers
64 KiB at most, sent within 10 seconds (an idle connection is closed after 10 seconds).

On the TLS listener, after 10 refused requests (no token or a wrong one) within a minute from one address (an IPv6
address counts with its whole /64), that address gets `429 RESOURCE_EXHAUSTED` ("too many failed authentications
from this address") until the minute has passed, even with the right token. Other machines behind the same NAT or in
the same /64 share that count, so a stray or hostile one there can keep you out of the network listener a minute at
a time. The way in is then the controller itself: the loopback listener (`http://127.0.0.1:8080`, on the controller
or through an SSH tunnel to it) has no such limit.
