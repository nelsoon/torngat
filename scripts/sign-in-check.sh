#!/usr/bin/env bash
# The sign-in's pages with the real programs (#558): a cluster of one controller as an ordinary user, the
# steps of docs/admin/organizations.md for an organization's emergency account, and a browser with a made-up
# security key that does what docs/user/sign-in.md says (web/real/).
# A person signs in too, at an identity provider of the test's own (crates/oidc/examples/provider.rs).
#   scripts/sign-in-check.sh TORNGATD TORNGAT PROVIDER      three built programs:
#     cargo build -p torngatd -p torngat-cli --features torngatd/test-util
#     cargo build -p torngat-oidc --example provider --features test-util
# By that feature the customers' program finds the provider (--providers-at); no release has it.
# web/ must be built, and its Chromium there (scripts/web-check.sh does both). Needs openssl, python3 and Google
# Chrome (CI's machine has it).
# Everything is made in a directory of its own, on free ports of 127.0.0.1, and gone at the end.
set -euo pipefail
torngatd=$(realpath "${1:?TORNGATD}") torngat=$(realpath "${2:?TORNGAT}") provider=$(realpath "${3:?PROVIDER}")
cd "$(dirname "$0")/.."
[ -f web/dist/sites.json ] || { echo "sign-in-check: build the pages first (web/: pnpm run build)" >&2; exit 1; }
# The one that binds a session to its browser, which none of Playwright's own does. It changes by itself, so the
# output says which one it was.
chrome=$(google-chrome --version 2>/dev/null) || { echo "sign-in-check: Google Chrome is not installed (google-chrome)" >&2; exit 1; }
echo "sign-in-check: with $chrome"
tmp=$(mktemp -d)
pids=()
end() {
  local rc=$?
  trap - EXIT
  touch "$tmp/over"
  # The programs and what starts them again.
  [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
  wait || true
  [ $rc = 0 ] || tail -n 15 "$tmp"/log/* >&2
  rm -rf "$tmp"
  exit $rc
}
trap end EXIT
mkdir "$tmp/log"
read -r control api api_tls browsers operators operators_tls join pages sibling < <(python3 -I -c '
import socket
held = [socket.create_server(("127.0.0.1", 0)) for _ in range(9)]
print(*(s.getsockname()[1] for s in held))')
at=127.0.0.1

# Runs a program, and again when it ends, as its unit would: it ends while another that it needs is not there.
keep() { # NAME ARGS...
  local name=$1
  shift
  (
    trap 'kill "$child" 2>/dev/null; wait; exit' TERM
    until [ -e "$tmp/over" ]; do
      "$torngatd" "$@" >>"$tmp/log/$name" 2>&1 &
      child=$!
      wait "$child" || true
      sleep 0.3
    done
  ) &
  pids+=($!)
}
until_done() { # WHAT COMMAND...
  local what=$1
  shift
  for _ in $(seq 300); do
    ! "$@" >"$tmp/said" 2>&1 || return 0
    sleep 0.2
  done
  cat "$tmp/said" >&2
  echo "sign-in-check: $what" >&2
  return 1
}

# The names of docs/admin/install.md and a certificate for each program, of an authority of this run's own.
sites=$tmp/sites
mkdir -p "$sites"/tls/{api,pages} "$tmp/sibling"
printf '%s\n' SIGN_IN=https://signin.example.com APPLICATION=https://console.example.com \
  API=https://api.example.com:8446 >"$sites/names"
certificate() { # DIR NAMES
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=check \
    -addext "subjectAltName=$2" -keyout "$1/key.pem" -out "$1/cert.pem" 2>/dev/null
  chmod 0640 "$1/key.pem"
  # How the browser is told to trust it: the hash of its key.
  key_hash <"$1/cert.pem"
}
key_hash() { openssl x509 -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64; }
trusted=$(certificate "$sites/tls/api" DNS:api.example.com)
trusted+=,$(certificate "$sites/tls/pages" DNS:signin.example.com,DNS:console.example.com)
# Another site of the same domain, which the test in Chrome serves.
trusted+=,$(certificate "$tmp/sibling" DNS:blog.example.com)

fingerprint=$("$torngat" admin-key new --key-file "$tmp/admin.pem" | grep -o 'torngatk1-sha256:[0-9a-f]*' | head -1)
data=$tmp/a seam=$tmp/a-controller.seam
"$torngatd" init --controller-child --name n1 --peer-address 192.0.2.10 --admin-key "$fingerprint" \
  --tpm optional --tpm-device none --allow-unsealed-root --data "$data" >"$tmp/log/init" 2>&1
# The provider, where the return address of docs/admin/identity-providers.md is registered, and no other.
mkdir "$tmp/provider"
"$provider" https://signin.example.com torngat-web https://signin.example.com/sso/acme/corp "$tmp/provider" \
  >"$tmp/log/provider" 2>&1 &
pids+=($!)
until_done "the identity provider does not start" test -s "$tmp/provider/address"
providers=$(cat "$tmp/provider/address")
trusted+=,$(openssl s_client -connect "$providers" -servername idp.test </dev/null 2>/dev/null | key_hash)

keep agent run --controller-external --control "$at:$control" --data "$data"
keep controller controller --control "$at:$control" --data "$data-controller" --socket "$tmp/a.run/agent.sock" --seam-dir "$seam"
keep serve serve --control "$at:$control" --join "$at:$join" --platform-api "$at:$operators" \
  --platform-api-tls "$at:$operators_tls" --data "$data-controller-serve" --seam-dir "$seam"
keep schedule schedule --seam-dir "$seam"
keep tenant tenant --api "$at:$api" --api-tls "$at:$api_tls" --api-browsers "$at:$browsers" --sites "$sites" \
  --seam-dir "$seam" --data "$data-controller-tenant" --providers-at "$providers"
keep web web --sites "$sites" --pages web/dist --listen "$at:$pages"

export TORNGAT_API=https://$at:$api TORNGAT_PLATFORM_API=https://$at:$operators TORNGAT_KEY_FILE=$tmp/admin.pem \
  TORNGAT_CA_FILE=$data/identity/ca.pem
until_done "the operators' API does not answer" "$torngat" org list
# What the operator does (docs/admin/organizations.md, "Its emergency account").
"$torngat" org create acme >/dev/null
"$torngat" org emergency-code acme --out "$tmp/acme-code" >/dev/null
until_done "the API is not open to browsers" python3 -I -c "import socket; socket.create_connection(('$at', $browsers), 1)"
until_done "the pages are not served" python3 -I -c "import socket; socket.create_connection(('$at', $pages), 1)"

mkdir "$tmp/home"
export TRUSTED=$trusted CODE_FILE=$tmp/acme-code RESULTS=$tmp/results TORNGAT=$torngat
# The network's address: the one of this machine alone takes administrators' keys and no session.
export COMMAND_HOME=$tmp/home COMMAND_API=https://$at:$api_tls
export WHERE="MAP signin.example.com:443 $at:$pages,MAP console.example.com:443 $at:$pages,MAP api.example.com:8446 $at:$browsers,MAP idp.test:443 $providers,MAP blog.example.com:443 $at:$sibling"
export SIBLING_PORT=$sibling SIBLING_FILES=$tmp/sibling
browse() { (cd web && corepack pnpm exec playwright test --config real/playwright.config.ts "$1"); }
browse real/sign-in.spec.ts
# The emergency account goes on in the command that it let in: the provider (docs/admin/identity-providers.md, "For
# the web interface"), and the first administrator.
as_emergency() { HOME=$COMMAND_HOME TORNGAT_API=$COMMAND_API "$torngat" --session acme-emergency "$@"; }
as_emergency provider create acme/corp --issuer https://idp.test --client-id torngat --web-client-id torngat-web \
  --provider-ca "$tmp/provider/ca.pem" >/dev/null
as_emergency access grant admin user:corp/ann --org acme >/dev/null
as_emergency whoami >"$tmp/who" 2>&1
grep -q '^as the emergency account of acme, until ' "$tmp/who" || { cat "$tmp/who" >&2; echo "sign-in-check: the command does not say who it is" >&2; exit 1; }
browse real/sso.spec.ts
# The same with a client that has a secret ("The secret of a web client"): the platform asks for the token.
as_emergency provider update acme/corp --client-id torngat --client-id torngat-web \
  --client-id torngat-web-with-secret --web-client-id torngat-web-with-secret >/dev/null
as_emergency provider web-secret set acme/corp --secret-file "$tmp/provider/secret" >/dev/null
sleep 2 # The customers' program keeps the list of providers for a second.
WITH_SECRET=1 browse real/sso.spec.ts
# The session of a person in Chrome, which binds it to a key.
(cd web && corepack pnpm exec playwright test --config real/chrome/playwright.config.ts)
as_emergency logout >/dev/null
# What the operator sees then.
"$torngat" org emergency acme >"$tmp/account"
grep -q '"state": "open"' "$tmp/account" || { cat "$tmp/account" >&2; echo "sign-in-check: the account does not open" >&2; exit 1; }
for name in 'safe in the office' 'at home'; do
  grep -qF "$name" "$tmp/account" || { cat "$tmp/account" >&2; echo "sign-in-check: the account has no passkey '$name'" >&2; exit 1; }
done
as_emergency logout >/dev/null
# What the operator sees then.
"$torngat" org emergency-status acme >"$tmp/status"
grep -q '"state": "open"' "$tmp/status" || { cat "$tmp/status" >&2; echo "sign-in-check: the account does not open" >&2; exit 1; }
echo "sign-in-check: ok"
