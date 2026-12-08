# Checks on a guest's console log, for every test that boots the image (sourced by lib.sh and api.sh),
# and the administrator's key of the tests that use the API.

# Makes an administrator key (ECDSA P-256) and a self-signed certificate for it in FILE (certificate,
# then key, PEM; 0600), on this machine, as `torngat admin-key new` does; prints its fingerprint, for
# `torngatd init --admin-key`. curl presents it with --cert FILE.
admin_key() { # FILE
  (
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=test -days 30 \
      -keyout "$1.key" -out "$1.crt" 2>/dev/null
    cat "$1.crt" "$1.key" >"$1"
    rm -f "$1.crt" "$1.key"
  ) || return 1
  printf 'torngatk1-sha256:%s\n' \
    "$(openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)"
}
#
# systemd breaks an ordering cycle by dropping a job from the boot, which a test may not notice: no
# test passes with "ordering cycle" on a console. Call it only for a guest that was started: a log
# that is missing or cannot be read fails too (callers skip it before their first boot).
no_ordering_cycle() { # SERIAL-LOG
  local rc=0
  grep -aqi 'ordering cycle' "$1" || rc=$?
  case $rc in
    0) echo "FAIL: an ordering cycle on the console: $1" >&2 ;;
    1) return 0 ;;
    *) echo "FAIL: no console log to check for ordering cycles: $1" >&2 ;;
  esac
  return 1
}
