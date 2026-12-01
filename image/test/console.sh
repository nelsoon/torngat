# Checks on a guest's console log, for every test that boots the image (sourced by lib.sh and api.sh).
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
