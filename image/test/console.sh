# Checks on a guest's console log, for every test that boots the image (sourced by lib.sh and api.sh).
#
# systemd breaks an ordering cycle by dropping a job from the boot, which a test may not notice: no
# test passes with "ordering cycle" on a console.
no_ordering_cycle() { # SERIAL-LOG
  ! grep -aqi 'ordering cycle' "$1" 2>/dev/null || {
    echo "FAIL: an ordering cycle on the console: $1" >&2
    return 1
  }
}
