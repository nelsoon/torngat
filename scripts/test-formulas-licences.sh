#!/usr/bin/env bash
# Test for scripts/formulas-licences.py on a made-up tree. Usage: scripts/test-formulas-licences.sh
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fails=0
fresh() {
  rm -rf "$t/f"
  mkdir -p "$t/f/vendor/a.example/one" "$t/f/vendor/a.example/two"
  echo "licence one" >"$t/f/vendor/a.example/one/LICENSE"
  echo "licence two" >"$t/f/vendor/a.example/two/LICENSE"
  printf '# a.example/one v1.0.0\n## explicit; go 1.26\na.example/one/x\n# a.example/two v0.1.0\na.example/two\n' \
    >"$t/f/vendor/modules.txt"
  printf '[licenses]\nallow = ["MIT", "BSD-3-Clause"]\n' >"$t/deny.toml"
  {
    printf 'std.licences = ["BSD-3-Clause"]\n'
    for m in one two; do
      printf '["a.example/%s"]\nlicences = ["MIT"]\nsha256 = "%s"\n' "$m" "$(sha256sum <"$t/f/vendor/a.example/$m/LICENSE" | cut -d' ' -f1)"
    done
  } >"$t/f/licences.toml"
}
check() { # check EXPECT_RC LABEL OUTPUT_PATTERN
  local out rc=0
  out=$(python3 -I scripts/formulas-licences.py "$t/f" "$t/deny.toml" 2>&1) || rc=$?
  if [ "$rc" = "$1" ] && grep -qE -- "$3" <<<"$out"; then echo "ok    $2"
  else fails=$((fails + 1)); printf 'FAIL  %s (rc %s)\n%s\n' "$2" "$rc" "$out" >&2; fi
}
fresh; check 0 "every module is there with an allowed licence" '^$'
fresh; sed -i '/two/,$d' "$t/f/licences.toml"; check 1 "a module that is not listed" 'a\.example/two: vendored, and not in'
fresh; sed -i '/two/d' "$t/f/vendor/modules.txt"; check 1 "a module that is gone" 'a\.example/two: in licences\.toml, and not vendored'
fresh; sed -i 's/"MIT"\]$/"MIT", "GPL-3.0-only"]/' "$t/f/licences.toml"; check 1 "a licence that is not allowed" 'one: GPL-3\.0-only is not allowed'
fresh; sed -i 's/\["MIT"\]$/[]/' "$t/f/licences.toml"; check 1 "a module without a licence" 'one: has no licence'
fresh; echo more >>"$t/f/vendor/a.example/one/LICENSE"; check 1 "another licence file" 'one: its licence file is another one'
fresh; rm "$t/f/vendor/a.example/one/LICENSE"; check 1 "no licence file" 'one: its licence file is another one: none'
fresh; sed -i '/^std/d' "$t/f/licences.toml"; check 1 "Go's own library is not listed" "std: Go's own library"
fresh; : >"$t/f/vendor/modules.txt"; check 1 "no modules at all" 'names no module'
if ((fails)); then exit 1; fi
