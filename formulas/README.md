# Formula program

`torngat-formulas` checks and runs the formulas in CEL that customers write (#561), for the API and
over a local socket (AGPL-3.0-or-later; `vendor/` has its own licences). docs/ARCHITECTURE.md says
where it stands, docs/SECURITY-NOTES.md what it must hold.

- `views/`: what the formula of a limit can read, made by a test of `api/`. Not edited by hand.
- `conditions/views/`: the same for the condition of a role binding or a deny rule, from
  `crates/formula-client/src/condition.rs`, whose test compares them.
- `internal/formula`: the allowed part of the language, its bounds, the check and the run.
- `internal/wire`: the program's side of the protocol of `crates/formula-client`.
- `internal/serve`: connections, turns and time.
- `cmd/torngat-formulas`: the program. With the word `conditions` after its socket it serves conditions,
  and otherwise limits, never both.
- `../image/sysext/tree/usr/lib/systemd/system/torngat-formulas.service` for limits and
  `torngat-formulas-conditions.service` for conditions: how it runs on a node.
  `../image/test/formulas-unit.sh` looks at it there.
- `internal/scancheck`: compares the API's scan of a formula with CEL's own reader. A check only.
- `licences.toml`: the licence of each module (`scripts/formulas-licences.py`).

## Work on it

Go is the version in `go.mod`. Nothing is fetched: every module is in `vendor/`.

    scripts/formulas-check.sh      # every check; CI runs it, with govulncheck

    cd formulas
    export GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=vendor CGO_ENABLED=0
    go test ./...
    go build -trimpath -buildvcs=false ./cmd/torngat-formulas

    TORNGAT_FORMULAS=100000 go test ./internal/formula -run TwoEvaluators -v   # more formulas
    TORNGAT_SEED=1 go test ./internal/formula -run TwoEvaluators -v            # the same again
    go test ./internal/formula -run '^$' -fuzz FuzzFormula -fuzztime 1m
    go test ./internal/formula -run '^$' -fuzz FuzzCondition -fuzztime 1m
    go test ./internal/serve -run '^$' -fuzz FuzzFrame -fuzztime 1m
    CGO_ENABLED=1 go test -race ./internal/serve                               # needs a C compiler

## Rules

- **The language** is the list in `internal/formula/language.go`. It is a contract: a part is only
  ever added, it is standard CEL, and it comes with vectors. cel-go's own extensions stay out. Limits
  and conditions have a list each (`ofLimits`, `ofConditions`), and nothing goes from one to the other
  by itself. A view with a field of the type `tags` has that of conditions, and its tags are used in
  the forms of `exact` alone.
- **What `condition/1` takes may only grow.** Conditions are stored with that name, and one that the
  program refuses later has no answer: its holder is not let in, and a deny rule with it stops everybody
  it is about. A narrower language is a view of its own, `condition/2`, and `/1` is still served.
- **Vectors** (`internal/formula/testdata/vectors/`, and `testdata/conditions/vectors/`) are only added, in a new file, and name no
  implementation. A case that the fuzzer finds becomes one.
- **Another version of cel-go** has a pull request of its own: `go.mod`, `vendor/`, `licences.toml`
  and the name in `internal/formula/formula.go`. It changes no vector and no number in `conformance-answered.json`. If
  one would change, the owner decides: stored formulas would mean something else.
  `scripts/formulas-check.sh` runs `internal/scancheck` too, which must find nothing: the API's scan
  counts well only as long as it reads a formula as this version's reader does.
- **The bounds stand alone.** The program does not repeat the API's scan, and takes more than it
  (`0x10`, `'\u00e9'`, texts in triple quotes). `crates/formula-client/examples/program.rs` names the
  vectors that the scan refuses first.
- **What cel-go does and the language does not say:** the smallest whole number `% -1` is an
  overflow; `[1, 2,]` is a list; an index past the end of a list fails as `other`, not `missing_key`.
- **A written time** is less than cel-go takes: `yyyy-mm-ddThh:mm:ss`, at most nine digits of a second,
  and `Z` or an offset, in capital letters; from year 1 to 9999, without a leap second. Another one is
  refused by the check, as `not_allowed`.
