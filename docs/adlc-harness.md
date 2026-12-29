# ADLC harness for torngat — research and proposal (Nov 2026)

Sources: ADLC Manifesto v1.5 (Sept 2026), Anthropic's Claude Code security
review docs and action, GitHub changelog (Oct–Nov 2026), Endor Labs / OX
Security ADLC write-ups, community ADLC repos. Links at the end.

## 1. What the ADLC Manifesto asks for (v1.5)

- **Stage 0 — Requirements Quality Gate.** No implementation before a human
  approves the next increment: scope, measurable outcome, risks.
- **Implement → Review → Test → Deploy → Operate → Improve**, with humans at
  requirements approval, quality review, release authorization.
- **Agents may write tests but never approve their own work or weaken
  acceptance criteria.** Bug fixes show a test failing before, passing after.
- **Every behavior-changing input is versioned and owned**: code *and*
  prompts, skills, `CLAUDE.md`, MCP config, model config.
- **Autonomy on evidence**: permissions, budgets, stop controls enforced at
  runtime (not just in prompts); denied actions blocked, not only logged.
- **Security**: least privilege, short-lived credentials out of prompts,
  untrusted content (PR text, tool output) can't override the contract.
- **Feedback loop**: incidents and review misses become regression cases;
  evidence can *reduce* autonomy.

## 2. What Anthropic and GitHub provide now

| Need | Tool |
|------|------|
| Agent on PRs/issues (`@claude`, scheduled, custom prompts) | `anthropics/claude-code-action` |
| Security review on PRs | `anthropics/claude-code-security-review` action; `/security-review` locally |
| Local gates before push | `.claude/settings.json` permissions (prefix rules: they miss other spellings of a command) + Claude Code hooks (`push-guard.sh`, a best-effort guard on top) |
| Required human review per path | `CODEOWNERS` + branch rulesets |
| AI review depth by risk | Copilot code review "Adaptive" (public preview, Nov 17 2026) — optional second reviewer |
| Agent command limits | Claude Code permission allowlist; Copilot agent terminal-command controls (Nov 13 2026) |

**Key security caveat (Anthropic):** the security-review action is not
hardened against prompt injection — run it on trusted PRs only. Treat AI
findings as advisory and back them with deterministic checks.

## 3. Proposed harness for this repo

### Stage 0 — Spec gate
- `.github/ISSUE_TEMPLATE/change.yml`: problem, outcome, acceptance criteria,
  touched areas, expected risk level.
- Agents implement only from an issue labelled `spec:approved` (set by you).

### Implement (local agent)
- `CLAUDE.md`: architecture, commands, the PR risk-block rule, "never edit
  tests to make them pass", "crypto/keys changes require a failing test first".
- `.claude/settings.json`: allow `cargo build/test/clippy/fmt/deny`; deny
  network tools and writes outside the repo. Its `git push --force` / `git push -f`
  deny rules match the start of the command only, so they miss `-uf`,
  `--force-with-lease`, a `+refspec`, a push after `&&`, and pushes to main.
- `PreToolUse` hook on Bash (`push-guard.sh`): a best-effort push guard on top of the
  permission rules. It splits each line that mentions git, push or `gh` like a shell would.
  - Refused: force pushes, deletions, tag and mirror pushes; pushes to main or master or
    to a remote other than `origin`; pushes moved by config or environment (`GIT_SSH*`,
    `GIT_DIR`, `pushurl`, …); a push on a line that also changes git state (checkout,
    config, reset, rebase, merge, pull, stash, …); any git argument with an expansion
    (`$`, a backtick) and git `--output` / `--no-index`; `gh pr create` with `--repo`,
    `--web`, `--attach`, a `--head` with an owner, or a body, template or recover file
    outside the repository, `/tmp` and `$TMPDIR`; lines over 8 KB that mention git, push
    or gh; and what it cannot parse. The owner makes those pushes.
  - Checked only partly: a write redirection onto the harness files, and only on lines
    the hook parses. Shell writes onto the harness are covered on every line by the
    shell-write guard below.
  - Not covered (known limits): a push whose words are built
    from variables or run through another program; other tools that push; code run by
    the allowed build and test commands (build scripts, tests). Hooks need `jq`.
  - Main is protected by the repository's branch rules, which apply to administrators
    too; this hook does not replace them. Recommended: a repository ruleset that also
    blocks force-push and deletion of other branches and of tags.
- `PreToolUse` hook on Bash (`shell-write-guard.sh`, 301 lines): a short guard that is
  easy to read, not a wall. It matches text; it does not parse the shell.
  - What it stops: plain mistakes and the plain forms of a few writes (below). What it does
    not stop: a determined agent. Variables, `eval`, `bash -c '…'`, `python -c`, scripts and
    programs (build scripts, tests), code inside `$(…)` and backticks, quoting tricks, globs,
    symlinks, git aliases and `gh alias` are out of scope. The wall is the repository's rules
    (below) and the owner's review. The Edit and Write tools ask about the same harness paths
    (`permissions.ask` in `.claude/settings.json`): when the guard refuses a harmless line,
    write the file with those tools.
  - How it reads a line: heredoc bodies (from a `<<WORD`, `<<-WORD` or `<<'WORD'` line to the
    `WORD` line) are blanked: they are text, so a script written to `/tmp` through
    `cat > /tmp/x.sh <<'EOF'` is not judged. Only a `<<` outside quotes and before a `#`
    comment starts one, as in bash. The command is cut into parts at `;`, `&`, `|`, `(`, `)`,
    backticks and newlines, except inside `'…'` or `"…"` on one line, where those and `>` are
    text (`awk '$3 > 1 || x'`, `grep "^>>"`, `ssh host "cmd > ~/lab/x"`). A part's command is
    its first word, or, after `sudo`, `env`, `timeout`, `nice`,
    `nohup`, `xargs`, `flock`, `stdbuf`, `setsid`, `command`, `exec`, `time`, assignments or
    `if`/`then`/`do`/…, the first command word it knows. Harness paths: `.claude` and `.github`
    as a path part and `CLAUDE.md` at any depth, `SECURITY-NOTES.md`, `scripts/test-*`. A
    worktree prefix `.claude/worktrees/<name>` counts as `.` (a worktree is judged like the
    repository; removing a worktree is allowed), and `~/.claude` is not a harness path. The
    agent comes from `agent_type` in the hook input (Claude Code sets it inside a subagent);
    without it the call is the main session's.
  - The rules (the letters are those of the hook's header and of
    `scripts/test-shell-write-guard.sh`):
    - H1, everyone: a redirection (`>`, `>>`, `>|`, `>&`, `&>`) onto a harness path.
    - H2, everyone: `tee`, `rm`, `rmdir`, `touch`, `truncate`, `chmod`, `chown`, `mv`,
      `sed -i`, `perl -i` with a harness path among their words; `cp`, `install`, `ln`, `rsync`,
      `scp` onto one (the last word or `-t`); `dd of=` onto one. `mkdir` is not a write.
    - H3, everyone: git `checkout`, `restore`, `rm`, `mv`, `apply`, `clean`, `reset`, `switch`,
      `stash`, `am`, `cherry-pick`, `merge`, `rebase`, `revert`, `pull` with a harness path
      among their words; git `-o`/`--output`/`--output-directory` onto one.
    - H4, everyone: a git work tree (`--work-tree`, `GIT_WORK_TREE=`) not under `/tmp` or
      given by a variable; `core.worktree` set in any way the line shows; `git checkout-index`
      without `--prefix=/tmp/…`.
    - L1, everyone: gh adding a label (`--add-label`, `--label`, `-l`, `-lX`, `-l=X`, `-dl`, or
      the word `labels`, as in `gh api …/labels`) with `risk-high-approved` or `tests-change-approved` on the line in
      any case, or with a label value holding `$` or a backtick: only the owner adds them.
      Removing a label is allowed.
    - M1, everyone: `gh pr merge` (also after `-R o/r`), and `gh api` writing to
      `pulls/<n>/merge` or calling `mergePullRequest` or `enablePullRequestAutoMerge`: only the
      owner merges.
    - R1, the agents that change no file (`scout`, `reviewer`, `security-reviewer`, `runner`):
      a redirection or the target of the commands of H2, `mkdir`, `git -o/--output` that is not
      under `/tmp`. Under `/tmp` means a literal `/tmp/…` path, `/dev/null|stdout|stderr`,
      `$V/…` where the line sets `V=/tmp/…` or `V=$(mktemp …)` (not with `TMPDIR` or
      `mktemp -p` on the line), or a relative path when the line works in `/tmp` (the cwd, or
      each `cd` on the line goes to `/tmp/…`). Never with `..` or a variable right after a `/`
      (`/tmp/d/$i` may be `../home/x`; write `$S/log-$f.log`).
    - R2, the same agents: `patch` and `find -delete` outside `/tmp`, `xargs <write command>`;
      git outside a read-only list (`status`, `diff`, `log`, `show`, `grep` without `-O`,
      `branch`/`tag` listing, `worktree list`, `stash list|show`, `config` reads, `remote` reads,
      `fetch` without a local refspec or `--upload-pack`, `archive`, and the other read
      commands); `git -c` other than `color.*`, `core.quotepath`, `user.name`, `user.email`. In
      a copy under `/tmp` (the line works there, or `git -C /tmp/…`; no `--git-dir` or `GIT_DIR`)
      git is free but for `push`, `remote` changes, `config` writes and `worktree` other than
      `list`. Make such a copy with `cp -r <worktree> /tmp/…` or
      `git archive HEAD | tar -x -C /tmp/…`, not `git worktree add`.
    - R3, the same agents: gh other than `pr view|diff|list|checks`, `issue view|list`,
      `run view|list`, `repo view`, `attestation verify`, `release verify|verify-asset`,
      `version`, and `api` reading (no write method, no fields without `-X GET`); `cargo fmt`
      without `--check`; `cargo add|remove|update|fix|install|publish` and `--fix`.
  - Known false refusals (use the Edit and Write tools, or a file): a quoted text over several
    lines whose line looks like a write onto a harness path or, for a read-only agent, outside
    `/tmp` (`ssh host '…⏎… > ~/lab/x'`; a heredoc body is not affected); `sed -i` or `perl -i`
    whose script names a harness path;
    `CLAUDE.md`, `SECURITY-NOTES.md` or `.claude` anywhere, also outside the repository; a git
    work tree outside `/tmp` (`--work-tree=<repo>/crates/x`); `checkout-index` to a prefix
    outside `/tmp`; read-only agents writing through a variable the line does not set to
    `/tmp`.
  - Not covered, besides the out-of-scope forms above: relative paths after a `cd` into a
    harness directory (`cd .claude && rm hooks/x`), or with the cwd there; a redirection hidden
    by an odd quote earlier on the same line, or inside a heredoc body (`bash <<EOF` runs it);
    only the first heredoc of a line is blanked, a later one on the same line is judged; a `<<`
    inside a quote opened on an earlier line starts a blank-out bash does not do; a `jq`, `awk`,
    `sed`, `grep`, `tr` or `head` on `PATH` that is not the real tool but exits 0 or 1 (one that
    is missing, or fails, is a refusal; an exported function of that name is ignored); other
    commands and options that write a file
    (`awk`, `tar`, `curl -o`, `sort -o`, `split`); `rm -r` or `git checkout -- .` of a parent
    directory; labels and merges sent through a file or stdin (`gh api --input`) or with the
    approval name built from parts; a work tree or `TMPDIR` set outside the line;
    `core.worktree` through `GIT_CONFIG_*`, `GIT_CONFIG_PARAMETERS` or `--config-env`; a
    percent-encoded merge path in `gh api`; from a copy under `/tmp`, git commands that write
    elsewhere by their operands (`git clone . <path>`, `git bundle create <path>`).
  - Bounds: input over 1 MB, or a command over 64 KB, is refused (longer text goes to a file
    with the Write tool). The hook does a fixed number of linear text passes (`grep`, `awk`,
    `tr`) and one loop over the parts that name a command it knows, so it ends well inside its
    10 s timeout (a timeout lets the call through): the slowest 64 KB line measured
    (15,000 `git` parts) takes about 3 s. Any exit other than 0 or 2 is turned into a refusal, and so is a missing
    `jq`, `awk`, `sed`, `grep`, `tr` or `head`, or one of them failing.
  - Why a hook and not a smaller tool list: the four read-only agents need Bash (`git diff`,
    `gh`, and `cargo` for the runner), and a tool list cannot limit Bash to read-only
    commands. They have no Edit or Write tool. `implementer` and `senior` have no
    `tools` list on purpose: a list is an allowlist, background subagents lose most built-in
    tools anyway, and the hand-back tool is not documented as kept under a list, so a list
    could break the report. Tightening them by a list is not safe today (open item; no
    `disallowedTools` is set either). `architect` has Write by design and is not covered by
    the read-only rules. It has no web access; web research goes to `researcher` (owner,
    2026-12-19), which has `WebSearch` and `WebFetch` and nothing else: no Read, Bash or Write,
    so a page that tries to steer it cannot make it read a file, run a command or reach the
    repository. It can still send what its brief holds to a URL, or return false or steering
    text, which the architect and the orchestrator read as data. The architect lists the facts it wants checked, as general questions with nothing from the
    repository; the orchestrator runs `researcher` on them and sends the answers back. No
    setting or hook checks a web call: what goes into a search or a URL is held by the
    researcher's file and by its brief carrying no project detail; the orchestrator reads the
    architect's questions before passing them on. Not yet seen in a run: that its report
    comes back under a tools list of web tools only, and that no MCP tool reaches it (checked
    at its first run).
- Hooks: `PostToolUse` → `cargo fmt`; `Stop` → `cargo clippy -D warnings`
  and `cargo test` on touched crates (agent can't finish while red).

### Review (PR gates — required checks)
1. Existing `ci.yml`: shell tests, fmt, clippy, tests, `cargo deny` (deterministic, blocking; see "CI jobs" below).
2. Add deterministic security: `cargo audit`, `gitleaks` (secrets),
   CodeQL or `semgrep` for Rust, `zizmor` for workflow files.
3. **Risk review workflow** (claude-code-action): scores the diff with the
   5-factor rubric, writes/updates the risk block, applies `risk:low|medium|high`.
   A required status check (`risk-gate`) fails on a High change until the owner adds
   `risk-high-approved`.
4. **Security review** (claude-code-security-review) on PRs touching
   `crates/**/keys*`, recovery, backup/restore, `api/`, `image/`. Advisory comments; the
   exception is the `tests-weakened` label it sets, which fails `test-integrity`.
5. `CODEOWNERS`: you own keys/crypto, `.github/`, `.claude/`, `CLAUDE.md`
   (harness changes are behavior changes — manifesto requirement).
6. Ruleset on `main`: PR required, required checks above, 1 approval,
   stale-approval dismissal on push, no bypass for bots.

### Workflow hardening
- Pin every action by full commit SHA (Dependabot keeps them fresh).
- `permissions:` minimal per job; `pull_request` (not `pull_request_target`)
  for AI jobs; skip AI jobs on forks / first-time contributors.
- `ANTHROPIC_API_KEY` in an environment secret limited to `main`-based
  workflows, or OIDC to a cloud provider instead of a long-lived key.
- Agent commits via a GitHub App token so CI actually runs on them.

### Test / Deploy
- Protected acceptance tests: changes under `tests/` or to CI rules need
  CODEOWNER review (agents can't weaken acceptance conditions).
- Release notes + change inventory (code, `CLAUDE.md`, skills, workflows)
  generated per release; you authorize the tag.

### Feedback loop (Operate / Improve)
- Label `escaped-defect` on any bug that passed review → scheduled agent
  (weekly) turns each into a regression test PR and a rubric/prompt update
  PR for `CLAUDE.md` or the review prompts.
- Track per month: risk-level distribution, AI findings accepted vs
  dismissed, escaped defects, reverts. If a reviewer's precision drops,
  narrow its scope; if escapes rise, raise required human review.
- Version the review prompts in `.github/prompts/` so changes are reviewed
  like code.

## 4. Rollout order
1. `CLAUDE.md`, `.claude/settings.json`, hooks, PR template with risk block.
2. `CODEOWNERS` + ruleset + SHA pinning + deterministic security checks.
3. Risk-review and security-review workflows (advisory for two weeks, then required).
4. Issue spec gate + feedback-loop scheduled agent.

## Sources
- [ADLC Manifesto](https://adlcmanifesto.org/) · [Enterprise adoption guide](https://adlcmanifesto.org/enterprise-adoption/)
- [Automated security reviews in Claude Code](https://support.claude.com/en/articles/11932705-automated-security-reviews-in-claude-code)
- [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review)
- [Claude Code GitHub Actions: setup and security](https://www.agensi.io/learn/claude-code-github-actions)
- [Endor Labs — Secure ADLC](https://www.endorlabs.com/learn/the-secure-agentic-development-lifecycle-adlc-explained)
- [OX Security — What is ADLC](https://www.ox.security/academy/governance-compliance/what-is-the-agentic-development-lifecycle-adlc/)
- [raunakkathuria/adlc (two human gates)](https://github.com/raunakkathuria/adlc)
- [GitHub Copilot weekly releases — Nov 2](https://github.blog/changelog/2026-11-06-github-copilot-weekly-releases-november-2/)
- [Copilot adaptive review depth](https://superpowerdaily.com/posts/github-lets-copilot-choose-how-deeply-to-review-each-code-change)

## 5. What is in the repo now

| Piece | File |
|------|------|
| Agent rules, project invariants, risk rubric | `CLAUDE.md` |
| Permissions; fmt, test-guard and stop hooks | `.claude/settings.json`, `.claude/hooks/` |
| Model routing: subagents with a fixed lower model (and `architect`, on the highest model, for design only, writing no code), and the hook that refuses one on the session's model | `.claude/agents/`, `.claude/hooks/agent-model.sh` |
| Push guard (best effort; main's protection is the branch rules' job): refuses force, delete, tag and mirror pushes, pushes to main, master or a remote other than `origin`, git `--output` and expanded git arguments, risky `gh pr create` options, and what it cannot parse (`git push` and `gh pr create` run without a prompt); known limits listed in section 3 | `.claude/hooks/push-guard.sh`, tested by `scripts/test-push-guard.sh` (local and CI) |
| Simplify gate: an `implementer` or `senior` report without a `Simplify:` section is sent back to the agent once (it checks that the section exists, not that the pass was done well; the orchestrator still reads it) | `.claude/hooks/simplify-gate.sh` (`SubagentStop`), tested by `scripts/test-simplify-gate.sh` (local and CI) |
| Shell-write guard (a signal, not a wall): refuses the usual shell writes onto harness paths, adding an approval label and merging for everyone, and file writes outside `/tmp` and write-capable git or gh commands for the read-only agents; inline code is not looked into; known limits listed in section 3 | `.claude/hooks/shell-write-guard.sh`, tested by `scripts/test-shell-write-guard.sh` (local and CI) |
| Test-weakening check (local and CI): fewer tests or asserts, a test name present at the base and absent after it in the code `cargo test --all-features` compiles on the CI runner (x86_64 Linux, gnu) of each crate whose `.rs` files or `Cargo.toml` the diff touches: the module tree from the crate's root files through every `mod x;` whose cfg is on, and the touched files that tree does not reach (a removed or renamed test, even when another is added; a test moved to another file, new or not, or in a renamed file, is the same name; a test under a cfg that is off, such as `windows`, `target_arch = "aarch64"`, `panic = "abort"` or a feature its crate does not declare, on its item, module, file or `mod x;`, or behind a removed `mod x;`, is gone; an attribute on several lines or on the fn's line is read; comments, nested and over several lines, are cut out, so a test wrapped in one is gone, and so is the text of string literals, raw and over several lines too, and of char literals, so nothing in a literal opens a comment; a file that ends inside a comment or a string, an escaped char literal that cannot be read, or a list git or awk could not make, fails the check), new `#[ignore]` or `cfg_attr(…, ignore)` (on one line or several) outside `crates/agent/tests`, new `cfg(any())`, `cfg(not(all()))` or `cfg(false)`, a new `feature = "…"` that the crate's `Cargo.toml` does not declare under `[features]` or as an optional dependency that no `dep:` names (also one the `Cargo.toml` no longer declares), a new mention of `unexpected_cfgs`, a new `test = false`, `harness = false` or `autotests = false` in a `Cargo.toml`, deleted test files, changed or deleted known-answer vectors and fixtures (`fixtures/`, `testdata/`, `vectors*/` such as `vectors-add-only/`, `vectors.rs`, long hex strings; any modified, deleted, renamed or type-changed fixture file needs the label; a removed vector line added back elsewhere, re-indented or not, is a move), changed default simulation seeds. In `web/` (`*.test.*`, `*.spec.*`): the title of a test, the name of a row in a table of cases or an item of an `.each([…])` list that is gone, fewer `expect(`, a new `skip`, `only`, `todo`, `fixme` or `fails`, a deleted test file, any change of the runners' test settings (`test` and `root` in `vite.config`, all of `vitest.config` and `playwright.config`), a test script of `web/package.json` or a code line of `scripts/web-check.sh` changed or removed; a change inside a case, a title that is not a string literal and a table cut at run time are not seen. In `formulas/` (`*_test.go` where Go looks for them: not in `vendor/`, `testdata/` or a path with a part that starts with `_` or `.`): a `Test`, `Fuzz`, `Benchmark` or `Example` function that is gone, a new `Skip`, `Skipf`, `SkipNow`, `testing.Short`, `TestMain` or build constraint (by a line or by the file's name), a module inside, fewer failures reported (`Error`, `Fatal`, `Fail` and their forms), a code line of `scripts/formulas-check.sh` changed or removed; a case of a table that is gone, an early `return`, a loosened bound, an `init` that ends the program, a `SkipNow` through a variable and a line added to that script which undoes another are not seen. CI runs `main`'s copy of the script, so neither a PR nor one below it can weaken the checker that checks it (a change to the script counts from the next PR on). Skipped only while `tests-change-approved` is on the PR and the owner added it last. The job also fails while `tests-weakened` is on the PR, under the same approval. The security review decides the label again at each run: it adds it when it finds a test removed or loosened and removes it when it finds none; each `labeled` or `unlabeled` event starts a new run. Known limit (owner's decision Q482: no guard): anyone with write access can remove the label by hand, local agents too (they use the owner's `gh` credentials); the next review run adds it again while the weakened test is still there, and `scripts/test-integrity.sh` runs regardless. The label is also not set when the review fails, is cancelled, hits `--max-turns` or the quota, or is skipped (fork PRs); on each push until the review finishes, while `test-integrity` can be green; and after a manual removal until the next push (the review does not run on `unlabeled`) | `scripts/test-integrity.sh`, `.github/workflows/test-integrity.yml`, tested by `scripts/test-gate-workflows.sh` (local and CI); the by-name check by `scripts/test-integrity-test.sh` (local and CI) |
| Risk gate: fails while no `risk:*` label is set (unless the owner approved), and while the change is High (label `risk:high`, or a diff that touches `crates/keys`, `crates/pki`, `crates/attest`, `crates/proto`, `crates/oidc`, `crates/iam`, `crates/fetch`, `crates/accounts`, `crates/formula-client`, `formulas/`, `api/`, `proto/`, `.github/`, `.claude/`, `.config/`, `CLAUDE.md` or `docs/SECURITY-NOTES.md`; renames count by both paths, names with non-ASCII bytes as they are) until `risk-high-approved` is on the PR and the owner added it last. Labels and label events are read live, so a re-run after a label change sees it. In a stack this check and the one above look at the PR's own changes ("Which PRs of a stack need the label") | `.github/workflows/test-integrity.yml`, `.github/pr-base.sh`, tested by `scripts/test-gate-workflows.sh` (local and CI) |
| Approvals reset: a push to a PR, or a change of its base, removes `risk-high-approved` and `tests-change-approved`; a changed title or description does not (the one job with a write permission, `pull-requests: write`; it runs no code from the PR; on a fork PR its token is read-only, it fails and the labels stay). A changed base also adds `tests-weakened`, until the security review has read the new diff. It runs on the first attempt only, so a re-run keeps an approval given after that. The gates run after it and count no approval when it failed or was cancelled. They do not rely on it: a label counts only when the owner added it later than the last push to the PR's branch and the last change of its base or its stack, by the times that GitHub records, so on a fork PR a re-open, a label event or an edited title does not bring an old approval back, and the owner removes the label and adds it again. What cannot be read (the fork is gone, or its activity is closed to the job's token) means not approved | `.github/workflows/test-integrity.yml` (`approvals-reset`) |
| AI risk review and security review (same-repo PRs), with `--permission-mode dontAsk` so `--allowedTools` is the limit; the risk job may add or remove only `risk:low`, `risk:medium` and `risk:high` (exact rules), never an approval label, and fails when the PR does not end with exactly one of the three; the security job may only add or remove `tests-weakened` (exact rules). Both may comment with `--body` and only on their own PR number; the token's scope limits the repository. Neither job has an allow rule for `git` (its read-only forms need none), and both deny the options that write a file or run a program (deny rules match the command as written, not a quoted, split or shortened spelling, which git accepts for some options; such a command has no allow rule and so depends on the read-only check). To check on one real run after merge: the review's add or removal of `tests-weakened` starts a new `test-integrity` run (it is made with the Claude app's token, not `github.token`, which starts no workflow); the label exists in the repository; the exact rules match the commands the review runs under `dontAsk` | `.github/workflows/claude-review.yml`, prompt in `.github/prompts/security-review.md` (adapted from anthropics/claude-code-security-review, MIT; read from `main`; in a stack it reviews the PR's own changes, as the gates do) |
| `@claude` for collaborators (read-only tools, and one `gh pr comment` for the number of the issue or PR it was called on), with `--permission-mode dontAsk` and the action's file edits, git add/commit/push/rm wrappers and commit tools disallowed | `.github/workflows/claude.yml` |
| Weekly mutation testing (keys, pki, attest, iam) | `.github/workflows/mutants.yml` |
| The formula program (on a change to `formulas/` or to the API's side of it, and weekly): its tests with the race detector, 100,000 formulas on two evaluators, short fuzzing, the same build twice, `vendor/` against the hashes of `go.sum`, licences, the scan against CEL's own reader, the real client and the API's limits against the real program, and `govulncheck`. Not a required check | `.github/workflows/formulas.yml`, `scripts/formulas-check.sh` (local, when Go is there, and CI), `scripts/formulas-licences.py` tested by `scripts/test-formulas-licences.sh` |
| The program of the web interface's pages under its unit, as root on the runner's systemd (on a change to it, its unit or its list of headers): the one port, no connection outward, no local socket, no other key. Not a required check | `.github/workflows/web-unit.yml`, `image/test/web-unit.sh` |
| The sign-in's pages with the real programs and a made-up security key (on a change to `web/` or to what answers it, and weekly): the emergency account's code, two passkeys, the sign-in and the sign-out; and in the Google Chrome of the machine, a session that its browser binds to a key. Not a required check | `.github/workflows/sign-in.yml`, `scripts/sign-in-check.sh` |
| Release workflow (version tags; dry run on pull requests that change it, `image/`, `scripts/release/` or `web/`): preflight checks, build, sign with the release keys after the owner's approval, draft release. No caches, every action pinned, the keys named only in the signing step of the `image` job, in the environment `release` (any code that runs in that job can reach them) | `.github/workflows/release.yml`, logic in `scripts/release/`, tested by `scripts/test-release-workflow.sh` (local and CI); how to cut a release and the `image` job's trust boundary: `docs/RELEASING.md` |
| OpenSSF Scorecard analysis (weekly, on pushes to main and on branch-protection changes); the Binary-Artifacts alerts for the signed `.efi` files in `crates/hostupdate/tests/vectors-add-only/` and `crates/boottrust/tests/fixtures/` are annotated as test data (an explanation shown beside the result; it does not change the score) | `.github/workflows/scorecard.yml`, `scorecard.yml` |
| Owner review on harness, crypto, tests, API | `.github/CODEOWNERS` |

CI jobs: `ci.yml` runs six jobs in parallel or in sequence, and `deny` beside them.
`scripts` (the shell test scripts and `cargo fmt --check`; no cache, no apt, no nextest), `lint`
(clippy twice and the doc tests) and `build-tests` run at once; `test` runs after `build-tests`.
`build-tests` has the setup and cache restore of `lint` and compiles the test programs once:
`cargo nextest archive --workspace --all-features --locked --archive-file nextest-archive.tar.zst`,
uploaded with `actions/upload-artifact` (pinned to a commit; one-day retention, no second
compression, `overwrite` so that a re-run of `build-tests` replaces it). `test` is a matrix over
`shard` 1, 2 and 3 with `fail-fast: false`. A shard checks out the code (the tests read source files
and scripts), installs `libtss2-dev` and `swtpm` and nextest, downloads the archive and runs
`cargo-nextest nextest run --archive-file nextest-archive.tar.zst --extract-to . --extract-overwrite
--workspace-remap . --config-file .config/nextest.toml --partition hash:<shard>/3`. It has no cache,
no mtimes step and no Rust toolchain: no test runs `cargo` or `rustc`, and `cargo-nextest nextest
run` (the binary `cargo nextest` calls) needs neither. `--workspace-remap .` sets `CARGO_MANIFEST_DIR`
and the working directory to the shard's checkout, and `--config-file` names the repository's
`nextest.toml` (the swtpm test group, the slow timeout) explicitly; the archive carries the binaries,
not the config. nextest extracts an archive to a temporary directory by default, which would leave a
path compiled into a test program pointing at nothing: `env!("CARGO_BIN_EXE_torngatd")`, the daemon
the torngatd tests start, is `<checkout>/target/debug/torngatd` of the `build-tests` job.
`--extract-to .` puts the archive's `target/` at the shard's `./target` instead, and the runner's
path of the checkout is the same in every job, so that compiled-in path, and
`env!("CARGO_MANIFEST_DIR")`, is also the shard's own (`--extract-overwrite`: the checkout is not
empty, and `swtpm.sh` keeps its state under `target/`). A test's partition
depends on its name only, so every test runs in exactly one shard, with no filter, and one shard is
run locally with the same flag (`cargo nextest run --workspace --all-features --locked --partition
hash:<shard>/3`, which builds first). A re-run of a failed partition compiles nothing: the artifact
belongs to the workflow run, and a re-run of failed jobs keeps the run id (only `run_attempt`
changes), which is where `actions/download-artifact` looks by default, so the shard downloads the
archive an earlier attempt of `build-tests` uploaded; this is read from the actions' documentation
(the default scope is "the current workflow run") and not stated there for re-runs, so the first
re-run confirms it, and the archive expires after a day (after that, re-run all jobs).
Size against time: the archive is downloaded once per shard, so build-once gains only while that is
shorter than the compile it replaces. The first run with full debug info (run 50506404958) made a 5.0
GB archive: 32 s to upload, 3.5 to 5.3 minutes to download per shard (about 17 MB/s), against 4.6
minutes for `build-tests` and 5 to 6 minutes of tests per shard, so a shard's re-run downloaded for
about as long as it used to compile. CI therefore builds with debug info cut to line tables
(`CARGO_PROFILE_DEV_DEBUG: line-tables-only` in the workflow's `env`, for every job; the test
profile inherits it): a backtrace keeps file and line, and a panic's message has them anyway. On
torngatd and torngat-cli locally, the archive went from 670.6 MB to 250.4 MB (3.24 GB to 1.26 GB
unpacked), 63 % less; the expected archive of the workspace is about 1.9 GB, about 2 minutes to
download per shard. `strip` would remove the line tables from the binaries too, and
`split-debuginfo = "unpacked"` leaves the debug info in `.dwo` files the archive does not carry while
`target/` and the cache keep their size; neither was taken. `scripts/ci-local.sh` keeps cargo's
default (full debug info): the setting changes no test's result, and a local `target/` keeps what a
debugger needs. `lint`, `build-tests` and `save` share one prefix, from the checkout to
`scripts/ci-mtimes.sh restore`, written out in each job (YAML anchors are not used: not confirmed for
Actions); `scripts/test-ci-workflow.sh` compares the three copies. `save` is described under "CI
build cache".
`check` is the required check, with the name the ruleset has always had: it runs with `if:
always()`, takes the results of `scripts`, `lint`, `build-tests` and `test` through `env`, and fails unless there
is at least one and every one is `success`; a failed, cancelled or skipped job fails it (a skipped
required job would otherwise count as passed). `deny` is not part of `check`. A new push to a pull
request cancels that pull request's older run (`concurrency`: the group is the pull request number,
else the run id, and only a pull request run is cancelled), so a run on `main` or the weekly run is
never cancelled. `scripts/ci-local.sh` runs the same commands one after the other, with no
partition, and `scripts/test-ci-workflow.sh` checks that each command of `ci-local.sh` is run once
by `scripts`, `lint`, `build-tests` or `test`. `scripts/test-no-schemas.sh` is in `lint`, not in `scripts`: it
asks cargo about crates that must be on the machine. The tests that this script and the partitions' arithmetic cannot
show are read once from a real run: the three `Summary` lines add up to the number of tests in
`cargo nextest list`. `docs/SECURITY-NOTES.md`, "Required check", holds the rules.

CI build cache: the jobs `lint`, `build-tests` and `save` of `ci.yml` keep the cargo registry index and downloaded crates,
the cargo git checkouts and `target/` in a cache (`actions/cache/restore` and `actions/cache/save`,
GitHub's own, both pinned to one commit SHA). Every run restores, except the weekly one; only a run
on `main` saves. A pull request reads the cache and writes none, so nothing a pull request built is
read by another run. Only the job `save` writes the cache and the manifest: it `needs` `scripts`,
`lint`, `build-tests` and `test`, so it runs only when all of them succeeded, and then restores the same entry,
builds everything again (clippy twice, the test programs with `--no-run`: `build-tests` leaves nothing in the cache for `save` to keep, since only `save` writes it), prints the sizes, runs
`ci-mtimes.sh save` and saves, in that order. The save step is its last step and has no `always()`:
a run in which any job failed saves nothing. A failed `save` on main turns the run red but not `check`, which does not need it. The entry appears a few minutes after `check` is green,
and a pull request run in between restores the one before it, which the mtimes handle. The key is `v2-<runner OS>-<architecture>-<hash of the system
package versions>-<hash of the toolchain>-<hash of every Cargo.lock>-<commit>`; the lock hash is
taken in an early step, before `target/` is restored, and used by the restore and the save alike.
The system packages are the ones the build compiles or links with (`libtss2-dev`, the compiler
packages `gcc-N`, `g++-N`, `libstdc++-N-dev` and `libgcc-N-dev` that the `gcc` and `g++`
metapackages point to, `libc6-dev`, `binutils`, `cmake`, `make`, `pkg-config`: the `-sys` crates of
`Cargo.lock` are `tss-esapi-sys` and `aws-lc-sys`); their versions are read after they are
installed. The same hash also takes every `CARGO_PROFILE_*` variable of the job's environment (today
only the workflow's `CARGO_PROFILE_DEV_DEBUG`, under "CI jobs"), so a change of the build settings
starts from a new entry instead of adding objects next to those of the old setting. The toolchain hash is the `cachekey` output of `dtolnay/rust-toolchain`, so the key
follows the `toolchain:` input. The runner image's own version is not in the key and the runner is
named (`ubuntu-26.04`), so the move to another Ubuntu is a pull request that changes the label. This
is narrower than keying on the image: a system library outside the list can change under cached
objects, which shows as a link error, and the weekly cold run (below) bounds it. The commit is in
the key so that every run on `main` saves its own entry; a restore takes the newest entry by prefix.
A pull request falls back to the newest entry of any lock file; `main` only to an entry of its own
lock file, so it builds cold once after a lock change and saves a clean entry instead of one grown
on an older one. On Mondays a scheduled run builds `main` without restoring anything (every job builds cold, then
`save` builds cold again) and saves under a name of its own (`cold-<run id>` in place of the commit), so its entry is new and the newest by
prefix, and the next restore starts from it. A failure the cache was hiding, and any growth, show
within a week. If the weekly run fails it saves nothing, and later runs keep restoring the older
entry until `main` is fixed: a red scheduled run on `main` must be acted on. The software TPM's test
state (`target/swtpm-*`) and incremental build data (switched off with `CARGO_INCREMENTAL=0`, and
excluded from the cache as well) are not cached. The step before the save prints the sizes of what
is cached. GitHub evicts the oldest entries when the repository's cache limit is exceeded.
Cargo decides from mtimes whether a workspace crate is compiled again, and a fresh checkout makes
every file new, so `target/` alone would keep only the third-party crates. `scripts/ci-mtimes.sh`
keeps a manifest in the cache (`target/ci-mtimes`): a format version, the time it was written, a
hash of the inputs below, each tracked file's mode, git blob id and mtime, and each directory's
mtime. Its `restore` step, right after the cache restore and before any cargo step, gives a file its
recorded mtime back only when its mode and blob id are the recorded ones, and a directory only when
nothing under it was added, removed or changed; every other tracked path is set to the current time,
which must be later than the manifest's (if not, it removes `target/`: a cold build, not a failure).
Cargo takes a symlink's mtime from its target, and attributes and the eol and filter settings change
the checked-out bytes of an unchanged blob: if any tracked symlink or `.gitattributes`,
`info/attributes`, or `core.autocrlf`, `core.eol` or `filter.*` differ from the manifest's hash of
them, every tracked path is new. Attributes or settings outside that list (a global or system
attributes file, `attr.tree`, `core.symlinks`, `lfs.*`) are not hashed; none is set in CI. Both
`save` and `restore` print the hash of each of the three parts (the symlink and attribute records,
`info/attributes`, the settings) and `git config --show-origin` of the settings in the list, so a
log shows which part moved; no other key is printed (the checkout's token is in
`http.*.extraheader`). The settings are hashed sorted by key (C locale), the order within a key kept (the last wins), so the order a runner image writes
`/etc/gitconfig` in is no change; the manifest format is unchanged. It never
follows a symlink and never reads a commit date: a file
changed by a commit dated before the cache is new all the same, and cargo compiles its crate and the
crates above it. A missing, damaged or other-version manifest changes nothing, and the workspace
crates build cold. Its `save` step runs only where the cache is saved, just before the save, so the
manifest's time is later than everything the cache holds. `scripts/test-ci-mtimes.sh` (local and CI)
tests it on scratch repositories: path by path, with cargo on a small workspace in both directions
(an unchanged crate is not compiled; any change is, a back-dated commit and a retargeted symlink
included), and against changed copies of the script. `docs/SECURITY-NOTES.md`, "CI build cache",
holds both rules (only `main` writes the cache; an object is reused only for the content it was
built from).
`scripts/test-ci-workflow.sh` (local and CI) checks these rules on `ci.yml` and on mutated copies of
it. No executable outside `target/` (not `~/.cargo/bin`) is cached: `cargo-nextest`, which runs the
tests, is installed on every run by `taiki-e/install-action` (pinned to a commit SHA, tool version
fixed, the download checked against the checksum in the action's manifest), and is not part of the
key. The `deny`, release, mutation-testing and review workflows have no cache. `release.yml` never
uses one, and `scripts/test-release-workflow.sh` fails if it contains `actions/cache` or a `cache:`
input. To invalidate the cache, change the `v2` in the key and the `restore-keys` to `v3`.

### Owner setup (GitHub settings, not in code)
1. Install the Claude GitHub App (`/install-github-app` in the Claude CLI) and add
   `CLAUDE_CODE_OAUTH_TOKEN` (`claude setup-token`; personal subscription). All three Claude jobs
   use it through `claude-code-action`. For a shared/org setup, switch to a Console API key or
   workload identity federation (Anthropic's recommendation).
2. Labels: `risk:low`, `risk:medium`, `risk:high`, `risk-high-approved`, `tests-change-approved`,
   `tests-weakened` (`gh pr edit --add-label` fails on a label the repository does not have).
3. Actions → General: "Require approval for all outside collaborators"; workflow token
   read-only by default.
4. Ruleset on `main` (the target; what is set today is in "What the settings enforce today"
   below): require PR, 1 approval, Code Owner review, dismiss stale approvals, required checks
   `check`, `deny`, `test-integrity`, `risk-gate`, run from `main`'s copy of their workflow;
   block force-push and deletion. Keep
   `risk-review` / `security-review` advisory for two weeks before considering them required
   (except the `tests-weakened` label the security review sets, which `test-integrity` enforces).
5. Fork PRs: no secrets reach them. After reading the diff, comment `@claude review` to get an AI
   review; the PR text can still try prompt injection, so treat its output as advisory.
6. Releases ([GitHub settings for releases](RELEASING.md#github-settings-for-releases)):
   environment `release` (required reviewer the owner, self-review allowed, no administrator
   bypass, deployment tags `v*` only, secrets `RELEASE_SIGNING_KEY` and `RELEASE_PCR_KEY`); a tag
   ruleset on `refs/tags/v*` (owner only, no update or deletion); Actions → General "Require
   actions to be pinned to a full-length commit SHA"; immutable releases; "Require review from
   Code Owners" on `main` (item 4).

### What the settings enforce today
Settings of the repository itself, set by the owner; the files above are the other half.

| Setting | Today |
|---------|-------|
| Ruleset on `main` | Enforced: no deletion, no non-fast-forward (force) push, required signatures, a pull request with 0 approvals, required checks `risk-gate`, `test-integrity`, `check` and CodeQL |
| Strict status checks | Enforced (`strict_required_status_checks_policy`): the branch must be up to date with `main` before the merge, so the required checks ran on what is merged |
| Review thread resolution | Enforced (`required_review_thread_resolution`): every review conversation is resolved before the merge |
| Merge | Only the owner merges; no Claude session merges (`CLAUDE.md`; the shell-write guard refuses the merge forms it sees) |
| Code Owner review | Not required: `.github/CODEOWNERS` names the owner for the sensitive paths, but nothing makes the review a condition of the merge |
| `deny` as a required check | Not yet |
| Actions pinned to a full commit SHA (the repository setting) | Not yet required by the setting; the workflows in the repository are pinned, and `scripts/test-release-workflow.sh` checks the release workflow |
| Tag ruleset on `v*` | Not yet (pending); until then any tag could be pushed, and `preflight` in the release workflow is what checks a release tag |
| Required checks run from `main`'s copy of their workflow | Intended, not set yet (pending, the owner's setting): a repository rule that runs the required checks (`test-integrity.yml`: `risk-gate`, `test-integrity`) from the workflow file on `main`, so a pull request cannot change the gate that checks it |
| Release environment `release` | See [GitHub settings for releases](RELEASING.md#github-settings-for-releases) |

Because a pull request needs no approval today, the merge conditions are the required checks
and the owner's own care: `risk-gate` fails a High change until the owner's
`risk-high-approved` is set. Until the rule above is set, a workflow file changed by the pull
request is that pull request's own copy; a change to `.github/` counts as High, so it needs the
owner's approval label.

### Which PRs of a stack need the label
- Only the PR whose own changes need it. The gates and the security review compare a PR with the branch of the PR below it, and the lowest one with `main` (#641; this replaces the owner's decision Q798 a, all against `main`). The first line of a gate's log says what the PR was judged against.
- No change is left out by that: GitHub merges a PR of a stack only with all PRs below it, and only when their required checks pass too. So each change is judged once, in the PR that brings it.
- `main` is compared with, and labels may then be asked for what is below, when the branch below is not that of an open PR of this repository, has commits that the PR lacks, or is not up to date with `main`; also when two open PRs have the same head commit. The log says which. The usual cure is to merge `main` into the lowest branch and each branch into the one above.
- A force push to a branch that another PR is on fails both gates of the PR that was force-pushed, also with the labels, until the PR above was pushed again (an empty commit will do) and the job was run again: the PR above may still bring a commit that was taken away below, and was judged as if the PR below answered for it.
- `.github/pr-base.sh` decides all this, and `main`'s copy of it runs.
- **Wait for the new results before merging** after a base was changed to `main`, or after a second PR to `main` was opened on the same commit. The old green results stand on the commit until the jobs of the new run have started, which can take minutes when runners are busy (`test-integrity` and `risk-gate` start only after `approvals-reset`). Nothing blocks a merge in that time.
- A changed base also starts both reviews again, as it is another diff. The security review is not a required check, so `approvals-reset` adds `tests-weakened`, and `test-integrity` fails until the review took it off or the owner approved. When that review failed or was over before the label came, the label stays: run the review again. If `approvals-reset` itself failed on a changed base, wait for the security review before merging: a re-run of the gates does not wait for it. The `risk:*` label is the old one until the risk review has ended.
- When only the lowest PR of a stack is merged, GitHub rebases those above. If it records that as force pushes, a PR in the middle can fail until the one above it is pushed again. That is safe, only a nuisance.
- A changed base starts the gates again and removes both approval labels, as a push does. A changed title or description starts them too, and removes none.
- The labels are given last, once the stack is linked and complete and each PR has its final commit and base: one given before its PR was put in a stack, or taken out of one, does not count. Then merge the stack once, from the top: after a merge of a lower PR alone, those above get another base or a push, and need their labels again.

### Not done yet
- "Fails before the fix" for bug PRs: most tests are inline (`#[cfg(test)]` in `src/`), so the
  new test can't be run against the old code mechanically. The rule stays a PR checklist item.
- Spec gate (issue template + `spec:approved`) and the weekly escaped-defect agent (rollout step 4).

## 6. Spec first and review rounds

Decided by the owner on 2026-12-07.

### Spec first for risky changes
A change needs a spec before any code when it touches one of these:
- a "Never" invariant in `CLAUDE.md`;
- keys or PKI;
- wiping or destroying data;
- crash recovery or a state machine;
- a `proto/` or `api/` contract;
- several crates.

The `architect` writes the spec. It holds:
1. The rule, in one sentence.
2. The edge cases, worked through this checklist: a crash at each step, power loss, restart,
   restore from an old backup, a previous-version peer (n and n-1), a wrong or hostile
   device, peer or controller.
3. One test per case.
4. The owner's decisions, each with its options.

The owner approves the decisions. The code starts after that, and the reviewers check the code
against the spec.

A spec can be overtaken. Before an implementation is briefed from it, the orchestrator lists the
PRs merged in the same area since the spec was written, and has the spec checked against them.
That check finds a conflict with a later decision before any code is written. A conflict goes
to the owner with options, like any other decision.

Not needed for test fixes, docs, or small bugs with a known cause outside those areas.

### Review rounds
- `reviewer` and `security-reviewer` run on every fix round.
- The `senior` second security review (required for a High PR) runs twice: on round 1, in
  parallel with the other reviewers, and on the version expected to be ready for the PR. It does
  not run after every round.
- Stop rule: a round that finds a design gap, not a code bug, stops the patching. The work goes
  back to the spec and the owner, with options.
- Nits and doc polish found late go to a follow-up issue, unless they concern data loss or
  secrets.
- A third fix round needs the owner's go first.

## 7. Friction and flaky tests
Friction is anything in how the work is done that costs time or blocks it: a tool, a hook or
agent rule, CI, or the PR process. Examples: a yanked dependency failing every PR, a guard
refusing a routine command, a stacked PR left behind its base.

- Each friction gets its own issue with the label `friction`, filed by the agent when it hits
  it, without asking the owner. The body says what happened, what it cost, and the fix (done,
  proposed, or none known). A proposed fix that changes the harness still needs the owner.
- The issue is closed when the fix is in place. When another issue already tracks the fix, the
  friction issue links to it instead of repeating it.
- Product bugs are not friction: they get their own issue or go on an existing one.
- Flaky tests are not filed one by one: each goes as a comment on #139, with the test, the
  failure and how often it passed alone.
- Waiting on a background job (#370): `until ! pgrep -f <name>; do sleep 5; done` never ends,
  because `pgrep -f` matches the command line of the shell running the loop, which contains the
  pattern. Agents wait on a PID (`while kill -0 <pid> 2>/dev/null; do sleep 5; done`) or on a
  file the job writes when it ends. The rule is in the `runner` and `implementer` agent files.
