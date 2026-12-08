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
- `PreToolUse` hook on Bash (`shell-write-guard.sh`): a best-effort guard against file
  writes made through the shell, with two rules.
  - How it reads a line: like the shell does, with quotes, backslashes, line continuations,
    comments, heredocs (their bodies are skipped, so a commit message or PR body is text)
    and command substitutions. Paths are made absolute from the call's cwd, a `cd` earlier
    on the line and `git -C`, and compared with the repository root (`$CLAUDE_PROJECT_DIR`).
  - Everyone: a shell write onto a harness path of the repository or of one of its worktrees
    (`.claude/`, `.github/`, `CLAUDE.md`, `docs/SECURITY-NOTES.md`, `scripts/test-*`) is
    refused: a redirection (`>`, `>>`, `>|`, `&>`, `>&`), `tee`, `sed -i`, `perl -i`, `cp`,
    `mv`, `rm`, `install`, `rsync`, `ln`, `dd of=`, `truncate`, `touch`, `chmod`, `sort -o`,
    `shuf -o`, `split`, `csplit`, `find -delete` or `-exec`, and
    `git checkout|restore|rm|mv|apply|…` with such a path after the subcommand. The same
    inside `$(…)`, backticks, `eval '…'`, `bash -c '…'` and `flock … -c '…'`, and after the
    wrappers `sudo`, `env`, `timeout`, `stdbuf`, `setsid`, `flock`, `nice`, `nohup`, `xargs`,
    `command`, `exec` (so `flock <lock> env … cargo …` is judged by its inner command).
    `gh pr merge` is refused: the owner merges. A worktree under `.claude/worktrees/<name>/` is
    judged like the repository; its root is not a harness path (`rm -rf` of a worktree and
    `git -C <worktree> rebase|reset|stash|…` are allowed). Paths outside the repository, such
    as `~/.claude/`, are not harness paths. The Edit and Write tools ask about the same paths
    (`permissions.ask` in `.claude/settings.json`); this is the same door for the shell.
  - The agents that change no file (`scout`, `reviewer`, `security-reviewer`, `runner`):
    every write form is refused whatever the path; so are the git subcommands outside a
    read-only list (`git branch|tag` only list, `git worktree list`, `git stash list|show`,
    `git config` only reads, `git fetch` without a local refspec or `--upload-pack`), `git -c`
    (a config value can run a command), `cargo fmt` without `--check`, `cargo add|update|fix`,
    `patch`, every `gh` command but `pr view|diff|list|checks`, `issue view|list` and `api`
    with GET, and an interpreter whose code is inline (`bash -c`, `python -c`, `perl -e`, …)
    or read from stdin (a heredoc, a pipe, `<`, `-`). Allowed targets: `/dev/null`,
    `/dev/stdout`, `/dev/stderr`, and literal paths under `/tmp/claude-<uid>/` (the session
    scratchpads), or under `/tmp` for the runner. The hook knows the agent from `agent_type`
    in its input, which Claude Code sets for a tool call made inside a subagent; without it
    the call is the main session's.
  - Why a hook and not a smaller tool list: these four agents need Bash (`git diff`,
    `gh`, and `cargo` for the runner), and a tool list cannot limit Bash to read-only
    commands. They have no Edit or Write tool. `implementer` and `senior` have no
    `tools` list on purpose: a list is an allowlist, background subagents lose most built-in
    tools anyway, and the hand-back tool is not documented as kept under a list, so a list
    could break the report. Tightening them by a list is not safe today (open item; no
    `disallowedTools` is set either). `architect` has Write by design and is not covered by
    the hook's second rule.
  - Not covered (known limits): a write hidden in a script or program that is run (build
    scripts, tests, `bash script.sh`, `python x.py`, `xargs sh` with a script); inline code
    of interpreters other than a shell in the main session; a heredoc fed to a shell in the
    main session; a `$(…)` inside an unquoted heredoc body; options of `awk`, `tar`, `curl`,
    `sed`'s `w` command and others that write a file; git aliases in the main session; paths
    built from globs, through symlinks, or from a variable other than `$HOME` and
    `$CLAUDE_PROJECT_DIR` (such a path is judged by its words); `rm -r` or `git checkout -- .`
    of a parent directory (`scripts`, the repository root). A guard that signals, not a
    wall: the repository's rules (below) are the wall.
  - Bounds, so the check stays well under a second and never reaches the hook's timeout
    (a timeout lets the call through): a command over 10 KB (bytes of the whole line,
    heredoc bodies included), more than 500 commands on a line, substitutions nested more
    than 16 deep, or shell code (`eval`, `bash -c`, `flock -c`) nested more than 4 deep is
    refused. Longer text goes to a file with the Write tool. Any other exit of the hook
    than 0 or 2 (a bug) is turned into a refusal.
- Hooks: `PostToolUse` → `cargo fmt`; `Stop` → `cargo clippy -D warnings`
  and `cargo test` on touched crates (agent can't finish while red).

### Review (PR gates — required checks)
1. Existing `ci.yml`: build, test, clippy, `cargo deny` (deterministic, blocking).
2. Add deterministic security: `cargo audit`, `gitleaks` (secrets),
   CodeQL or `semgrep` for Rust, `zizmor` for workflow files.
3. **Risk review workflow** (claude-code-action): scores the diff with the
   5-factor rubric, writes/updates the risk block, applies `risk:low|medium|high`.
   A required status check (`risk-gate`) fails on a High change until the owner adds
   `risk-high-approved`.
4. **Security review** (claude-code-security-review) on PRs touching
   `crates/**/keys*`, recovery, backup/restore, `api/`, `image/`. Advisory comments.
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
| Shell-write guard: refuses shell writes onto harness paths for everyone, `gh pr merge` for everyone, and any file write, write-capable git or gh command and stdin-fed or inline interpreter for the read-only agents; known limits listed in section 3 | `.claude/hooks/shell-write-guard.sh`, tested by `scripts/test-shell-write-guard.sh` (local and CI) |
| Test-weakening check (local and CI): fewer tests or asserts, new `#[ignore]` or `cfg_attr(…, ignore)` (on one line or several) outside `crates/agent/tests`, new `cfg(any())`, `cfg(not(all()))` or `cfg(false)`, deleted test files, changed or deleted known-answer vectors and fixtures (`fixtures/`, `testdata/`, `vectors*/` such as `vectors-add-only/`, `vectors.rs`, long hex strings; a fixture file may only grow by text lines added after its old last line, anything else, binary files included, needs the label), changed default simulation seeds. CI runs the base branch's copy of the script, so a PR cannot weaken the checker that checks it (a change to the script counts from the next PR on). Skipped only while `tests-change-approved` is on the PR and the owner added it last | `scripts/test-integrity.sh`, `.github/workflows/test-integrity.yml`, tested by `scripts/test-gate-workflows.sh` (local and CI) |
| Risk gate: fails while no `risk:*` label is set (unless the owner approved), and while the change is High (label `risk:high`, or a diff that touches `crates/keys`, `crates/pki`, `crates/attest`, `crates/proto`, `api/`, `proto/`, `.github/`, `.claude/`, `CLAUDE.md` or `docs/SECURITY-NOTES.md`; renames count by both paths, names with non-ASCII bytes as they are) until `risk-high-approved` is on the PR and the owner added it last. Labels and label events are read live, so a re-run after a label change sees it | `.github/workflows/test-integrity.yml`, tested by `scripts/test-gate-workflows.sh` (local and CI) |
| Approvals reset: a push to a PR removes `risk-high-approved` and `tests-change-approved` (the one job with a write permission, `pull-requests: write`; it runs no code from the PR; on a fork PR its token is read-only and the owner removes them by hand). The gates run after it | `.github/workflows/test-integrity.yml` (`approvals-reset`) |
| AI risk review and security review (same-repo PRs), with `--permission-mode dontAsk` so `--allowedTools` is the limit; the risk job may add or remove only `risk:low`, `risk:medium` and `risk:high` (exact rules), never an approval label | `.github/workflows/claude-review.yml`, prompt in `.github/prompts/security-review.md` (adapted from anthropics/claude-code-security-review, MIT; read from the base branch) |
| `@claude` for collaborators (read-only tools, and one `gh pr comment` for the number of the issue or PR it was called on), with `--permission-mode dontAsk` and the action's file edits, git add/commit/push/rm wrappers and commit tools disallowed | `.github/workflows/claude.yml` |
| Weekly mutation testing (keys, pki, attest) | `.github/workflows/mutants.yml` |
| Release workflow (version tags; dry run on pull requests that change it, `image/` or `scripts/release/`): preflight checks, build, sign with the release keys after the owner's approval, draft release. No caches, every action pinned, the keys named only in the signing step of the `image` job, in the environment `release` (any code that runs in that job can reach them) | `.github/workflows/release.yml`, logic in `scripts/release/`, tested by `scripts/test-release-workflow.sh` (local and CI); how to cut a release and the `image` job's trust boundary: `docs/RELEASING.md` |
| OpenSSF Scorecard analysis (weekly, on pushes to main and on branch-protection changes); the Binary-Artifacts alerts for the signed `.efi` files in `crates/hostupdate/tests/vectors-add-only/` and `crates/boottrust/tests/fixtures/` are annotated as test data (an explanation shown beside the result; it does not change the score) | `.github/workflows/scorecard.yml`, `scorecard.yml` |
| Owner review on harness, crypto, tests, API | `.github/CODEOWNERS` |

CI build cache: the `check` job of `ci.yml` restores and saves the cargo registry index and
downloaded crates, the cargo git checkouts and `target/` with `actions/cache` (GitHub's own,
pinned to a commit SHA). The key is `v1-<runner OS>-<architecture>-<runner image and
version>-check-rust-<toolchain>-<hash of every Cargo.lock>`, so a runner image update (other
system libraries) starts a new cache; `restore-keys` falls back to the same prefix without the
lock hash, so a changed lock file starts from the last build. The software TPM's test state
(`target/swtpm-*`) and incremental build data (switched off with `CARGO_INCREMENTAL=0`, and
excluded from the cache as well) are not cached. A run saves the cache only when the whole job
succeeds, and GitHub evicts the oldest entries when the repository's cache limit is exceeded.
A pull request can read the default branch's cache but saves only its own, which no other
branch reads. No executable outside `target/` (not
`~/.cargo/bin`) is cached: `cargo-nextest`, which runs the tests, is installed on every run by
`taiki-e/install-action` (pinned to a commit SHA, tool version fixed, the download checked against
the checksum in the action's manifest), and is not part of the key. The `deny`, release,
mutation-testing and review workflows have no cache. `release.yml` never uses one, and `scripts/test-release-workflow.sh` fails if it contains
`actions/cache` or a `cache:` input. To invalidate the cache, change the `v1` in the `key` and
`restore-keys` lines to `v2`.

### Owner setup (GitHub settings, not in code)
1. Install the Claude GitHub App (`/install-github-app` in the Claude CLI) and add
   `CLAUDE_CODE_OAUTH_TOKEN` (`claude setup-token`; personal subscription). All three Claude jobs
   use it through `claude-code-action`. For a shared/org setup, switch to a Console API key or
   workload identity federation (Anthropic's recommendation).
2. Labels: `risk:low`, `risk:medium`, `risk:high`, `risk-high-approved`, `tests-change-approved`.
3. Actions → General: "Require approval for all outside collaborators"; workflow token
   read-only by default.
4. Ruleset on `main` (the target; what is set today is in "What the settings enforce today"
   below): require PR, 1 approval, Code Owner review, dismiss stale approvals, required checks
   `check`, `deny`, `test-integrity`, `risk-gate`, run from `main`'s copy of their workflow;
   block force-push and deletion. Keep
   `risk-review` / `security-review` advisory for two weeks before considering them required.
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
