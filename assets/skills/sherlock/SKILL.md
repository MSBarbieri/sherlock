---
name: sherlock
description: >
  Use Sherlock to scan a local Git repository for potential secrets, inspect
  findings, propose review decisions, create or review redaction plans, apply
  an approved plan, or check rewritten branches. Preserve masked output and
  obtain explicit human approval before applying a plan.
metadata:
  source-project: MSBarbieri/sherlock
  source-path: assets/skills/sherlock
---

# Sherlock

Run `sherlock-cli` for repository-secret investigations and local redaction.
Use `sherlock-cli --help` for the installed version's commands and flags. If
the CLI is unavailable, report what is missing; do not guess a binary path.
Commands default to the Git repository containing the current directory;
pass `--repo "$REPO"` when the target is elsewhere. `plan show` accepts a
plan ID, but not `--repo`.

## First route

| Intent | Command or workflow |
| --- | --- |
| Scan history and inspect findings | `scan --json` |
| Propose a per-finding decision | `propose --id "$FINDING_ID" --decision ...` |
| Review or organize local plans | `plan show`, `plan list`, `plan delete` |
| Prepare an executable plan | Pinned Gitleaks scan, proposals, then `plan create` |
| Apply and verify | Show the exact plan, obtain human approval, then `apply` |

## Sensitive data

- Keep values masked. Use `--explicit` only when the user explicitly authorizes
  disclosure: terminal monitoring, tool output, and conversation history can
  capture the values. Paths, commits, scanner metadata, and plans can also be
  sensitive; share them only as appropriate for the user's environment.
- Use `--json` for structured output. Never put a secret value in a command
  argument, log, plan, issue, or answer. Use the opaque finding ID returned by
  Sherlock. A missing or ambiguous ID requires further investigation.
- A scan reads committed history, not uncommitted worktree changes. Scanner
  findings are potential secrets, not proof of active credentials. An empty
  scan is limited by the selected scanners and their coverage.

## Scan and propose

```shell
sherlock-cli scan --repo "$REPO" --scanner both --json
sherlock-cli propose --repo "$REPO" --id "$FINDING_ID" --decision redact --json
```

`--scanner` accepts `gitleaks`, `trufflehog`, or `both`. If omitted, Sherlock
selects the supported scanners it finds. A scan with both fails if either
scanner fails. Scanning saves the scanner choice in the local investigation;
`propose` rescans with that choice. Proposals are separate from accepted
desktop reviews until an approved plan is applied. `false-positive` means the
finding is not a secret requiring remediation; `accepted-risk` acknowledges a
finding without redacting it. Use `unreviewed` to remove a proposal.

## Pinned plans and apply

Executable plans currently support only a pinned Gitleaks profile. Use the
same trusted **direct native** Gitleaks and Git binaries for scan, propose,
plan, and apply. Resolve package-manager shims to their real executables;
scripts and known shim paths are rejected, and native launchers cannot always
be identified. The profile uses built-in Gitleaks rules, excluding repository
custom rules, ignore files, and inline allow comments. Ordinary scans, including
TruffleHog and `both`, can create review-only plans; do not imply those plans
can be applied. Tell the user when a finding is outside the pinned scan.

The examples use paths and IDs obtained from the user's environment or earlier
Sherlock output. Choose full refs containing the findings; for example, inspect
Git reachability with `git -C "$REPO" for-each-ref --contains "$COMMIT"`.
An absent local branch is not evidence that a finding is absent from other refs.

```shell
sherlock-cli scan --repo "$REPO" --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --json
sherlock-cli propose --repo "$REPO" --id "$FINDING_ID" --decision redact --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --json
sherlock-cli plan create --repo "$REPO" --ref "$FULL_REF" --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --json
sherlock-cli plan show "$PLAN_ID" --json
```

Repeat `--ref` to select multiple branches. Plans are local to the originating
repository and are invalidated by relevant changes; do not transfer an
executable plan to another clone. Before apply, present the plan ID, selected
refs and tips, proposed and accepted decisions, conflicts, unreviewed or
unavailable findings, verification scope, and limitations. Explain that
`plan show` lists IDs and decisions; use the masked scan to associate them with
finding locations and scanner metadata.

**Wait for explicit human approval of that exact plan before applying.** If
scope or state changes, generate and present a new plan and obtain approval
again. After approval, non-interactive execution uses:

```shell
sherlock-cli apply "$PLAN_ID" --repo "$REPO" --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --yes --json
```

For a plan with conflicting classifications, add `--acknowledge-conflicts`
only after the person has reviewed and approved those conflicts. Without `--yes`,
confirmation requires an interactive terminal. In JSON mode, plan and progress
events go to stderr; the final result goes to stdout. Check the exit status and
report created refs, each exact-value and scanner check, review-save and
operation-record status. On an unknown publication outcome, report the intended
refs and inspect them before retrying. Treat failed or incomplete verification
as incomplete, not a clean result.

## Redaction scope and limits

Classifications are per finding, but one Redact decision selects the exact
value for replacement throughout the supported history of every selected
branch. A false-positive or accepted-risk finding with that value may therefore
also be affected; surface conflicts before approval. Existing refs and the
working tree remain unchanged and Sherlock does not push. Original refs and
objects remain sensitive; rotate credentials separately.

Exact-value checks and scanner results apply only to their stated scope. They
do not establish that a repository has no secrets. Unselected refs, LFS
payloads, submodules, commit/tag messages, encoded variants, and unsupported
rewrite content require separate attention. The isolated profile rejects
shallow and partial/promisor repositories. Its temporary mirror contains
sensitive history and may remain after abrupt termination. Source clone
configuration, Git helper programs, dynamic libraries, and the runtime are
trust boundaries.

## Common mistakes

- `plan show` has no `--repo` flag; use `plan show "$PLAN_ID" --json`.
- An ordinary combined-scanner plan is review-only. Do not apply it or silently
  discard TruffleHog-only findings to make a pinned plan executable.
- Saved accepted reviews may need explicit proposals before plan creation;
  resolve missing or incomplete finding identities instead of guessing.
- If a plan is stale or a selected ref changed, rescan and create a new plan;
  never silently skip branches or reuse prior approval for a changed plan.
- `plan delete "$PLAN_ID" --repo "$REPO"` deletes a local plan. Use it only
  when the user requests deletion; it does not remove accepted reviews.

## Maintaining this skill

This skill is bundled in Sherlock at `assets/skills/sherlock/SKILL.md`.
`sherlock-cli skill` prints the bundled text; `skill install --project` or
`--global` installs it without overwriting an existing copy. If a command or
flag differs, follow the installed CLI's `--help` and update the source skill;
do not overwrite an independently edited installed copy without permission.
