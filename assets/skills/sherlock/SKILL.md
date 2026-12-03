---
name: sherlock
description: >
  Use Sherlock to scan local Git history for potential secrets, inspect and
  classify findings, create or review redaction plans, apply an approved plan,
  or report verification. Keep values masked and obtain human approval before
  applying a plan.
metadata:
  source-project: MSBarbieri/sherlock
  source-path: assets/skills/sherlock
---

# Sherlock

Run `sherlock-cli` for local repository-secret investigations and redaction.
Use `sherlock-cli --help` for the installed version's commands and flags. If the
CLI is unavailable, report what is missing; do not guess a binary path.

## First route

| Intent | Route |
| --- | --- |
| Scan history, inspect findings, or propose decisions | [Investigation](references/investigation.md) |
| Create, inspect, list, or delete a plan | [Planning](references/planning.md) |
| Apply an approved plan and report checks | [Execution](references/execution.md) |

Read the relevant reference before acting. If the skill is available through
the CLI but not installed on disk, run `sherlock-cli skill reference NAME`
with `investigation`, `planning`, or `execution` as the name.

## Sensitive data and approval

- Keep values masked. Use `--explicit` only when the user explicitly authorizes
  disclosure; terminal monitoring, tool output, and conversation history can
  capture values. Paths, commits, scanner metadata, and plans can also be
  sensitive. Never put a secret value in a command argument, log, plan, issue,
  or answer.
- A finding is a potential secret, not proof of an active credential. An empty
  scan and a passing check do not prove that a repository is clean. State the
  scanners, selected refs, and coverage when reporting results.
- **Obtain explicit human approval of the exact plan before applying it.** If
  its scope or state changes, present a new plan and obtain approval again.
  The `--yes` flag bypasses the terminal prompt; it does not grant approval.
- `Redact` selects an exact value throughout the supported history of every
  selected branch. Other findings with that value can be affected even if they
  are false positives or accepted risks. Surface conflicts before approval.

## Maintaining this skill

The source is `assets/skills/sherlock/` in Sherlock. `sherlock-cli skill`
prints this entry point; `skill reference NAME` prints a bundled reference.
`skill install --project` and `--global` install the bundle without overwriting
an existing copy. Follow the installed CLI's `--help` if guidance differs and
update the source; preserve independently edited installed copies.
