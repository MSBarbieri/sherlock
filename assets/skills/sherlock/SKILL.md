---
name: sherlock
description: Use Sherlock to scan repository history for potential secrets, investigate findings, propose review decisions, prepare redaction plans, and verify rewritten branches.
---

# Sherlock

Sherlock examines sensitive repository history. Use the installed CLI's `--help` for supported commands, flags, and output formats; if a requested workflow is not available, report the gap rather than guessing commands.

## Investigate

1. Identify the local repository and scan scope. Select scanners using the CLI's documented options, then inspect the scan outcome and any coverage or scanner failures.
2. Prefer structured output and masked evidence. Use stable finding IDs to inspect findings and propose per-finding decisions. A false positive and an accepted risk are different decisions; report incomplete or ambiguous findings rather than guessing.
3. Do not use `--explicit` or request raw evidence unless the user explicitly authorizes that disclosure. Values printed to a terminal or returned in tool output can be captured by monitoring or conversation history. Paths and other metadata can also be sensitive.

## Plan and apply

1. Prepare proposals and selected branches through Sherlock. Show the user the plan identifier, selected refs and tips, decisions, conflicting classifications, uncovered findings, verification scope, and known limitations. Readable plan output may itself be sensitive.
2. Ask for and receive the user's explicit approval of that plan before applying it, including before using any non-interactive apply option. If the plan or execution scope changes, present the new plan and obtain approval again.
3. Apply only the approved local plan. If validation fails, a finding cannot be matched, or repository state changes, stop and create a fresh plan for review. Never silently omit part of the approved scope.
4. Report created branches and each verification outcome, including failures, interruptions, and coverage limits. A failed or incomplete check is not a verified success. Original history remains sensitive; redaction does not rotate a credential or publish a branch.

## Scope

A Redact decision selects that exact value for replacement throughout each selected branch's supported history. Another finding with the same value can be affected even if its decision differs; surface the conflict. Do not claim that unselected refs, unsupported content, or undetected secrets are clean.
