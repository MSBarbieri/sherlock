# CLI implementation handoff

## Objective and starting point

Implement the agreed second iteration of Sherlock's human-first CLI. The first CLI iteration was merged in [PR #37](https://github.com/MSBarbieri/sherlock/pull/37). Desktop work is on standby; preserve existing behavior but focus development on the CLI.

The agreed behavior is specified in [cli-second-iteration.md](cli-second-iteration.md), with decisions in [scanner discovery](adr/0001-discover-scanners-bind-plans.md) and [recoverable local replacement](adr/0002-recoverable-local-branch-replacement.md). Read them before implementing. They describe future behavior, not a claim that it has shipped.

The previous human test exposed the central usability problem: a normal scan, proposal and plan could produce a preview that could not be applied without repeating explicit paths to pinned scanner and Git binaries. The intended workflow remains `scan → propose → plan → apply`, but should be approachable without expert knowledge or AI assistance. A synthetic repository exists locally at `.scratch/human-review-lab`; it contains a fictional token in its Git history and is untracked nested work. Preserve it and avoid treating its fixture as a real credential.

## Current local progress (7 December 2026)

The following describes the in-flight CLI changes, not a released version. Preserve the unrelated existing desktop and workspace edits and the synthetic lab when continuing.

- The CLI uses Clap's derive API for commands, nested subcommands, arguments, and value enums. [The pre-migration snapshot](cli-before-clap.md) records the old help; process tests cover the command surface, help, argument compatibility, and masked versioned JSON errors.
- `cliclack` was selected for interactive prompts. The proposal picker supports grouped selection and scrolling; filtering is disabled because the current library version can panic when a filter has no matches. The human-facing `apply` confirmation defaults to No and treats cancellation as refusal. Existing `--yes` and conflict acknowledgement remain separate; interactive `--json` retains its existing plain prompt on stderr. The branch picker supports local branches; remote selection and preflight remain in #46 and #47.
- #44 has local implementation of unique prefixes, command-specific Clap help, and masked human and JSON output. Masked output may omit an identifier that contains a detected value. Some fixed labels can still coincide with short detected values.
- #45 has local batch and interactive proposal flows. Changes are staged until Finish and saved together after rescanning and checking the investigation revision. The investigation lock cannot prevent an external repository or scanner change between that rescan and saving; this race remains. Automated process and pseudo-terminal tests cover cancellation, concurrent investigation changes, stale findings, ambiguity, and masking.
- #48 remains open. The unfinished operation journal, latest-plan selection, and plan-order recovery were removed from the release because their recovery and secrecy contracts are incomplete. `apply` requires an explicit plan ID. Existing verification records remain available, but are not a complete operation history or recovery contract.
- The user chose fail-closed behavior for unsupported or unverifiable scanner shims, with direct-path guidance, and for operations that cannot preserve GitButler-managed state. The exact supported shim managers and workspace detection/operation contract remain undecided; #41 and #42 remain open. #40's interruption and recovery contract also remains open.
- Validation performed: workspace tests, `cargo check --workspace`, and formatting checks passed; opt-in scanner tests were ignored in the regular suite. A separate real-Gitleaks pseudo-terminal test passed for default refusal, cancellation, and approval with masked output. This does not establish full recovery, GitButler, or all-scanner coverage.

**Next:** Finish integrated verification and resolve the outstanding proposal race before considering [#45](https://github.com/MSBarbieri/sherlock/issues/45) complete. Review the remaining masking boundary for [#44](https://github.com/MSBarbieri/sherlock/issues/44). Keep #48 open until its history and safety gaps are resolved. Recheck native dependencies before starting later issues.

## Open GitHub work

Use the current GitHub issues and their native dependency links as the delivery backlog:

- [#38 — Decision map](https://github.com/MSBarbieri/sherlock/issues/38) and [#39 — Delivery initiative](https://github.com/MSBarbieri/sherlock/issues/39).
- Decision tickets: [#40 interrupted-operation recovery](https://github.com/MSBarbieri/sherlock/issues/40), [#41 GitButler workspaces](https://github.com/MSBarbieri/sherlock/issues/41), and [#42 scanner shims](https://github.com/MSBarbieri/sherlock/issues/42). These details remain open; do not treat the broad agreed behavior as an answer to them.
- Implementation: [#43 scanner discovery](https://github.com/MSBarbieri/sherlock/issues/43), [#44 short IDs and help](https://github.com/MSBarbieri/sherlock/issues/44), [#45 multi-finding proposals](https://github.com/MSBarbieri/sherlock/issues/45), [#46 branch selection](https://github.com/MSBarbieri/sherlock/issues/46), [#47 branch and worktree preflight](https://github.com/MSBarbieri/sherlock/issues/47), [#48 operation history](https://github.com/MSBarbieri/sherlock/issues/48), [#49 replacement](https://github.com/MSBarbieri/sherlock/issues/49), [#50 restore and cleanup](https://github.com/MSBarbieri/sherlock/issues/50), and [#51 documentation and validation](https://github.com/MSBarbieri/sherlock/issues/51).

Respect the blockers in GitHub. In particular, #44 and #48 are unblocked and have local work in progress; #43 depends on #42, preflight depends on #41, and replacement/recovery depend on the relevant decisions and earlier implementation. Recheck issue state and dependencies before working. The earlier issues #1–36 were closed at the user's direction as the project shifted focus; closure does not imply every acceptance criterion was implemented. References in the design and newer issues that say #30, #31, or #34 remain open are stale. Carry forward relevant gaps through the open backlog instead of assuming they were completed.

## Accepted product contract

- Discover supported scanners and Git on `PATH`, disclose what is available, and permit explicit executables. Bind executable identities and scanner configuration to a plan so a changed tool requires a new plan. Resolve shim details in #42.
- Use concise, Git-like human output, masked by default, with useful next steps, stable versioned JSON, and help for individual and nested commands. Display and accept unique ID prefixes of at least four characters; reject ambiguity.
- Offer interactive multi-selection for finding decisions and branch selection, with explicit non-interactive alternatives. Batch proposals must not partially apply on invalid IDs. Branch selection shows local and remote relationships and known evidence without hiding branches that have no detected finding.
- Fetch selected branches' relevant remotes before planning, applying, and replacing; never automatically pull, push, merge, or cherry-pick. Stop if the local and upstream tips differ or a required fetch fails. A changed planned source or remote-tracking ref requires a fresh plan. Local-only branches may proceed with that limitation disclosed.
- Block plan and apply for staged, unstaged, or untracked changes in worktrees holding selected branches; protect ignored files that would be overwritten. Keep unrelated worktrees out of scope. Handle GitButler-managed state according to the decision in #41.
- `apply` without an ID selects the latest plan and requests confirmation; do not silently fall back when it is stale. Record and expose outcomes through `history`.
- `replace` is a separate explicitly confirmed local operation. Default to the latest apply, and require successful verification. Use recorded source/output mappings, revalidate refs, atomically update all selected branch and recovery refs, and keep redacted branches. Create a local branch for a remote-only source without switching checkout. Do not update remotes.
- Retain recovery refs to original history, explicitly warning that they retain potentially sensitive data. `restore` reverses a replacement with review, confirmation, and concurrency checks. `cleanup` separates recovery of an interrupted operation from an explicit, separately confirmed removal of recovery refs. Checked-out files and Git refs cannot be updated in one transaction; #40 must specify durable recovery across that boundary.
- Preserve human approval, masked output and accurate verification scope. Sherlock does not rotate credentials or publish rewritten branches.

## Workspace and implementation notes

- Follow the session's `AGENTS.md` instructions and use the installed GitButler skill and `but` for version-control operations. Do not move, commit, discard, or push another agent's work. Do not push or open a PR unless the user requests it.
- At handoff, the workspace has unrelated uncommitted changes in `Cargo.toml`, `Cargo.lock`, `README.md`, `src/app/rewrite.rs`, `src/app/ui/resolution/prepare.rs`, and the nested `.scratch/human-review-lab`. Inspect current state before editing and preserve these changes. The local documentation branch is stacked above earlier work, and GitButler reported the target branch has advanced; follow repository instructions before any update or restack.
- CLI code is primarily in `crates/sherlock-cli`, with plan execution in `crates/sherlock-plan`, scanner integration in `crates/sherlock-scan`, and Git/ref operations in `crates/sherlock-git`. Existing workflow and skill tests are in `crates/sherlock-cli/tests`.
- Validate the relevant behavior with meaningful automated tests and a human walkthrough in a synthetic repository. Cover normal Git and GitButler workspaces, scanner availability and changes, ID collisions, divergence, ref races, multiple worktrees, interruptions and recovery, verification failure, masking, and structured output as applicable to each issue. Do not claim untested cases passed.
- GitHub connector issue creation previously failed with a 403 for its integration. The `MSBarbieri` GitHub CLI account had write access; do not expose credentials or assume another account has write permission.
