# CLI and agent workflow implementation plan

This is the original initiative and remains useful for its outstanding acceptance criteria. The first CLI iteration has shipped; subsequent agreed behavior is tracked separately in [the second-iteration design](cli-second-iteration.md).

## Goal

Add a human-first CLI alongside the existing desktop application. People and agents can scan a local repository, inspect findings, prepare review proposals, produce a saved redaction plan, and, with human approval, apply it and inspect verification results. The desktop remains a supported interface. Credential rotation and publishing branches remain separate workflows.

## Existing foundations

The `sherlock-domain`, `sherlock-scan`, `sherlock-reviews`, `sherlock-git`, and `sherlock-rewrite` crates already provide much of the underlying behavior. Desktop code currently coordinates planning, applying, masking, and verification; its JSON export is a non-executable review snapshot. The review store persists decisions without raw values and coordinates updated Sherlock writers; older versions do not honor its lock. Extract shared workflow behavior carefully and preserve desktop behavior and existing data.

## Intended workflow

Command names below are illustrative, not a finalized interface:

1. Select a repository (default to the Git repository containing the current directory) and scan with Gitleaks, TruffleHog, or both. Default to installed supported scanners and show the selection. When both are selected, preserve all-or-error behavior.
2. List and inspect findings using stable opaque identifiers. Show locations and useful metadata by default; omit raw reports and content snippets unless explicitly requested. Explain findings that cannot be reliably identified or redacted.
3. Create and revise proposed per-finding decisions and select source branches across CLI invocations. Proposals are separate from accepted desktop review decisions.
4. Create a local executable plan and show a human-readable view with its identifier, selected branches and tips, proposed decisions, redaction scope, conflicts, unreviewed and unavailable findings, verification steps, and coverage limits. The readable output can be shared; the executable plan is local to its originating repository.
5. Before applying, re-read the repository and recover the necessary values locally. Validate the plan and show what will execute. Refuse stale or unmatchable plans; do not partially apply. An interactive terminal asks for confirmation. A deliberate non-interactive option is available after approval; the bundled agent skill must require explicit user approval before invoking it.
6. Show validation, rewriting, output branch creation, and verification progress. Return a final operation record including created branches and check results. Retain created branches when verification fails and clearly mark them as unverified. If interrupted, report what is known and require a fresh plan before another attempt.

## Design and delivery stages

Track the initiative in [#29](https://github.com/MSBarbieri/sherlock/issues/29): shared workflow [#30](https://github.com/MSBarbieri/sherlock/issues/30), investigation state [#31](https://github.com/MSBarbieri/sherlock/issues/31), executable plans [#32](https://github.com/MSBarbieri/sherlock/issues/32), CLI [#33](https://github.com/MSBarbieri/sherlock/issues/33), apply and verification [#34](https://github.com/MSBarbieri/sherlock/issues/34), and agent skill [#35](https://github.com/MSBarbieri/sherlock/issues/35). Same-secret handling is a separate follow-up in [#36](https://github.com/MSBarbieri/sherlock/issues/36).

### 1. Shared workflow and persistence

- Extract reusable orchestration from desktop code into a presentation-independent service: scanning, finding identity, review resolution, ref snapshots, planning, apply, and verification. Keep desktop behavior and storage compatible.
- Store CLI investigation state and executable plans in the platform's user-level application data directory, separate from repository files. Provide inspection and cleanup commands. Coordinate concurrent CLI and desktop writers, and make updates atomic; define recovery for interrupted writes.
- Persist proposals separately from accepted decisions. Accepted desktop decisions are visible to CLI planning; on apply, save the approved decisions so the desktop can see them. Record operation and verification outcomes separately, including verification failure after branch creation.
- Give reliably identifiable findings stable opaque IDs across scans and sessions. Reject ambiguous matches rather than guessing. Design fingerprints and local storage to avoid leaking values through reversible or easily guessed secret-derived identifiers; assess existing review-key compatibility before changing it.

### 2. Plans and apply safety

- Define a versioned local plan format and a stable plan identifier. Record repository identity, relevant scanner configuration, matched finding identities, proposals, selected ref names and exact tips, intended redaction scope, and verification requirements. Never serialize raw secret values or raw scanner reports.
- Define and test repository identity, finding recovery, scanner-version/configuration compatibility, and stale-plan rules before choosing their implementation. Apply must validate every selected ref, finding, decision, and relevant scanner configuration; unrelated changes may be permitted only when they cannot alter the operation. Moving or cloning the repository requires a new plan.
- Resolve values afresh and verify all matches before mutation. Guard against changes between validation and ref updates using the existing ref snapshot and transactional mechanisms, extending them where necessary. Fail closed on ambiguity, missing data, or changed relevant state.
- Preserve existing behavior: any finding marked Redact causes its exact value to be replaced throughout each selected output branch's supported history. Show conflicting per-finding decisions prominently and require acknowledgement. Document limitations, including excluded object types and the need to rotate credentials separately.
- Apply is all-or-nothing in scope: do not silently skip missing branches or findings. Distinguish failures before mutation, branch creation, verification failure, and interruption. Persist sufficient non-secret operation information to inspect outcomes and avoid claiming success for incomplete verification.

### 3. CLI and output

- Build a separate CLI executable in the Cargo workspace. Provide composable commands for scan, finding inspection, proposals, branch selection, plan creation and display, apply, results, and local cleanup. Settle exact command syntax during implementation and document it in `--help`.
- Human output is readable and masks detected values by default. `--explicit` reveals values only in the requested output, including JSON where applicable; normal logs and persisted plan/investigation data never include raw values. Raw reports and snippets require an explicit request. Treat paths and metadata as potentially sensitive, and warn that even masked plan output may require careful sharing.
- Provide documented, versioned JSON results and structured errors. Stream machine-readable progress events separately from the final result; ensure stdout/stderr and exit-code contracts are documented and usable in scripts. Avoid leaking secrets through errors, diagnostics, progress, or unexpected scanner output.
- Display the plan ID during review and apply. Show per-branch major operations and checks without promising a complete file-by-file preview.

### 4. Bundled agent skill

- Ship the skill and supporting references with the CLI. Offer commands to print the skill and install it at project or user scope, with discoverable CLI references and examples.
- Teach agents to prefer masked and structured output, treat `--explicit` as a deliberate disclosure, inspect the plan and limitations, obtain explicit human approval before apply, and report verification and any incomplete outcome. The skill cannot itself enforce a human approval system; CLI confirmation and host permissions remain separate controls.

### 5. Verification and documentation

- Add meaningful tests for persistent proposals, finding matching, secret-free artifacts and default output, explicit disclosure, stale plans and races, ambiguous/missing findings, cross-interface accepted decisions, confirmation and non-interactive behavior, apply failure and interruption, progress, and verification outcomes.
- Exercise the complete CLI against temporary Git repositories and supported scanner fixtures, including multiple branches and conflicting classifications. Test desktop regressions and migration/compatibility with existing review data. Run formatting and relevant workspace tests, then document actual checks and limitations.
- Update README and architecture documentation with install/use instructions, shared storage, privacy boundaries, cleanup, plan/apply examples, structured output, and the bundled skill. Keep the current desktop workflow documented.

## Technical debt: same secret across findings

Today findings are classified individually, but any Redact decision selects that exact value for replacement across every selected branch's supported history. An accepted-risk or false-positive finding with the same value may therefore still be affected. Preserve and surface this behavior for the CLI; investigate better identification and independent handling as a separate design effort. Do not imply per-finding redaction isolation until that work is complete.
