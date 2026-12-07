# Sherlock CLI and agent workflow

Status: original CLI initiative; the first iteration has shipped, while some acceptance criteria remain open. The desktop remains a first-class interface. The delivery sequence and remaining work are in [the implementation plan](cli-implementation-plan.md). For the agreed next iteration, including automatic scanner discovery, fetching, and separate local branch replacement, see [the second-iteration design](cli-second-iteration.md); it supersedes conflicting future-direction statements below without claiming those features are implemented.

## Purpose and boundaries

Sherlock helps people investigate possible repository secrets and prepare redacted Git history. The CLI makes this workflow available in a terminal and to coding agents; people remain responsible for consequential decisions. It operates on local repositories and does not rotate credentials, push branches, or change hosted repositories. Redaction is not proof that a credential is safe or revoked.

## Workflow

1. Choose a local Git repository, defaulting to the repository containing the current directory. Scan committed history using an explicit selection of Gitleaks, TruffleHog, or both, or the available supported scanners by default. Show the choice; when both are selected, a failure of either fails the scan.
2. Inspect findings using opaque stable identifiers, scanner and rule information, and location metadata. Distinguish incomplete or ambiguous findings and explain why they cannot be used for a particular action. The desktop and CLI both expose accepted per-finding decisions: Redact, False positive, and Accepted risk.
3. Build an investigation over multiple sessions. A human or agent may propose finding decisions and choose branches. Proposals are separate from accepted review decisions until the approved plan is applied.
4. Create a saved local redaction plan. Show the plan identifier, decisions, selected branch names and source tips, exact-value rewrite scope, conflicts, excluded or unreviewed findings, unavailable findings, checks, and coverage limitations. Users may share the readable output with partners; it is sensitive even when values are masked.
5. The person reviews and approves the plan. Interactive apply shows the plan and asks for confirmation. A non-interactive option supports automation after approval; the agent skill instructs agents to obtain explicit human approval before invoking it. This is workflow guidance, not an identity or cryptographic approval system.
6. Revalidate and execute the whole plan locally. Show progress for validation, each branch rewrite and output ref, and verification. Report completed steps, created branches, check results and limitations. A failed or incomplete check is not a verified success. Retain created branches for inspection; interruption requires a fresh plan before retrying.

## Plan and state

Plans and investigation state persist across CLI invocations under a platform-appropriate user application data directory, outside the repository. Provide a way to inspect and remove them. They are local to the original repository; a clone or moved repository requires a new plan. Readable plan output is shareable; an executable plan is not intended for cross-machine execution.

An executable plan contains no raw secret values or raw scanner reports. It records the relevant repository identity, selected refs and tips, finding identities, proposed decisions, scanner configuration, redaction scope, and required checks. At apply time Sherlock rescans or re-reads local data to recover values, verifies the findings and selected ref tips, and refuses to proceed if relevant state has changed or any required match is missing or ambiguous. Unrelated changes may be tolerated only when they cannot alter the operation. Apply must not silently skip any portion of the plan. Ref updates must guard against a change between validation and mutation.

The precise matching and fingerprint scheme, repository identity, scanner compatibility rules, and atomic recovery mechanisms require implementation design and tests. Secret-derived identifiers can themselves leak information, especially for low-entropy values; avoid exposing easily guessed fingerprints. Concurrent desktop and CLI writers need coordination. Review decisions and operation outcomes are distinct: if branch creation succeeds and verification fails, retain the approved decisions and record the failed checks separately.

## Sensitive data and output

Mask detected values by default in human-readable output, machine-readable output, progress, errors, and logs. Location metadata may appear by default; raw scanner reports and content snippets require an explicit request. An opt-in `--explicit` reveals values in that command's output, including JSON when selected, but does not make plans or investigation data store raw values. Users may have monitored terminals or may not want an AI provider to receive values; revealing a value through agent tool output can expose it in the agent session. Paths, metadata, plan output, and other artifacts may also be sensitive even without raw values.

Provide readable terminal output and documented versioned JSON with structured errors. Long-running operations emit machine-readable progress events separately from the final result. Show a plan identifier in review and execution output. The CLI should be composable and usable non-interactively; prompts assist people where confirmation is required. Exact command names and the event transport are implementation details to define and document.

## Redaction and verification

Current behavior groups findings with the same nonempty exact detected value while retaining per-finding decisions. If any finding for a value is marked Redact, Sherlock replaces that value throughout each selected output branch's supported history. Consequently, a finding marked False positive or Accepted risk with the same value can still be affected. Highlight this conflict in the plan and require acknowledgement. Better same-secret identity and independent handling are separate technical debt, tracked in [issue #9](https://github.com/MSBarbieri/sherlock/issues/9); do not imply per-finding rewrite isolation.

Apply creates new local redacted branches without altering original branches or pushing. The separately approved future `replace` operation may update local source branches as described in [the second-iteration design](cli-second-iteration.md); it will not push. Run exact-value checks over the supported reachable file blobs and rerun the chosen scanners on output branches. Report each check's scope and limitations separately. Scanner coverage is incomplete, and unsupported areas include LFS payloads, submodules, commit/tag messages, encoded variants, and unselected refs. Existing rewrite limitations, including binary content and incomplete repositories, remain relevant; consult the README for the current contract. No complete file-by-file preview is promised.

## Agent integration

Ship an agent skill with the CLI, with commands to print it and install it at project or user scope, plus discoverable references. Teach agents to use structured output, investigate without revealing values by default, make proposals rather than silently accepting them, show a plan and its identifier, obtain human approval before apply, and report scope and verification accurately. The installed `glab`, `twg`, and GitButler CLIs are examples of bundled skills, discoverable help, and machine-readable operation.

## Acceptance

The work is complete when a person can perform the local workflow through the CLI, an agent can follow it without seeing raw values by default, stale or incomplete plans cannot be silently applied, approved decisions are shared with the desktop, and verification and failure outcomes are accurate. Integration tests must cover representative repositories, multiple branches, conflicting decisions, persistence and restart, secrecy, changed refs, failed checks, and interruption; desktop behavior and existing data must remain compatible.
