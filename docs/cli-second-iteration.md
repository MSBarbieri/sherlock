# Sherlock CLI: second iteration

## Intent

Make the existing scan → propose → plan → apply workflow easier for a person to use, and add a separate, recoverable way to replace local branches with verified redacted branches. Keep secrets masked by default and preserve explicit human approval for consequential actions. This document records the design; it does not claim these behaviors are implemented.

Track delivery in [Deliver the human-friendly and recoverable CLI iteration](https://github.com/MSBarbieri/sherlock/issues/39). The [wayfinder map](https://github.com/MSBarbieri/sherlock/issues/38) tracks the remaining decisions about interruption recovery, workspace-manager compatibility, and scanner shims. Existing work on shared workflows, investigation cleanup, and apply outcomes remains open in [shared investigation and remediation workflows](https://github.com/MSBarbieri/sherlock/issues/30), [CLI investigations and proposals](https://github.com/MSBarbieri/sherlock/issues/31), and [apply progress and verification outcomes](https://github.com/MSBarbieri/sherlock/issues/34).

Architectural decisions: [discover scanners while binding plans to their identity](adr/0001-discover-scanners-bind-plans.md) and [replace local branches with recovery references](adr/0002-recoverable-local-branch-replacement.md).

## Scanner discovery

- Discover Gitleaks and TruffleHog on `PATH`. By default use both when available, or the available scanner when only one is found; report the selection and any missing scanner.
- A person may select specific scanner executables. If a requested scanner cannot be found, ask for its path or explain how to provide one. Resolve version-manager shims to the actual executable when possible; otherwise ask for the direct path.
- Discover Git for the workflow as well, with an explicit-path fallback. Avoid requiring users to repeat binary paths. Record the scanner and Git executable identities and scanner profile used by a plan. If an identity changes before apply, stop and require a new plan rather than silently using different tools.

## Human-facing commands

- Preserve the current command order and use concise Git-like summaries, clear warnings, and useful next steps. Keep masked output as the default and preserve versioned machine-readable output.
- Show short, unambiguous finding, plan, and operation IDs. Accept prefixes of at least four characters, lengthening the displayed prefix as needed. Reject ambiguous prefixes and help the user distinguish the matching IDs.
- Provide command-specific help and examples, including for nested commands such as `plan create`.
- `propose` accepts multiple finding IDs and a decision. In an interactive terminal, it can present a masked multi-select finding list, show existing decisions, and let the person choose a decision for the selected group. Return to the list for additional groups until the person finishes. A batch with an ambiguous or unavailable ID must not be partially applied. Non-interactive use supplies IDs and a decision explicitly.
- `plan create` supports a list of branches as arguments and an interactive multi-select picker. Show local and remote branches, their relationships, divergence, and known finding evidence; absence of evidence does not make a branch unselectable. Preselect the current branch when it is clear. In non-interactive use, require explicit branch selection.
- After branch selection, fetch the relevant remotes. If fetching changes the available choices or reveals divergence, show the updated selection and let the person revise it before creating a plan.
- `apply` without an ID selects the most recently created plan. Show it and request confirmation; stop if it is stale rather than silently choosing an older plan. An explicit short ID selects another plan.
- `history` lists apply, replacement, and restore operations with short IDs and outcomes, without exposing secrets. Provide enough detail to select an earlier operation and understand failures or interruptions.

## Branch state and fetching

- Fetch the remotes associated with selected branches before plan creation, apply, and replacement. Do not automatically pull, push, merge, cherry-pick, or otherwise integrate remote changes. A failed required fetch stops the operation. A local-only branch without an upstream can proceed, with the absence of a remote comparison stated clearly.
- Compare a selected local branch to its remote-tracking branch after fetching. If their tips differ, stop and show the divergence. The person must reconcile it outside Sherlock before proceeding; recreating a plan alone does not reconcile branches.
- Bind a plan to the selected source tips and relevant state. Fetch and revalidate before apply. If a source or relevant remote-tracking ref changes after planning, stop and require a fresh plan. Guard ref mutations against concurrent changes; never silently overwrite a newer tip.
- Before plan and apply, block when a worktree holding a selected branch has staged changes, unstaged changes, or untracked files. Ignored files do not block unless an operation would overwrite them. Explain which worktree needs attention; do not infer whether individual changes are relevant. Unrelated worktrees do not block the operation.
- A fetch reports remote state at that time; it does not lock the remote or guarantee that nobody changes it afterward.

## Replace local branches

- `replace` defaults to the most recent apply operation; an operation ID, including an unambiguous short prefix, selects another. Never skip a failed or interrupted latest apply to choose an older successful one silently. Only a successful apply with passing verification is eligible.
- Use the recorded source-to-output mappings and verified tips, not branch-name guessing. Revalidate the source, output, remote-tracking, and verification state. If a source or redacted tip changes, stop. A branch existing locally at a different tip from its remote-tracking ref must be reconciled by the person first.
- If the selected source exists only as a remote-tracking branch, create the corresponding local branch without switching the checkout, then replace its tip. If the destination local name collides or branches from multiple remotes map to the same name, stop and explain the conflict; do not guess.
- Show every source → redacted mapping and request one confirmation for the entire operation. Update all selected refs and their recovery refs as one Git ref transaction, or update none of them. Keep the redacted branches afterward.
- Preserve a recovery ref for each original source tip, including the original remote-tracking tip when a local branch is created. Warn that recovery refs keep potentially secret-containing history reachable locally. Retain them until a person explicitly removes them.
- A currently checked-out source branch may be replaced only when its working tree is clean and no untracked or ignored file would be overwritten. Update its checkout safely. Refuse replacement of a selected branch checked out in another worktree. Git ref updates and working-directory changes are separate steps: persist an operation state before mutation, detect interruption, and provide a recovery path rather than claiming both steps are one atomic action.

## Restore and cleanup

- `restore` reverses a replacement using its recovery refs, with the same operation selection, review, confirmation, and concurrency protections as `replace`. It must not silently overwrite changes made since replacement.
- If replacement created a local branch from a remote-tracking branch, restore leaves that local branch pointing at the original pre-redaction history. Warn that restored history may contain the secret. Restore does not change remote branches.
- `cleanup` distinguishes interrupted-operation recovery from removal of retained recovery refs. It offers to revert an interrupted operation, previews its effects, and requests confirmation. Removing recovery refs is a separate explicit choice and confirmation; warn that it removes Sherlock's saved recovery points. Do not delete them as a side effect of recovering an interruption.
- If an interruption or concurrent change prevents safe automatic recovery, retain the operation record and provide clear instructions for the person to resolve it.

## Boundaries and validation

Original history remains sensitive in recovery refs and possibly elsewhere. Successful exact-value and scanner checks cover only their reported scope and do not prove a repository is free of secrets. Credential rotation and publishing rewritten history remain separate human actions.

Implementation should test interactive and non-interactive flows; scanner discovery, shims and changed executables; short-ID collisions; local and remote-only branches; fetch failure and divergence; multiple worktrees and uncommitted files; multi-ref replacement; recovery and interrupted operations; and masked human and JSON output. Test the workflow with a GitButler-managed repository as well as an ordinary Git repository so Sherlock does not silently invalidate another tool's branch or workspace state.
