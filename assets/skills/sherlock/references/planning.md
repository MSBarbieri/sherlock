# Planning

Use this reference to select branches, create or inspect a plan, or manage
local plan artifacts. Plans contain no raw detected values, but paths, commits,
and other metadata can still be sensitive. Commands default to the current
repository; pass `--repo "$REPO"` where supported. `plan show` takes a plan ID
and does not accept `--repo`.

## Choose a scanner profile

Executable plans support pinned Gitleaks, TruffleHog, and combined profiles. Select
trusted **direct native** scanner and Git executables and use the same binaries
for scan, propose, plan, and apply. Resolve package-manager shims to their real
executables. Sherlock rejects scripts and known shim paths, but cannot reliably
recognize every native launcher.

The pinned Gitleaks profile uses built-in rules and excludes repository custom
rules, ignore files, and inline allow comments. TruffleHog verification is disabled.
Ordinary unpinned scans can produce review-only plans; they cannot be applied.
Explain this difference and retain visibility of findings outside the pinned
profile. Source clone configuration, Git helpers, dynamic libraries, and the
runtime remain trust boundaries.

The isolated scanner rejects shallow and partial/promisor repositories. It
creates a private temporary mirror containing sensitive history; normal exit
removes it, but abrupt termination or a crash can leave it on disk.

## Create and review

The variables below represent paths and IDs obtained from the user's
environment or previous Sherlock output; they are not literal placeholders.
Choose full refs containing the relevant findings. For example, inspect
reachability with `git -C "$REPO" for-each-ref --contains "$COMMIT"`.
An absent local branch does not establish that a finding is absent elsewhere.

```shell
sherlock-cli scan --repo "$REPO" --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --json
sherlock-cli propose --repo "$REPO" --id "$FINDING_ID" --decision redact --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --json
sherlock-cli plan create --repo "$REPO" --ref "$FULL_REF" --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --json
sherlock-cli plan show "$PLAN_ID" --json
```

For TruffleHog alone, use `--scanner trufflehog` on scan and pass its direct
binary as `--scanner-binary` throughout. For both, use `--scanner both`, pass
Gitleaks as `--scanner-binary`, and pass TruffleHog as `--trufflehog-binary`
throughout scan, propose, plan, and apply.

Repeat `--ref` to select multiple branches. Planning requires complete finding
identities and explicit proposals for accepted desktop reviews. The plan binds
the findings, evidence fingerprints, reviews, scanner profile, binary digests,
and selected ref tips. It is local to the originating repository; another
clone or a moved repository needs a new plan.

Present the plan ID, selected refs and tips, proposed and accepted decisions,
conflicts, unreviewed or unavailable findings, verification scope, and known
limitations. `plan show` lists IDs and decisions; associate them with the
locations and scanner metadata in the masked scan. For apply and approval, read
[Execution](execution.md).

## Manage plans

```shell
sherlock-cli plan list --repo "$REPO" --json
sherlock-cli plan delete "$PLAN_ID" --repo "$REPO" --json
```

Delete a plan only when the user requests deletion. Deletion does not remove
accepted reviews or investigation proposals. If a plan is stale, a selected ref
changed, or a finding cannot be matched, rescan and create a new plan; do not
silently skip scope or reuse approval for a changed plan.
