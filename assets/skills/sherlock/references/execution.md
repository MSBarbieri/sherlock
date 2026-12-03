# Execution and verification

Use this reference only after preparing a pinned plan. Before applying, show
the exact plan and wait for explicit human approval. Include selected refs and
tips, findings and decisions, conflicts, uncovered findings, checks, and
limitations. If the plan or its scope changes, present a new plan and obtain
approval again.

## Apply

After approval, non-interactive execution uses:

```shell
sherlock-cli apply "$PLAN_ID" --repo "$REPO" --scanner-binary "$GITLEAKS_BIN" --git-binary "$GIT_BIN" --yes --json
```

`--yes` bypasses the terminal prompt; it does not grant approval. Without it,
confirmation requires an interactive terminal. If classifications conflict,
add `--acknowledge-conflicts` with `--yes` only after the person has reviewed
and approved those conflicts. Use the same trusted direct binaries as the plan.
For TruffleHog alone pass its binary as `--scanner-binary`. For both pass
Gitleaks as `--scanner-binary` and TruffleHog as `--trufflehog-binary`.

In JSON mode, plan and progress events go to stderr; the final result goes to
stdout. Check the exit status and report created refs, each exact-value and
scanner check, review-save status, and operation-record status. On an unknown
publication outcome, report the intended refs and inspect them before retrying.
Failed or incomplete verification is not a clean result.

## Redaction scope and limits

Classifications are per finding, but one Redact decision selects the exact
value for replacement throughout the supported history of every selected
branch. A false-positive or accepted-risk finding with that value may therefore
also be affected. Surface conflicts before approval. Existing refs and the
working tree remain unchanged; Sherlock does not push. Original refs and
objects remain sensitive, and credentials must be rotated separately.

Exact-value checks and scanner results cover only their stated scope. They do
not establish that a repository has no secrets. Unselected refs, LFS payloads,
submodules, commit/tag messages, encoded variants, and unsupported rewrite
content require separate attention. See [Planning](planning.md) for the
pinned profile, temporary mirrors, and its trust boundaries.
