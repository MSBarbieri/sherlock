# Investigation

Use this reference to scan committed Git history, inspect findings, or propose
review decisions. Commands default to the repository containing the current
directory; pass `--repo "$REPO"` to select another local repository. Examples
use paths and IDs obtained from the user or earlier Sherlock output.

## Scan

```shell
sherlock-cli scan --repo "$REPO" --scanner both --json
```

`--scanner` accepts `gitleaks`, `trufflehog`, or `both`. If omitted, Sherlock
selects the supported scanners it finds. A scan with both fails if either
scanner fails. `--json` provides structured output; values are masked unless
`--explicit` is supplied. Scans cover committed history, not uncommitted
worktree changes. Report scanner failures and coverage without treating an empty
result as proof of cleanliness.

Scanning saves the scanner choice in the local investigation. Findings have
opaque repository-local IDs when identity is complete. Use the masked scan's
scanner, rule, location, commit, review, and proposal fields to investigate;
there is no separate finding-detail command. A missing or ambiguous ID needs
further investigation, not a guessed match. Finding paths and metadata may be
sensitive even when values are masked.

## Propose decisions

```shell
sherlock-cli propose --repo "$REPO" --id "$FINDING_ID" --decision redact --json
```

`propose` rescans with the saved scanner choice. Decisions are `redact`,
`false-positive`, `accepted-risk`, and `unreviewed`; the last removes a
proposal. A false positive is not a secret requiring remediation; accepted risk
acknowledges a finding without redacting it. Proposals are separate from the
desktop's accepted reviews until an approved plan is applied. Proposing does
not rewrite history.

For an executable plan, use the same pinned Gitleaks profile for scan and
propose as for planning. Read [Planning](planning.md) before selecting that
profile. An ordinary combined scan can find TruffleHog-only results outside the
pinned profile; keep those findings visible rather than dropping them.

## Common mistakes

- `--explicit` reveals values in human and JSON output. Use it only when the
  user explicitly authorizes disclosure.
- A scan may change the saved scanner choice. Use the intended profile when
  returning to an existing investigation, and create a new plan after changes.
- IDs and proposals belong to the local repository identity. Moving the
  repository or losing its local identity key prevents matching old IDs.
- Use scanner and Git help or the masked findings for missing information;
  Sherlock does not provide a command for arbitrary raw report inspection.
