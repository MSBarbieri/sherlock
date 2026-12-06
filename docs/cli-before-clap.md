# CLI help snapshot before clap migration

Captured from the existing CLI before migrating argument parsing. This records the command surface and human-facing help; automated tests cover observable behavior and structured output.

## `sherlock-cli --help`

```text
Sherlock CLI

Usage: sherlock-cli scan [--repo PATH] [--scanner gitleaks|trufflehog|both] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json] [--explicit]
       sherlock-cli propose --id ID --decision redact|false-positive|accepted-risk|unreviewed [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]
       sherlock-cli plan create --ref FULL_REF [--ref FULL_REF ...] [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]
       sherlock-cli apply PLAN_ID --scanner-binary PATH --git-binary PATH [--trufflehog-binary PATH] [--repo PATH] [--yes] [--acknowledge-conflicts] [--json]
       sherlock-cli plan show PLAN_ID [--json]
       sherlock-cli plan list [--repo PATH] [--json]
       sherlock-cli plan delete PLAN_ID [--repo PATH] [--json]
       sherlock-cli history [OPERATION_ID] [--repo PATH] [--json]
       sherlock-cli skill
       sherlock-cli skill reference investigation|planning|execution
       sherlock-cli skill install --project|--global

Scan committed repository history with installed scanners. Detected values are masked
by default. --explicit reveals values in this command's output, including JSON.
Paths and other metadata can also be sensitive. Findings are not persisted by scan.
Pinned Gitleaks uses built-in rules only and excludes repository custom rules and
ignore files. For both, --scanner-binary selects Gitleaks and --trufflehog-binary
selects TruffleHog; for either scanner alone, --scanner-binary selects that scanner.
Apply requires an explicitly approved pinned plan.
```

## `sherlock-cli scan --help`

```text
Usage: sherlock-cli scan [--repo PATH] [--scanner gitleaks|trufflehog|both] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json] [--explicit]

Scan committed history. Values are masked unless --explicit is supplied.
Example: sherlock-cli scan --scanner gitleaks
```

## `sherlock-cli propose --help`

```text
Usage: sherlock-cli propose --id ID --decision redact|false-positive|accepted-risk|unreviewed [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]

Save a proposed decision for a finding from the latest scan.
Example: sherlock-cli propose --id FINDING_ID --decision redact
```

## `sherlock-cli plan --help`

```text
Usage: sherlock-cli plan create|show|list|delete [OPTIONS]

Use sherlock-cli plan COMMAND --help for command-specific usage.
```

## `sherlock-cli plan create --help`

```text
Usage: sherlock-cli plan create --ref FULL_REF [--ref FULL_REF ...] [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]

Create a reviewable plan from proposed decisions. Pinned binaries are required for an executable plan.
Example: sherlock-cli plan create --ref refs/heads/main
```

## `sherlock-cli plan show --help`

```text
Usage: sherlock-cli plan show PLAN_ID [--json]

Show a saved plan for review.
```

## `sherlock-cli plan list --help`

```text
Usage: sherlock-cli plan list [--repo PATH] [--json]

List saved plans for the repository.
```

## `sherlock-cli plan delete --help`

```text
Usage: sherlock-cli plan delete PLAN_ID [--repo PATH] [--json]

Delete a saved local plan.
```

## `sherlock-cli apply --help`

```text
Usage: sherlock-cli apply PLAN_ID --scanner-binary PATH --git-binary PATH [--trufflehog-binary PATH] [--repo PATH] [--yes] [--acknowledge-conflicts] [--json]

Apply an approved pinned plan and verify the resulting redacted branches.
```

## `sherlock-cli history --help`

```text
Usage: sherlock-cli history [OPERATION_ID] [--repo PATH] [--json]

List or inspect recorded operations.
```

## `sherlock-cli skill --help`

```text
Usage: sherlock-cli skill [reference investigation|planning|execution | install --project|--global]

Show, inspect, or install the bundled agent skill.
```

## `sherlock-cli skill reference --help`

```text
Usage: sherlock-cli skill [reference investigation|planning|execution | install --project|--global]

Show, inspect, or install the bundled agent skill.
```

## `sherlock-cli skill install --help`

```text
Usage: sherlock-cli skill [reference investigation|planning|execution | install --project|--global]

Show, inspect, or install the bundled agent skill.
```
