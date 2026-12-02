# Sherlock CLI

The CLI is under development alongside the desktop application. It currently supports scanning committed repository history, reviewing masked results, saving proposed decisions, creating and showing local plan previews, and displaying or installing its bundled agent skill. It does not yet apply redactions; use the desktop workflow for existing redaction operations.

Build and run the CLI from this workspace with `cargo run -p sherlock-cli -- --help`. The desktop remains the default for `cargo run`.

Use `scan` from a repository or pass `--repo PATH`. Sherlock selects the available supported scanners by default; `--scanner gitleaks`, `--scanner trufflehog`, or `--scanner both` chooses explicitly. `--json` produces structured output. Values are masked by default; `--explicit` reveals them in that command's output, including JSON. Terminal output and agent tool results may be recorded, and paths and metadata can be sensitive even when values are masked.

A complete finding has an opaque, repository-local ID. `propose --id ID --decision redact|false-positive|accepted-risk|unreviewed` rescans before saving a proposal. Proposals are stored separately from the accepted review decisions shared with the desktop; a proposal does not change history. IDs and proposals are stored in the platform's local application data directory. Moving the repository or losing its local identity key prevents matching old IDs.

After proposing decisions, `plan create --ref refs/heads/main` creates a local plan preview for the selected full branch ref; repeat `--ref` for additional branches. Use `plan show PLAN_ID` to inspect it later. Plans include source tips and summaries, omit raw detected values, and cannot yet be applied through the CLI. Their paths, branch names, and other metadata can still be sensitive. The current preview requires complete finding identities and explicit proposals for accepted desktop reviews.

Plans now bind the complete set of identified findings and accepted reviews; previews created by the earlier plan format must be regenerated. CLI apply remains disabled while scanner executable and effective configuration pinning is implemented. A fresh scan and matching findings alone cannot establish that scanner coverage stayed the same.

Use `skill` to print the bundled agent guidance and `skill install --project` or `skill install --global` to install it. Installation refuses to overwrite an existing skill. Refer to `--help` for the currently available interface; planned functionality is described in [the design](cli-and-agent-design.md).
