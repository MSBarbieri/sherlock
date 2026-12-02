# Sherlock CLI

The CLI is under development alongside the desktop application. It currently supports scanning committed repository history, reviewing masked results, saving proposed decisions, creating and showing local plan previews, and displaying or installing its bundled agent skill. It does not yet apply redactions; use the desktop workflow for existing redaction operations.

Build and run the CLI from this workspace with `cargo run -p sherlock-cli -- --help`. The desktop remains the default for `cargo run`.

Use `scan` from a repository or pass `--repo PATH`. Sherlock selects the available supported scanners by default; `--scanner gitleaks`, `--scanner trufflehog`, or `--scanner both` chooses explicitly. `--json` produces structured output. Values are masked by default; `--explicit` reveals them in that command's output, including JSON. Terminal output and agent tool results may be recorded, and paths and metadata can be sensitive even when values are masked.

For a fixed Gitleaks profile, pass both `--scanner-binary PATH` and `--git-binary PATH` to `scan`, `propose`, and `plan create`. Choose trusted direct native Gitleaks and Git executables; scripts and known package-manager shims are rejected, but native launchers cannot be identified reliably. Sherlock snapshots both executables and scans a private Git mirror using built-in rules without repository custom rules, ignore files, or inline allow comments. This differs from ordinary scans. Source clone configuration, Git helper programs, dynamically loaded libraries, and the runtime remain trust boundaries. Keep using the same binaries for all three commands. Shallow and partial/promisor repositories are unsupported by the isolated profile.

The private mirror contains sensitive repository history and is removed after normal completion. Abrupt termination or a crash may leave its temporary files on disk; protect and clean the system temporary directory according to your environment's practices.

A complete finding has an opaque, repository-local ID. `propose --id ID --decision redact|false-positive|accepted-risk|unreviewed` rescans before saving a proposal. Proposals are stored separately from the accepted review decisions shared with the desktop; a proposal does not change history. IDs and proposals are stored in the platform's local application data directory. Moving the repository or losing its local identity key prevents matching old IDs.

After proposing decisions, `plan create --ref refs/heads/main` creates a local plan preview for the selected full branch ref; repeat `--ref` for additional branches. Use `plan show PLAN_ID` to inspect it later. Plans include source tips and summaries, omit raw detected values, and cannot yet be applied through the CLI. Their paths, branch names, and other metadata can still be sensitive. The current preview requires complete finding identities and explicit proposals for accepted desktop reviews.

Use `plan list` to list plan identifiers for the current repository, and `plan delete PLAN_ID` to remove a saved plan explicitly. Both accept `--repo PATH` and `--json`. Listing includes older plan formats so they can be cleaned up; invalid or tampered plan files cause an error rather than being silently skipped. Deleting a plan does not remove accepted reviews or investigation proposals.

Plans now bind the complete set of identified findings, keyed scanner-evidence fingerprints, and accepted reviews; previews created by earlier plan formats must be regenerated. CLI apply remains disabled while Git execution and repository configuration are isolated. A fresh scan and matching findings alone cannot establish that scanner coverage stayed the same.

Use `skill` to print the bundled agent guidance and `skill install --project` or `skill install --global` to install it. Installation refuses to overwrite an existing skill. Refer to `--help` for the currently available interface; planned functionality is described in [the design](cli-and-agent-design.md).
