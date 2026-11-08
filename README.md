# Sherlock

<img src="assets/icons/sherlock-256.png" alt="Sherlock logo" width="128">

Sherlock is a local desktop workspace for reviewing potential repository secrets and preparing redacted Git branches. It uses Rust and egui, with a thin interface over scanner and Git operations.

The app icon appears in the Dock or taskbar, and the in-app logo adapts to light and dark themes. Logo assets in multiple sizes are available in `assets/icons`.

## Architecture

The workspace separates the finding model, scanner adapters, review storage, Git operations, history rewriting, and desktop interface. See [Architecture](docs/architecture.md) for the crate responsibilities and their interfaces.

## Requirements

- Rust and Cargo
- Git
- [Gitleaks](https://github.com/gitleaks/gitleaks) and/or [TruffleHog](https://github.com/trufflesecurity/trufflehog) on `PATH`

Run `cargo run --release`.

## Workflow

On the opening screen, **Recent projects** provides quick access to the last eight successfully opened repositories. The list is saved locally between launches and ordered by most recent use. If a repository has moved or is unavailable, reopening it reports an error; choose its new folder to open it again.

1. Open a local Git repository to start a project workspace, and Sherlock automatically scans committed history with the selected scanner or scanners. It watches local Git refs and queues a new history scan after they change; manual scans remain available. Uncommitted worktree changes are detected but are not scanned. The selected project stays open throughout the investigation; use **Switch repository** to start a fresh project session. Matching reports with the same commit, path, line, and detected value are grouped; ambiguous reports remain separate. Findings and secret values remain in memory; values are masked in the interface. Exact detected values are grouped for review; you can also link or unlink distinct detected values. Classifications remain specific to each finding and default to potential secrets; you can mark false positives or accepted risks. Review decisions are stored locally across scans and restarts using a hash of the repository path, location, and detected value; raw reports and values are not written to the review file. Reports missing identifying fields cannot be marked. Related-value links use repository-scoped keyed identifiers and a key stored in the system credential store; raw values are not stored in the links file. Keep the credential-store key with your backups: losing it makes saved links unavailable. Saved links can also be inspected and removed when a value is not reported in the current scan; its value is not recoverable from the saved link.
2. Fetch remotes when needed, select a finding, and use the review navigation to inspect evidence and history, manage linked values, or find affected branches across all values marked Redact. The resolution page can list scanner-reported occurrence commits and the refs containing them; it does not infer moves or disappearance. Fetch can change local remote-tracking refs and prune stale ones.
3. Confirming a review saves the finding decision; it does not change repository history. Find affected refs, choose which to include, and open **Review apply plan**. Applying the plan creates new `sherlock-redacted/<original-branch>` branches in the same repository. Remote-tracking refs include the remote name, and a numeric suffix avoids name collisions. Existing branches and the working tree remain unchanged; nothing is pushed. All distinct values with a finding marked Redact are replaced throughout each selected output branch’s history; one output branch is created per source branch. Conflicting classifications are shown for acknowledgement. The Git directory stores an apply result in `sherlock/apply-results` with the source and output refs and commit IDs; it does not store the secret value and is an operation record, not a Terraform-style reconciliation state.
4. Sherlock checks each included exact value in reachable file blobs at the recorded output tips and reruns the selected scanner on each output branch. Review those checks before sharing or pushing. Original refs and objects remain sensitive, and rewriting history does not revoke credentials; rotate them separately.

## Current limitations

This is an early local workflow, not an automated remediation guarantee. Scanners have their own coverage and may miss secrets. The built-in `sherlock-rewrite` crate handles literal replacements in text blobs, including multiline values. It is purpose-built for this workflow and does not implement all of git-filter-repo’s features. Linked variants are included only when at least one finding for that exact value is marked Redact. Findings without a commit cannot identify affected branches. Git LFS, submodules, binary files (blobs containing a NUL byte), commit/tag messages, encoded variants, and provider-side pull requests or caches are not remediated. The exact-value check covers reachable file blobs, including binary blobs, but excludes commit/tag messages, LFS payloads, submodule repositories, and unselected refs; it rejects shallow repositories and repositories with Git grafts. Scanner results depend on the scanner’s own history and detection coverage. Rewriting changes commit IDs; signatures and embedded merge tags are removed from rewritten commits because they are no longer valid. Review repository policy and coordinate any eventual force push. A failed apply can leave unreferenced Git objects behind. TruffleHog credential verification is disabled. Scan reports are temporarily written to a private temporary file by Gitleaks and removed after the scan.
