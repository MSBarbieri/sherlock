# Decision: Remove links between distinct secret values

Status: accepted; implementation pending.

## Decision and rationale

Remove the ability to manually link distinct detected values into a shared investigation. A link currently organizes findings but does not propagate classifications or cause linked values to be redacted. That benefit does not justify the interface, persistence, and conceptual complexity, or the possibility that users infer a stronger effect.

Keep automatic grouping by the same nonempty detected value. A finding belongs to its commit; branches containing that commit are determined by Git reachability, not by value links. Shared history does not require manual links.

## Required behavior

- Each investigation contains findings for one exact nonempty value. Findings without a usable value remain separate and retain their existing eligibility rules.
- Classification remains per finding. Bulk actions apply only to explicitly selected eligible findings, with existing failure reporting. Redaction still collects all distinct values with at least one finding marked Redact across the repository and applies them to selected refs. Exact-value grouping must not change that scope.
- Remove link and unlink controls, linked-value navigation and messaging, absent-link management, and loading or saving link edges. Previously saved edges must not merge investigations or influence history, branch inspection, review, or redaction.
- Preserve branch reachability and history inspection for the selected exact value, including shared commits across branches. Preserve repository-wide affected-ref and apply behavior.
- Preserve masking, reveal behavior, review persistence, verification, and historical completion behavior where it remains meaningful for a single value. Do not interpret a prior multi-value completion as proof that an individual value is complete or clean.

## Stored data and compatibility

The current `sherlock-reviews/src/links.rs` store contains more than edges: it also stores completion records and encrypted mirror aliases. Completion IDs are derived from linked components. Do not delete the store, keyring entry, lock, or shared dependencies merely because their names mention links.

Retain existing files and credentials without automatically deleting user data. Stop consulting legacy edges for grouping. Preserve existing completion records only where their original scope can be established as a single value; otherwise leave them in storage and do not present them as single-value completion. New completion records must be scoped to one exact value. Preserve mirror behavior that is still reachable and needed by the application, including existing aliases, or explicitly document any compatibility limitation discovered during implementation. Avoid logging or persisting raw secret values or scanner reports.

## Implementation and acceptance

1. Trace every consumer of linked groups and the shared store, including scan/reload, discovery, resolution, history, branch inspection, verification, completion, and mirror registration. Replace grouping with exact-value grouping and remove obsolete state, tasks, UI, and edge APIs. Keep the retained persistence responsibilities explicit and accurately named where practical.
2. Update current documentation and terminology, including `README.md`, `docs/investigation-workspace.md`, architecture and glossary where applicable. Remove claims that manual value links are available; retain accurate descriptions of any remaining credential-store or historical-record requirements.
3. Add or adapt focused tests to demonstrate: equal values group and distinct values stay separate even with legacy edges present; missing values stay separate; per-finding review and repository-wide redaction retain their scope; shared commit reachability remains correct; legacy single-value completion remains available where safely identifiable, while a multi-value completion is not attributed to an individual value; retained completion and mirror data survive reopening. Cover the actual legacy storage format rather than a newly invented fixture. Remove tests exclusively for removed linking behavior.
4. Run the relevant test suite and formatting/lint checks required by the repository. Report the checks performed, compatibility limitations, and any intentionally retained legacy data.

The work is complete when no user-facing or operational path uses manual links to connect distinct values, the preserved workflows above still work, and the relevant checks pass.
