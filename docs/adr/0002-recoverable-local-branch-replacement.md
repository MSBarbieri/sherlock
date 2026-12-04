# Replace local branches separately from apply, with recovery references

Apply creates and verifies redacted branches without moving source branches. A separate, explicitly confirmed replacement may move local source branches to verified output tips, using recorded mappings and retained recovery references; restore and cleanup remain separate deliberate actions. Sherlock fetches relevant remotes for freshness but never pushes or integrates remote changes automatically. The recovery references intentionally retain old, potentially secret-containing history until explicitly removed, trading immediate local erasure for reliable recovery.

All selected refs and their recovery refs must update atomically. A checked-out working tree requires a separate update, so interrupted state must be recorded and recoverable; no atomicity is claimed across Git refs and filesystem changes.
