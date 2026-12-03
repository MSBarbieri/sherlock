//! Git repository discovery and creation of isolated redacted mirrors.
mod history;
mod locations;
mod observation;
mod preview;
mod verification;
pub use history::{
    history_graph, history_graph_page, secret_history, GraphLine, HistoryCommit, SecretHistory,
    UnplacedFinding,
};
pub use locations::{exact_history_locations, ExactLocation};
pub use observation::{repository_snapshot, RefState, RepositorySnapshot, WorktreeState};
pub use preview::{
    compare_files, compare_recorded_files, preview_file, FileComparison, FilePreview,
};
pub use sherlock_rewrite::GitContext;
pub use verification::{verify_exact_values, verify_exact_values_using, VerifiedRef};

use sherlock_domain::Finding;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn run(program: &str, args: &[&str], dir: Option<&Path>) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("Could not start {program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

// Isolate history operations from concurrently modified replace refs and grafts.
// This is set on each child, never on the process-wide environment.
fn isolate_history(command: &mut Command) {
    command.args(["-c", "advice.graftFileDeprecated=false"]);
    command.env("GIT_NO_REPLACE_OBJECTS", "1");
    #[cfg(windows)]
    command.env("GIT_GRAFT_FILE", "NUL");
    #[cfg(not(windows))]
    command.env("GIT_GRAFT_FILE", "/dev/null");
}

fn run_history_inner(
    args: &[&str],
    dir: &Path,
    context: Option<&GitContext<'_>>,
) -> Result<String, String> {
    let mut command = context.map_or_else(|| Command::new("git"), GitContext::command);
    isolate_history(&mut command);
    command.args(args).current_dir(dir);
    let output = command
        .output()
        .map_err(|e| format!("Could not start git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Validate and canonicalize the root of a working tree or bare repository.
/// Subdirectories are rejected because scanners and mirror creation clone the
/// selected directory, and because review identities use the selected path.
pub fn open_repository(path: &Path) -> Result<PathBuf, String> {
    open_repository_inner(path, None)
}

/// Validate a repository root using a trusted Git context.
pub fn open_repository_using(path: &Path, context: &GitContext<'_>) -> Result<PathBuf, String> {
    open_repository_inner(path, Some(context))
}

/// Discover a working-tree root using a trusted Git context.
pub fn discover_repository_using(path: &Path, context: &GitContext<'_>) -> Result<PathBuf, String> {
    let root = run_history_inner(&["rev-parse", "--show-toplevel"], path, Some(context))?;
    open_repository_inner(
        Path::new(root.trim_end_matches(['\r', '\n'])),
        Some(context),
    )
}

/// Run a read-only Git command through the caller's context.
pub fn git_output_using(
    repo: &Path,
    args: &[&str],
    context: &GitContext<'_>,
) -> Result<String, String> {
    run_history_inner(args, repo, Some(context))
}

/// Locate the repository's own graft file independently of the isolated
/// subprocess environment's null graft override.
pub fn repository_graft_path_using(
    repo: &Path,
    context: &GitContext<'_>,
) -> Result<PathBuf, String> {
    let output = context
        .command()
        .current_dir(repo)
        .env_remove("GIT_GRAFT_FILE")
        .args(["rev-parse", "--git-path", "info/grafts"])
        .output()
        .map_err(|_| "Could not inspect repository graft path")?;
    if !output.status.success() {
        return Err("Could not inspect repository graft path".into());
    }
    let raw = String::from_utf8(output.stdout).map_err(|_| "Invalid repository graft path")?;
    let path = PathBuf::from(raw.trim_end_matches(['\r', '\n']));
    Ok(if path.is_absolute() {
        path
    } else {
        repo.join(path)
    })
}

fn open_repository_inner(path: &Path, context: Option<&GitContext<'_>>) -> Result<PathBuf, String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("Cannot open folder: {e}"))?;
    if !path.is_dir() {
        return Err("Choose a repository folder.".into());
    }
    let git = |args: &[&str]| match context {
        Some(context) => run_history_inner(args, &path, Some(context)),
        None => run("git", args, Some(&path)),
    };
    git(&["rev-parse", "--git-dir"]).map_err(|_| {
        "This folder is not a Git repository. Choose a repository folder.".to_owned()
    })?;
    let bare = git(&["rev-parse", "--is-bare-repository"])?;
    let flag = if bare.trim() == "true" {
        "--absolute-git-dir"
    } else {
        "--show-toplevel"
    };
    let root = git(&["rev-parse", flag])?;
    let root = PathBuf::from(root.trim_end_matches(['\r', '\n']))
        .canonicalize()
        .map_err(|e| format!("Cannot identify repository root: {e}"))?;
    if path != root {
        return Err(format!("Choose the repository root: {}", root.display()));
    }
    Ok(path)
}
pub fn fetch(repo: &Path) -> Result<String, String> {
    run("git", &["fetch", "--all", "--prune"], Some(repo))?;
    Ok("Fetched all remotes. Find containing branches again to refresh the list.".into())
}
pub fn branches(repo: &Path, commit: &str) -> Result<Vec<String>, String> {
    branches_inner(repo, commit, None)
}

fn branches_inner(
    repo: &Path,
    commit: &str,
    context: Option<&GitContext<'_>>,
) -> Result<Vec<String>, String> {
    if commit.is_empty() || !commit.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("The finding has no valid commit ID.".into());
    }
    let out = run_history_inner(
        &[
            "for-each-ref",
            "--format=%(refname)",
            "--contains",
            commit,
            "refs/heads",
            "refs/remotes",
        ],
        repo,
        context,
    )?;
    Ok(out
        .lines()
        .filter(|s| !s.ends_with("/HEAD"))
        .map(str::to_owned)
        .collect())
}

/// Find refs containing any identified occurrence among the supplied findings.
pub fn branches_for_findings(repo: &Path, findings: &[Finding]) -> Result<Vec<String>, String> {
    branches_for_findings_inner(repo, findings, None)
}

fn branches_for_findings_inner(
    repo: &Path,
    findings: &[Finding],
    context: Option<&GitContext<'_>>,
) -> Result<Vec<String>, String> {
    let mut refs = std::collections::BTreeSet::new();
    let mut found_commit = false;
    for finding in findings {
        if finding.commit.is_empty() {
            continue;
        }
        found_commit = true;
        refs.extend(branches_inner(repo, &finding.commit, context)?);
    }
    if !found_commit {
        return Err("No finding has a commit ID; affected branches cannot be determined.".into());
    }
    Ok(refs.into_iter().collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefSnapshot {
    pub name: String,
    pub tip: String,
}

pub fn snapshot_refs(repo: &Path, refs: &[String]) -> Result<Vec<RefSnapshot>, String> {
    snapshot_refs_inner(repo, refs, None)
}

/// Resolve refs using a caller-owned trusted Git executable and environment.
pub fn snapshot_refs_using(
    repo: &Path,
    refs: &[String],
    context: &GitContext<'_>,
) -> Result<Vec<RefSnapshot>, String> {
    snapshot_refs_inner(repo, refs, Some(context))
}

fn snapshot_refs_inner(
    repo: &Path,
    refs: &[String],
    context: Option<&GitContext<'_>>,
) -> Result<Vec<RefSnapshot>, String> {
    refs.iter()
        .map(|name| {
            let tip = run_history_inner(
                &["rev-parse", "--verify", &format!("{name}^{{commit}}")],
                repo,
                context,
            )?;
            Ok(RefSnapshot {
                name: name.clone(),
                tip: tip.trim().to_owned(),
            })
        })
        .collect()
}

pub fn rewrite(
    repo: &Path,
    destination: &Path,
    finding: &Finding,
    refs: &[String],
) -> Result<String, String> {
    rewrite_related(repo, destination, std::slice::from_ref(finding), refs)
}

/// Rewrite selected refs containing any known supplied occurrence.
pub fn rewrite_related(
    repo: &Path,
    destination: &Path,
    findings: &[Finding],
    refs: &[String],
) -> Result<String, String> {
    let snapshot = snapshot_refs(repo, refs)?;
    rewrite_related_at(repo, destination, findings, &snapshot)
}

pub fn rewrite_related_at(
    repo: &Path,
    destination: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
) -> Result<String, String> {
    Ok(rewrite_related_with_mapping(repo, destination, findings, snapshot)?.status)
}

pub struct PreparedHistory {
    pub status: String,
    pub commits: std::collections::HashMap<String, String>,
    pub refs: Vec<RefSnapshot>,
    /// Whether the local operation record was saved after creating refs.
    pub operation_record: OperationRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationRecord {
    NotApplicable,
    Saved(PathBuf),
    Failed,
}

pub fn rewrite_related_with_mapping(
    repo: &Path,
    destination: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
) -> Result<PreparedHistory, String> {
    rewrite_related_impl(repo, destination, findings, snapshot, false, None)
        .map_err(|error| error.to_string())
}

/// Create redacted branches in the source repository without moving existing refs.
pub fn apply_review_locally(
    repo: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
) -> Result<PreparedHistory, String> {
    apply_review_locally_reported(repo, findings, snapshot).map_err(|error| error.to_string())
}

/// A failure before publication, or an uncertain outcome after attempting the
/// Git ref transaction. In the latter case, inspect each intended ref before
/// retrying; an error must not be interpreted as proof that no refs exist.
#[derive(Debug)]
pub enum ApplyError {
    BeforePublication(String),
    PublicationUnknown { intended_refs: Vec<RefSnapshot> },
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforePublication(message) => f.write_str(message),
            Self::PublicationUnknown { .. } => f.write_str("Could not confirm whether output refs were created; inspect the repository before retrying."),
        }
    }
}

impl From<String> for ApplyError {
    fn from(message: String) -> Self {
        Self::BeforePublication(message)
    }
}
impl From<&str> for ApplyError {
    fn from(message: &str) -> Self {
        Self::BeforePublication(message.to_owned())
    }
}

/// Create local redacted branches and preserve structured publication status.
pub fn apply_review_locally_reported(
    repo: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
) -> Result<PreparedHistory, ApplyError> {
    rewrite_related_impl(repo, repo, findings, snapshot, true, None)
}

/// Create redacted refs using the same caller-owned Git context for every child.
pub fn apply_review_locally_reported_using(
    repo: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
    context: &GitContext<'_>,
) -> Result<PreparedHistory, ApplyError> {
    rewrite_related_impl(repo, repo, findings, snapshot, true, Some(context))
}

fn rewrite_related_impl(
    repo: &Path,
    destination: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
    local: bool,
    context: Option<&GitContext<'_>>,
) -> Result<PreparedHistory, ApplyError> {
    if run_history_inner(&["rev-parse", "--is-shallow-repository"], repo, context)?.trim() == "true"
    {
        return Err("This repository has incomplete shallow history; obtain complete history before preparing a rewrite.".into());
    }
    let refs: Vec<String> = snapshot.iter().map(|entry| entry.name.clone()).collect();
    let current = snapshot_refs_inner(repo, &refs, context)?;
    if current.iter().zip(snapshot).any(|(a, b)| a.tip != b.tip) {
        return Err(
            "A selected branch changed; find affected branches again before rewriting.".into(),
        );
    }
    findings.first().ok_or("No findings selected.")?;
    if refs.is_empty() {
        return Err("No containing branches selected.".into());
    }
    if findings
        .iter()
        .any(|f| f.secret.is_empty() || f.secret.as_bytes().contains(&0))
    {
        return Err("The detected value is empty or binary and cannot be redacted.".into());
    }
    if !local && destination.exists() {
        return Err("Destination already exists; choose a new path.".into());
    }
    let containing = branches_for_findings_inner(repo, findings, context)?;
    if refs.iter().any(|r| !containing.contains(r)) {
        return Err(
            "A selected branch no longer contains the finding; refresh the branch list.".into(),
        );
    }
    let source = repo.to_str().ok_or("Repository path is not UTF-8")?;
    let dest = destination
        .to_str()
        .ok_or("Destination path is not UTF-8")?;
    if !local {
        run(
            "git",
            &["clone", "--mirror", "--no-local", source, dest],
            None,
        )?;
    }
    let mut tips = Vec::new();
    let mut new_refs = Vec::new();
    let existing_refs = run_history_inner(
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
        destination,
        context,
    )?;
    let existing_refs: Vec<&str> = existing_refs.lines().collect();
    if local && existing_refs.contains(&"refs/heads/sherlock-redacted") {
        return Err("The branch sherlock-redacted prevents creating branches under sherlock-redacted/. Rename it and try again.".into());
    }
    for (i, source_ref) in refs.iter().enumerate() {
        let oid = run_history_inner(
            &["rev-parse", "--verify", &format!("{source_ref}^{{commit}}")],
            destination,
            context,
        )?;
        if oid.trim() != snapshot[i].tip {
            return Err("A selected branch changed while creating the mirror; inspect the destination and retry.".into());
        }
        let mut contained = false;
        for occurrence in findings.iter().filter(|f| !f.commit.is_empty()) {
            let mut present_command =
                context.map_or_else(|| Command::new("git"), GitContext::command);
            isolate_history(&mut present_command);
            let present = present_command
                .current_dir(destination)
                .args([
                    "cat-file",
                    "-e",
                    &format!("{}^{{commit}}", occurrence.commit),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|e| e.to_string())?;
            if !present.success() {
                continue;
            }
            let mut ancestry_command =
                context.map_or_else(|| Command::new("git"), GitContext::command);
            isolate_history(&mut ancestry_command);
            let status = ancestry_command
                .current_dir(destination)
                .args([
                    "merge-base",
                    "--is-ancestor",
                    &occurrence.commit,
                    oid.trim(),
                ])
                .status()
                .map_err(|e| e.to_string())?;
            match status.code() {
                Some(0) => {
                    contained = true;
                    break;
                }
                Some(1) => {}
                _ => return Err("Could not check a finding commit in the mirror.".into()),
            }
        }
        if !contained {
            return Err("A selected branch changed and no longer contains a known finding; refresh and retry.".into());
        }
        tips.push(oid.trim().to_owned());
        let original = source_ref
            .strip_prefix("refs/heads/")
            .or_else(|| source_ref.strip_prefix("refs/remotes/"))
            .ok_or("Unsupported source ref")?;
        let mut number = if local { 1 } else { i + 1 };
        loop {
            let name = if local {
                let (first, rest) = original.split_once('/').unwrap_or((original, ""));
                let first = if number == 1 {
                    first.to_owned()
                } else {
                    format!("{first}-{number}")
                };
                if rest.is_empty() {
                    format!("refs/heads/sherlock-redacted/{first}")
                } else {
                    format!("refs/heads/sherlock-redacted/{first}/{rest}")
                }
            } else {
                format!("refs/heads/sherlock/redacted-{number}")
            };
            let conflicts = |other: &str| {
                other == name
                    || other.starts_with(&format!("{name}/"))
                    || name.starts_with(&format!("{other}/"))
            };
            if !existing_refs.iter().any(|other| conflicts(other))
                && !new_refs.iter().any(|other: &String| conflicts(other))
            {
                new_refs.push(name);
                break;
            }
            number += 1;
        }
    }
    let mut values: Vec<&[u8]> = findings.iter().map(|f| f.secret.as_bytes()).collect();
    values.sort_unstable();
    values.dedup();
    let result = match context {
        Some(context) => sherlock_rewrite::redact_many_with_mapping_using(
            destination,
            &tips,
            &values,
            b"[REDACTED]",
            context,
        )?,
        None => {
            sherlock_rewrite::redact_many_with_mapping(destination, &tips, &values, b"[REDACTED]")?
        }
    };
    let rewritten = result.tips;
    let intended_refs: Vec<RefSnapshot> = new_refs
        .iter()
        .cloned()
        .zip(rewritten.iter().cloned())
        .map(|(name, tip)| RefSnapshot { name, tip })
        .collect();
    // Publish all new refs in one transaction, only after every object was written.
    use std::io::Write;
    use std::process::Stdio;
    let mut git_command = context.map_or_else(|| Command::new("git"), GitContext::command);
    isolate_history(&mut git_command);
    let mut command = git_command
        .args(["update-ref", "--stdin"])
        .current_dir(destination)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start git: {e}"))?;
    // Once transaction commands are sent, a pipe or wait failure cannot prove
    // whether Git committed. Preserve intended names and tips for recovery.
    let write_transaction = (|| -> Result<(), std::io::Error> {
        let mut input = command
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("Could not open git stdin"))?;
        writeln!(input, "start")?;
        if local {
            for entry in snapshot {
                writeln!(input, "verify {} {}", entry.name, entry.tip)?;
            }
        }
        for (name, id) in new_refs.iter().zip(&rewritten) {
            writeln!(input, "create {name} {id}")?;
        }
        writeln!(input, "prepare\ncommit")?;
        Ok(())
    })();
    if write_transaction.is_err() {
        let _ = command.wait_with_output();
        return Err(ApplyError::PublicationUnknown { intended_refs });
    }
    let output = command
        .wait_with_output()
        .map_err(|_| ApplyError::PublicationUnknown {
            intended_refs: intended_refs.clone(),
        })?;
    if !output.status.success() {
        return Err(ApplyError::PublicationUnknown { intended_refs });
    }
    let mapping = refs
        .iter()
        .zip(&new_refs)
        .map(|(a, b)| format!("{a} → {b}"))
        .collect::<Vec<_>>()
        .join("\n");
    let unchanged: Vec<&str> = refs
        .iter()
        .zip(tips.iter().zip(&rewritten))
        .filter_map(|(name, (old, new))| (old == new).then_some(name.as_str()))
        .collect();
    let note = if unchanged.is_empty() {
        String::new()
    } else {
        format!("\nUnchanged selected refs (no supported replacement was made): {}. These branches may still contain the value.\n", unchanged.join(", "))
    };
    let output_refs = new_refs
        .into_iter()
        .zip(rewritten)
        .map(|(name, tip)| RefSnapshot { name, tip })
        .collect();
    let (state_note, operation_record) = if local {
        let state = snapshot
            .iter()
            .zip(&output_refs)
            .map(|(source, output): (&RefSnapshot, &RefSnapshot)| {
                format!(
                    "source {} {}\noutput {} {}\n",
                    source.name, source.tip, output.name, output.tip
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let recorded = (|| -> Result<PathBuf, String> {
            let git_dir = match context {
                Some(context) => {
                    run_history_inner(&["rev-parse", "--absolute-git-dir"], repo, Some(context))?
                }
                None => run("git", &["rev-parse", "--absolute-git-dir"], Some(repo))?,
            };
            let state_dir = PathBuf::from(git_dir.trim())
                .join("sherlock")
                .join("apply-results");
            std::fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_nanos();
            let path = state_dir.join(format!("{stamp}.txt"));
            std::fs::write(&path, format!("Sherlock apply result v1\n{state}"))
                .map_err(|e| e.to_string())?;
            Ok(path)
        })();
        match recorded {
            Ok(path) => (format!("\nApply result: {}", path.display()), OperationRecord::Saved(path)),
            Err(error) => (format!("\nWarning: branches were created, but the apply result could not be saved: {error}"), OperationRecord::Failed),
        }
    } else {
        (String::new(), OperationRecord::NotApplicable)
    };
    let location = if local {
        "Created local redacted branches"
    } else {
        "Prepared mirror"
    };
    Ok(PreparedHistory { status: format!("{location} in {}:\n{mapping}\n{note}{state_note}\nOriginal refs still contain the secret. Verify the new branches before sharing or pushing.", destination.display()), commits: result.commits, refs: output_refs, operation_record })
}

pub fn suggested_destination(repo: &Path) -> PathBuf {
    let name = repo.file_name().unwrap_or_default().to_string_lossy();
    repo.with_file_name(format!("{name}-sherlock.git"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sherlock_domain::Review;

    #[cfg(unix)]
    #[test]
    fn trusted_apply_does_not_run_repository_reference_transaction_hook() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let home = temp.path().join("home");
        let hooks = temp.path().join("hooks");
        let marker = temp.path().join("hook-ran");
        std::fs::create_dir(&repo).unwrap();
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&hooks).unwrap();
        run("git", &["init", "-q"], Some(&repo)).unwrap();
        std::fs::write(repo.join("secret.txt"), "synthetic-hook-test-secret").unwrap();
        run("git", &["add", "secret.txt"], Some(&repo)).unwrap();
        run(
            "git",
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "fixture",
            ],
            Some(&repo),
        )
        .unwrap();
        let hook = hooks.join("reference-transaction");
        std::fs::write(
            &hook,
            format!("#!/bin/sh\nprintf ran > '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();
        run(
            "git",
            &["config", "core.hooksPath", hooks.to_str().unwrap()],
            Some(&repo),
        )
        .unwrap();
        // Prove this fixture actually triggers the custom hook under ordinary Git.
        run(
            "git",
            &["update-ref", "refs/heads/hook-probe", "HEAD"],
            Some(&repo),
        )
        .unwrap();
        assert!(marker.exists());
        std::fs::remove_file(&marker).unwrap();

        let git = if Path::new("/opt/homebrew/bin/git").exists() {
            PathBuf::from("/opt/homebrew/bin/git")
                .canonicalize()
                .unwrap()
        } else {
            PathBuf::from("/usr/bin/git")
        };
        let context = GitContext::new(&git, &home).unwrap();
        let branch = git_output_using(&repo, &["symbolic-ref", "HEAD"], &context).unwrap();
        let refs = snapshot_refs_using(&repo, &[branch.trim().to_owned()], &context).unwrap();
        let finding = Finding {
            scanner: "test",
            rule: "rule".into(),
            file: "secret.txt".into(),
            commit: refs[0].tip.clone(),
            line: "1".into(),
            secret: "synthetic-hook-test-secret".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let result =
            apply_review_locally_reported_using(&repo, &[finding], &refs, &context).unwrap();
        assert_eq!(result.refs.len(), 1);
        assert!(
            !marker.exists(),
            "trusted apply must not execute repository hooks"
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_git_context_child() {
        let Some(repo) = std::env::var_os("SHERLOCK_CONTEXT_TEST_REPO") else {
            return;
        };
        let repo = PathBuf::from(repo);
        let git = PathBuf::from(std::env::var_os("SHERLOCK_CONTEXT_TEST_GIT").unwrap());
        let home = PathBuf::from(std::env::var_os("SHERLOCK_CONTEXT_TEST_HOME").unwrap());
        let context = GitContext::new(&git, &home).unwrap();
        assert_eq!(
            discover_repository_using(&repo, &context).unwrap(),
            repo.canonicalize().unwrap()
        );
        let branch = git_output_using(&repo, &["symbolic-ref", "HEAD"], &context)
            .unwrap()
            .trim()
            .to_owned();
        let refs = snapshot_refs_using(&repo, &[branch], &context).unwrap();
        let finding = Finding {
            scanner: "test",
            rule: "rule".into(),
            file: "secret.txt".into(),
            commit: refs[0].tip.clone(),
            line: "1".into(),
            secret: "synthetic-secret-for-context-test".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let result =
            apply_review_locally_reported_using(&repo, &[finding], &refs, &context).unwrap();
        assert_eq!(result.refs.len(), 1);
        let checks = verify_exact_values_using(
            &repo,
            &result.refs,
            &[b"synthetic-secret-for-context-test"],
            &context,
        )
        .unwrap();
        assert!(checks[0].matching_blobs.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn explicit_context_ignores_poisoned_ambient_path() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let home = temp.path().join("home");
        let bin = temp.path().join("bin");
        std::fs::create_dir(&repo).unwrap();
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&bin).unwrap();
        let git = if Path::new("/opt/homebrew/bin/git").exists() {
            PathBuf::from("/opt/homebrew/bin/git")
                .canonicalize()
                .unwrap()
        } else {
            PathBuf::from("/usr/bin/git")
        };
        let invoke = |args: &[&str]| {
            let output = Command::new(&git)
                .current_dir(&repo)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        invoke(&["init", "-q"]);
        std::fs::write(repo.join("secret.txt"), "synthetic-secret-for-context-test").unwrap();
        invoke(&["add", "secret.txt"]);
        invoke(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "fixture",
        ]);
        let marker = temp.path().join("ambient-git-used");
        let wrapper = bin.join("git");
        std::fs::write(
            &wrapper,
            format!("#!/bin/sh\ntouch '{}'\nexit 97\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::explicit_git_context_child",
                "--nocapture",
            ])
            .env("PATH", &bin)
            .env("SHERLOCK_CONTEXT_TEST_REPO", &repo)
            .env("SHERLOCK_CONTEXT_TEST_GIT", &git)
            .env("SHERLOCK_CONTEXT_TEST_HOME", &home)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!marker.exists(), "an operation used ambient Git");
    }
    #[test]
    fn prepares_separate_redacted_history() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("source");
        std::fs::create_dir(&repo).unwrap();
        run("git", &["init", "-q"], Some(&repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(&repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(&repo)).unwrap();
        std::fs::write(repo.join("config.txt"), "token=example-secret-value\n").unwrap();
        run("git", &["add", "."], Some(&repo)).unwrap();
        run("git", &["commit", "-qm", "fixture"], Some(&repo)).unwrap();
        let commit = run("git", &["rev-parse", "HEAD"], Some(&repo))
            .unwrap()
            .trim()
            .to_owned();
        let refs = branches(&repo, &commit).unwrap();
        let f = Finding {
            scanner: "test",
            rule: String::new(),
            file: "config.txt".into(),
            commit,
            line: "1".into(),
            secret: "example-secret-value".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let destination = temp.path().join("output.git");
        rewrite(&repo, &destination, &f, &refs).unwrap();
        let redacted = run(
            "git",
            &["show", "refs/heads/sherlock/redacted-1:config.txt"],
            Some(&destination),
        )
        .unwrap();
        assert_eq!(redacted, "token=[REDACTED]\n");
        let original = std::fs::read_to_string(repo.join("config.txt")).unwrap();
        assert_eq!(original, "token=example-secret-value\n");
    }
    #[test]
    fn local_apply_redacts_multiple_values_in_one_output_branch() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        run("git", &["init", "-q"], Some(repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(repo)).unwrap();
        std::fs::write(repo.join("config"), "first=secret-one\nsecond=secret-two\n").unwrap();
        run("git", &["add", "config"], Some(repo)).unwrap();
        run("git", &["commit", "-qm", "fixture"], Some(repo)).unwrap();
        let commit = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        let refs = snapshot_refs(repo, &branches(repo, &commit).unwrap()).unwrap();
        let finding = Finding {
            scanner: "test",
            rule: String::new(),
            file: "config".into(),
            commit,
            line: "1".into(),
            secret: "secret-one".into(),
            evidence: vec![],
            review: Review::Redact,
        };
        let mut other = finding.clone();
        other.secret = "secret-two".into();
        let result = apply_review_locally(repo, &[finding, other], &refs).unwrap();
        assert_eq!(result.refs.len(), 1);
        assert_eq!(
            run(
                "git",
                &["show", &format!("{}:config", result.refs[0].name)],
                Some(repo)
            )
            .unwrap(),
            "first=[REDACTED]\nsecond=[REDACTED]\n"
        );
    }
    #[test]
    fn local_apply_reports_created_refs_when_operation_record_fails() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        run("git", &["init", "-q"], Some(repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(repo)).unwrap();
        std::fs::write(repo.join("config"), "token=synthetic-secret").unwrap();
        run("git", &["add", "config"], Some(repo)).unwrap();
        run("git", &["commit", "-qm", "fixture"], Some(repo)).unwrap();
        let commit = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        let refs = snapshot_refs(repo, &branches(repo, &commit).unwrap()).unwrap();
        let finding = Finding {
            scanner: "test",
            rule: String::new(),
            file: "config".into(),
            commit,
            line: "1".into(),
            secret: "synthetic-secret".into(),
            evidence: vec![],
            review: Review::Redact,
        };
        // A non-directory prevents operation-record creation even as a privileged user.
        std::fs::write(repo.join(".git/sherlock"), "block records").unwrap();
        let result = apply_review_locally_reported(repo, &[finding], &refs).unwrap();
        assert_eq!(result.operation_record, OperationRecord::Failed);
        assert_eq!(result.refs.len(), 1);
        assert_eq!(
            run("git", &["rev-parse", &result.refs[0].name], Some(repo))
                .unwrap()
                .trim(),
            result.refs[0].tip
        );
        assert!(result.status.contains("branches were created"));
    }
    #[test]
    fn finding_branch_reachability_ignores_local_grafts() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        run("git", &["init", "-q"], Some(repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(repo)).unwrap();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "first"],
            Some(repo),
        )
        .unwrap();
        let first = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "second"],
            Some(repo),
        )
        .unwrap();
        let second = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        std::fs::write(repo.join(".git/info/grafts"), format!("{second}\n")).unwrap();
        assert_eq!(
            run("git", &["rev-list", "--count", "HEAD"], Some(repo))
                .unwrap()
                .trim(),
            "1"
        );
        assert!(!branches(repo, &first).unwrap().is_empty());
    }
    #[test]
    fn finding_branch_reachability_ignores_replace_refs() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        run("git", &["init", "-q"], Some(repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(repo)).unwrap();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "first"],
            Some(repo),
        )
        .unwrap();
        let first = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "second"],
            Some(repo),
        )
        .unwrap();
        let second = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        run("git", &["replace", &second, &first], Some(repo)).unwrap();
        assert_eq!(
            run("git", &["rev-list", "--count", "HEAD"], Some(repo))
                .unwrap()
                .trim(),
            "1"
        );
        assert!(!branches(repo, &first).unwrap().is_empty());
    }
    #[test]
    fn local_apply_creates_new_refs_and_records_state_without_moving_original() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        run("git", &["init", "-q"], Some(repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(repo)).unwrap();
        std::fs::write(repo.join("config"), "token=example-secret-value\n").unwrap();
        run("git", &["add", "config"], Some(repo)).unwrap();
        run("git", &["commit", "-qm", "fixture"], Some(repo)).unwrap();
        let commit = run("git", &["rev-parse", "HEAD"], Some(repo))
            .unwrap()
            .trim()
            .to_owned();
        let names = branches(repo, &commit).unwrap();
        let refs = snapshot_refs(repo, &names).unwrap();
        let finding = Finding {
            scanner: "test",
            rule: String::new(),
            file: "config".into(),
            commit: commit.clone(),
            line: "1".into(),
            secret: "example-secret-value".into(),
            evidence: vec![],
            review: Review::Redact,
        };
        let result = apply_review_locally(repo, &[finding.clone()], &refs).unwrap();
        let original_name = refs[0].name.strip_prefix("refs/heads/").unwrap();
        assert_eq!(
            result.refs[0].name,
            format!("refs/heads/sherlock-redacted/{original_name}")
        );
        let second = apply_review_locally(repo, &[finding], &refs).unwrap();
        assert_eq!(
            second.refs[0].name,
            format!("refs/heads/sherlock-redacted/{original_name}-2")
        );
        assert_eq!(
            run("git", &["rev-parse", "HEAD"], Some(repo))
                .unwrap()
                .trim(),
            commit
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("config")).unwrap(),
            "token=example-secret-value\n"
        );
        assert_eq!(
            run(
                "git",
                &["show", &format!("{}:config", result.refs[0].name)],
                Some(repo)
            )
            .unwrap(),
            "token=[REDACTED]\n"
        );
        let state_dir = repo.join(".git/sherlock/apply-results");
        let state = std::fs::read_dir(state_dir)
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .find(|state| state.contains(&result.refs[0].tip))
            .unwrap();
        assert!(state.contains(&commit));
        assert!(state.contains(&result.refs[0].tip));
        assert!(!state.contains("example-secret-value"));
    }
    #[test]
    fn rewrites_refs_containing_different_occurrences_together() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("source");
        std::fs::create_dir(&repo).unwrap();
        run("git", &["init", "-q"], Some(&repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(&repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(&repo)).unwrap();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "base"],
            Some(&repo),
        )
        .unwrap();
        run("git", &["checkout", "-qb", "one"], Some(&repo)).unwrap();
        std::fs::write(repo.join("one.txt"), "example-secret-value").unwrap();
        run("git", &["add", "one.txt"], Some(&repo)).unwrap();
        run("git", &["commit", "-qm", "first occurrence"], Some(&repo)).unwrap();
        let first = run("git", &["rev-parse", "HEAD"], Some(&repo))
            .unwrap()
            .trim()
            .to_owned();
        run("git", &["checkout", "-qb", "two", "HEAD^"], Some(&repo)).unwrap();
        std::fs::write(repo.join("two.txt"), "example-secret-value").unwrap();
        run("git", &["add", "two.txt"], Some(&repo)).unwrap();
        run("git", &["commit", "-qm", "second occurrence"], Some(&repo)).unwrap();
        let second = run("git", &["rev-parse", "HEAD"], Some(&repo))
            .unwrap()
            .trim()
            .to_owned();
        let make = |commit: String| Finding {
            scanner: "test",
            rule: String::new(),
            file: String::new(),
            commit,
            line: String::new(),
            secret: "example-secret-value".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let findings = vec![make(first), make(second)];
        let refs = branches_for_findings(&repo, &findings).unwrap();
        assert_eq!(refs, vec!["refs/heads/one", "refs/heads/two"]);
        let destination = temp.path().join("output.git");
        rewrite_related(&repo, &destination, &findings, &refs).unwrap();
        for (name, file) in [("redacted-1", "one.txt"), ("redacted-2", "two.txt")] {
            let spec = format!("refs/heads/sherlock/{name}:{file}");
            assert_eq!(
                run("git", &["show", &spec], Some(&destination)).unwrap(),
                "[REDACTED]"
            );
        }
        let parent1 = run(
            "git",
            &["rev-parse", "refs/heads/sherlock/redacted-1^"],
            Some(&destination),
        )
        .unwrap();
        let parent2 = run(
            "git",
            &["rev-parse", "refs/heads/sherlock/redacted-2^"],
            Some(&destination),
        )
        .unwrap();
        assert_eq!(parent1, parent2);
    }
    #[test]
    fn refuses_to_rewrite_when_selected_branch_tip_changes() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("source");
        std::fs::create_dir(&repo).unwrap();
        run("git", &["init", "-q"], Some(&repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(&repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(&repo)).unwrap();
        std::fs::write(repo.join("secret.txt"), "example-secret-value").unwrap();
        run("git", &["add", "secret.txt"], Some(&repo)).unwrap();
        run("git", &["commit", "-qm", "fixture"], Some(&repo)).unwrap();
        let commit = run("git", &["rev-parse", "HEAD"], Some(&repo))
            .unwrap()
            .trim()
            .to_owned();
        let finding = Finding {
            scanner: "test",
            rule: String::new(),
            file: "secret.txt".into(),
            commit,
            line: "1".into(),
            secret: "example-secret-value".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let refs = branches_for_findings(&repo, std::slice::from_ref(&finding)).unwrap();
        let snapshot = snapshot_refs(&repo, &refs).unwrap();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "later commit"],
            Some(&repo),
        )
        .unwrap();
        let destination = temp.path().join("output.git");
        assert!(rewrite_related_at(&repo, &destination, &[finding], &snapshot).is_err());
        assert!(!destination.exists());
    }
    #[test]
    fn reports_selected_branch_that_was_not_changed() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("source");
        std::fs::create_dir(&repo).unwrap();
        run("git", &["init", "-q"], Some(&repo)).unwrap();
        run(
            "git",
            &["config", "user.email", "test@example.com"],
            Some(&repo),
        )
        .unwrap();
        run("git", &["config", "user.name", "Test"], Some(&repo)).unwrap();
        run(
            "git",
            &["commit", "--allow-empty", "-qm", "base"],
            Some(&repo),
        )
        .unwrap();
        run("git", &["checkout", "-qb", "text"], Some(&repo)).unwrap();
        std::fs::write(repo.join("text"), b"example-secret-value").unwrap();
        run("git", &["add", "text"], Some(&repo)).unwrap();
        run("git", &["commit", "-qm", "text"], Some(&repo)).unwrap();
        let text_commit = run("git", &["rev-parse", "HEAD"], Some(&repo))
            .unwrap()
            .trim()
            .to_owned();
        run("git", &["checkout", "-qb", "binary", "HEAD^"], Some(&repo)).unwrap();
        std::fs::write(repo.join("binary"), b"\0example-secret-value").unwrap();
        run("git", &["add", "binary"], Some(&repo)).unwrap();
        run("git", &["commit", "-qm", "binary"], Some(&repo)).unwrap();
        let binary_commit = run("git", &["rev-parse", "HEAD"], Some(&repo))
            .unwrap()
            .trim()
            .to_owned();
        let make = |commit: String| Finding {
            scanner: "test",
            rule: String::new(),
            file: String::new(),
            commit,
            line: String::new(),
            secret: "example-secret-value".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let findings = vec![make(text_commit), make(binary_commit)];
        let refs = branches_for_findings(&repo, &findings).unwrap();
        let status =
            rewrite_related(&repo, &temp.path().join("output.git"), &findings, &refs).unwrap();
        assert!(status.contains("Unchanged"));
        assert!(status.contains("refs/heads/binary"));
    }
}
