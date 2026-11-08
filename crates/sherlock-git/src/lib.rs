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
pub use verification::{verify_exact_values, VerifiedRef};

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

/// Validate and canonicalize the root of a working tree or bare repository.
/// Subdirectories are rejected because scanners and mirror creation clone the
/// selected directory, and because review identities use the selected path.
pub fn open_repository(path: &Path) -> Result<PathBuf, String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("Cannot open folder: {e}"))?;
    if !path.is_dir() {
        return Err("Choose a repository folder.".into());
    }
    run("git", &["rev-parse", "--git-dir"], Some(&path)).map_err(|_| {
        "This folder is not a Git repository. Choose a repository folder.".to_owned()
    })?;
    let bare = run("git", &["rev-parse", "--is-bare-repository"], Some(&path))?;
    let flag = if bare.trim() == "true" {
        "--absolute-git-dir"
    } else {
        "--show-toplevel"
    };
    let root = run("git", &["rev-parse", flag], Some(&path))?;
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
    if commit.is_empty() || !commit.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("The finding has no valid commit ID.".into());
    }
    let out = run(
        "git",
        &[
            "for-each-ref",
            "--format=%(refname)",
            "--contains",
            commit,
            "refs/heads",
            "refs/remotes",
        ],
        Some(repo),
    )?;
    Ok(out
        .lines()
        .filter(|s| !s.ends_with("/HEAD"))
        .map(str::to_owned)
        .collect())
}

/// Find refs containing any identified occurrence among the supplied findings.
pub fn branches_for_findings(repo: &Path, findings: &[Finding]) -> Result<Vec<String>, String> {
    let mut refs = std::collections::BTreeSet::new();
    let mut found_commit = false;
    for finding in findings {
        if finding.commit.is_empty() {
            continue;
        }
        found_commit = true;
        refs.extend(branches(repo, &finding.commit)?);
    }
    if !found_commit {
        return Err("No finding has a commit ID; affected branches cannot be determined.".into());
    }
    Ok(refs.into_iter().collect())
}

#[derive(Clone)]
pub struct RefSnapshot {
    pub name: String,
    pub tip: String,
}

pub fn snapshot_refs(repo: &Path, refs: &[String]) -> Result<Vec<RefSnapshot>, String> {
    refs.iter()
        .map(|name| {
            let tip = run(
                "git",
                &["rev-parse", "--verify", &format!("{name}^{{commit}}")],
                Some(repo),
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
}

pub fn rewrite_related_with_mapping(
    repo: &Path,
    destination: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
) -> Result<PreparedHistory, String> {
    rewrite_related_impl(repo, destination, findings, snapshot, false)
}

/// Create redacted branches in the source repository without moving existing refs.
pub fn apply_review_locally(
    repo: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
) -> Result<PreparedHistory, String> {
    rewrite_related_impl(repo, repo, findings, snapshot, true)
}

fn rewrite_related_impl(
    repo: &Path,
    destination: &Path,
    findings: &[Finding],
    snapshot: &[RefSnapshot],
    local: bool,
) -> Result<PreparedHistory, String> {
    if run("git", &["rev-parse", "--is-shallow-repository"], Some(repo))?.trim() == "true" {
        return Err("This repository has incomplete shallow history; obtain complete history before preparing a rewrite.".into());
    }
    let refs: Vec<String> = snapshot.iter().map(|entry| entry.name.clone()).collect();
    let current = snapshot_refs(repo, &refs)?;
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
    let containing = branches_for_findings(repo, findings)?;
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
    let existing_refs = run(
        "git",
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
        Some(destination),
    )?;
    let existing_refs: Vec<&str> = existing_refs.lines().collect();
    if local && existing_refs.contains(&"refs/heads/sherlock-redacted") {
        return Err("The branch sherlock-redacted prevents creating branches under sherlock-redacted/. Rename it and try again.".into());
    }
    for (i, source_ref) in refs.iter().enumerate() {
        let oid = run(
            "git",
            &["rev-parse", "--verify", &format!("{source_ref}^{{commit}}")],
            Some(destination),
        )?;
        if oid.trim() != snapshot[i].tip {
            return Err("A selected branch changed while creating the mirror; inspect the destination and retry.".into());
        }
        let mut contained = false;
        for occurrence in findings.iter().filter(|f| !f.commit.is_empty()) {
            let present = Command::new("git")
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
            let status = Command::new("git")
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
    let result =
        sherlock_rewrite::redact_many_with_mapping(destination, &tips, &values, b"[REDACTED]")?;
    let rewritten = result.tips;
    // Publish all new refs in one transaction, only after every object was written.
    use std::io::Write;
    use std::process::Stdio;
    let mut command = Command::new("git")
        .args(["update-ref", "--stdin"])
        .current_dir(destination)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not start git: {e}"))?;
    {
        let mut input = command.stdin.take().ok_or("Could not open git stdin")?;
        writeln!(input, "start").map_err(|e| e.to_string())?;
        if local {
            for entry in snapshot {
                writeln!(input, "verify {} {}", entry.name, entry.tip)
                    .map_err(|e| e.to_string())?;
            }
        }
        for (name, id) in new_refs.iter().zip(&rewritten) {
            writeln!(input, "create {name} {id}").map_err(|e| e.to_string())?;
        }
        writeln!(input, "prepare\ncommit").map_err(|e| e.to_string())?;
    }
    let output = command.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "Could not create rewritten refs: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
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
    let mut state_note = String::new();
    if local {
        let git_dir = run("git", &["rev-parse", "--absolute-git-dir"], Some(repo))?;
        let state_dir = PathBuf::from(git_dir.trim())
            .join("sherlock")
            .join("apply-results");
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
        state_note = match recorded { Ok(path) => format!("\nApply result: {}", path.display()), Err(error) => format!("\nWarning: branches were created, but the apply result could not be saved: {error}") };
    }
    let location = if local {
        "Created local redacted branches"
    } else {
        "Prepared mirror"
    };
    Ok(PreparedHistory { status: format!("{location} in {}:\n{mapping}\n{note}{state_note}\nOriginal refs still contain the secret. Verify the new branches before sharing or pushing.", destination.display()), commits: result.commits, refs: output_refs })
}

pub fn suggested_destination(repo: &Path) -> PathBuf {
    let name = repo.file_name().unwrap_or_default().to_string_lossy();
    repo.with_file_name(format!("{name}-sherlock.git"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sherlock_domain::Review;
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
