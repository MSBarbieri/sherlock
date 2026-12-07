//! Apply orchestration for explicitly approved, pinned scanner plans.
//! The selected binaries, source repository, Git helpers and runtime remain
//! trust boundaries. Callers must obtain explicit approval before invoking it.
use crate::Plan;
use serde::Serialize;
use sherlock_domain::{Finding, Review};
use sherlock_git::RefSnapshot;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    Failed,
    Incomplete,
}

#[derive(Debug, Clone, Serialize)]
pub struct BranchResult {
    pub name: String,
    pub tip: String,
    pub exact_value_check: CheckStatus,
    pub matching_blobs: usize,
    /// Scanner check only covers rediscovery of the selected exact values.
    pub scanner_exact_value_check: CheckStatus,
    pub scanner_findings: Option<usize>,
    pub scanner_exact_matches: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyResult {
    pub plan_id: String,
    pub branches: Vec<BranchResult>,
    /// Source refs masked against all values discovered during verification.
    pub source_refs: Vec<RecoveryRef>,
    pub selected_value_checks_passed: bool,
    pub review_decisions_saved: bool,
    /// Git's operation-record write can fail after branch creation.
    pub operation_record_saved: bool,
}

/// Publication can be uncertain after Git receives a ref transaction. Keep
/// the intended output names so callers can inspect them before retrying.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApplyFailure {
    BeforePublication { message: String },
    PublicationUnknown { intended_refs: Vec<RecoveryRef> },
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryRef {
    pub name: String,
    pub tip: String,
}

impl From<String> for ApplyFailure {
    fn from(message: String) -> Self {
        Self::BeforePublication { message }
    }
}

impl From<&str> for ApplyFailure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

/// Progress contains no repository metadata or secret values.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum Progress {
    Validating,
    Rewriting,
    BranchesCreated { count: usize },
    VerifyingExact { branch_index: usize },
    Scanning { branch_index: usize },
    Complete { selected_value_checks_passed: bool },
}

/// The input findings must come from a fresh scan; duplicate IDs must have been
/// rejected before constructing the map. This function never asks for consent.
pub struct ApplyInput<'a> {
    pub repo: &'a Path,
    pub plan: &'a Plan,
    pub expected_plan_id: &'a str,
    pub scanner: &'a str,
    pub pinned_scanner: &'a sherlock_scan::PinnedGitleaks,
    pub investigation_revision: u64,
    pub decisions: &'a BTreeMap<String, Review>,
    pub current_findings: &'a BTreeMap<String, Finding>,
    pub current_evidence: &'a BTreeMap<String, String>,
    pub reviews: &'a sherlock_reviews::ReviewTransaction<'a>,
    pub conflicts_acknowledged: bool,
}

fn git_output(
    repo: &Path,
    args: &[&str],
    git: Option<&sherlock_git::GitContext<'_>>,
) -> Result<String, String> {
    let mut command = match git {
        Some(git) => git.command(),
        None => Command::new("git"),
    };
    let output = command
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|_| "Could not start Git".to_owned())?;
    if !output.status.success() {
        return Err("Could not inspect repository safety".into());
    }
    String::from_utf8(output.stdout).map_err(|_| "Invalid Git output".into())
}

fn preflight(repo: &Path, git: Option<&sherlock_git::GitContext<'_>>) -> Result<(), String> {
    // Git's rewrite engine currently honors these mechanisms. Refuse them
    // before mutation, not only when exact-value verification runs afterwards.
    if std::env::var_os("GIT_REPLACE_REF_BASE").is_some()
        || std::env::var_os("GIT_GRAFT_FILE").is_some()
    {
        return Err("Custom Git replacement or graft configuration is unsupported".into());
    }
    if !git_output(
        repo,
        &["for-each-ref", "--format=%(refname)", "refs/replace/"],
        git,
    )?
    .trim()
    .is_empty()
    {
        return Err("Git replacement refs are unsupported".into());
    }
    let path = match git {
        Some(git) => sherlock_git::repository_graft_path_using(repo, git)?,
        None => {
            let graft = git_output(repo, &["rev-parse", "--git-path", "info/grafts"], None)?;
            let path = PathBuf::from(graft.trim());
            if path.is_absolute() {
                path
            } else {
                repo.join(path)
            }
        }
    };
    match std::fs::metadata(path) {
        Ok(_) => Err("Git grafts are unsupported".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("Could not inspect Git grafts".into()),
    }
}

/// Rewrite using the Git layer's source-ref verification and atomic ref transaction.
/// Once refs exist, verification failures are returned inside `ApplyResult`, so
/// callers can always report and inspect created branches.
pub fn apply(
    input: ApplyInput<'_>,
    mut progress: impl FnMut(Progress),
) -> Result<ApplyResult, ApplyFailure> {
    apply_with_checkpoints(input, |event| {
        progress(event);
        Ok(())
    })
}

/// The two checkpoints before publication are fallible so a caller can stop
/// safely if its durable operation journal cannot be updated. Once publication
/// begins, reporting failures cannot undo refs and the result is still returned.
pub fn apply_with_checkpoints(
    input: ApplyInput<'_>,
    mut progress: impl FnMut(Progress) -> Result<(), String>,
) -> Result<ApplyResult, ApplyFailure> {
    progress(Progress::Validating)?;
    let id = input.plan.identifier()?;
    if input.expected_plan_id != id {
        return Err("Plan identifier does not match approval".into());
    }
    let selection = match input.pinned_scanner.selection() {
        sherlock_scan::Scanner::Gitleaks => "gitleaks",
        sherlock_scan::Scanner::TruffleHog => "trufflehog",
        sherlock_scan::Scanner::Both => "both",
    };
    if input.plan.pinned_scanner.as_ref() != Some(input.pinned_scanner.profile())
        || input.scanner != selection
    {
        return Err(
            "Plan requires the same trusted direct scanner binaries and pinned profile".into(),
        );
    }
    let git = sherlock_git::GitContext::new(
        input.pinned_scanner.git_executable(),
        input.pinned_scanner.private_directory(),
    )?;
    preflight(input.repo, Some(&git))?;
    let mut restored: Vec<Finding> = input.current_findings.values().cloned().collect();
    input
        .reviews
        .restore(input.repo, &mut restored)
        .map_err(|_| "Could not restore accepted reviews".to_owned())?;
    let current: BTreeMap<String, Finding> = input
        .current_findings
        .keys()
        .cloned()
        .zip(restored)
        .collect();
    let findings = input.plan.validate_using_git(
        input.repo,
        input.scanner,
        input.investigation_revision,
        input.decisions,
        &current,
        input.current_evidence,
        &git,
    )?;
    let values: Vec<&str> = findings
        .iter()
        .map(|finding| finding.secret.as_str())
        .collect();
    let conflict = current.iter().any(|(id, finding)| {
        values.contains(&finding.secret.as_str())
            && matches!(
                input.decisions.get(id).unwrap_or(&finding.review),
                Review::FalsePositive | Review::AcceptedRisk
            )
    });
    if conflict && !input.conflicts_acknowledged {
        return Err("Conflicting classifications require acknowledgement".into());
    }
    // A deserialized or stale plan must not persist or print values via metadata.
    let repository = input
        .repo
        .canonicalize()
        .map_err(|_| "Could not identify repository")?;
    let repo_display = repository.to_string_lossy();
    if current.values().filter(|f| !f.secret.is_empty()).any(|f| {
        repo_display.contains(&f.secret)
            || input
                .plan
                .refs
                .iter()
                .any(|r| r.name.contains(&f.secret) || r.tip.contains(&f.secret))
            || id.contains(&f.secret)
    }) {
        return Err("Plan metadata contains a detected value".into());
    }
    let refs: Vec<RefSnapshot> = input
        .plan
        .refs
        .iter()
        .map(|r| RefSnapshot {
            name: r.name.clone(),
            tip: r.tip.clone(),
        })
        .collect();
    let selected: Vec<Finding> = findings.into_iter().cloned().collect();
    progress(Progress::Rewriting)?;
    // Git errors may include repository-controlled or scanner output; do not emit them.
    let known_before_rewrite: Vec<String> = current
        .values()
        .filter(|finding| !finding.secret.is_empty())
        .map(|finding| finding.secret.clone())
        .collect();
    let prepared =
        sherlock_git::apply_review_locally_reported_using(input.repo, &selected, &refs, &git)
            .map_err(|error| match error {
                sherlock_git::ApplyError::BeforePublication(_) => ApplyFailure::BeforePublication {
                    message: "Rewrite failed before publishing output branches".to_owned(),
                },
                sherlock_git::ApplyError::PublicationUnknown { intended_refs } => {
                    ApplyFailure::PublicationUnknown {
                        intended_refs: intended_refs
                            .into_iter()
                            .map(|entry| RecoveryRef {
                                name: mask_values(&entry.name, &known_before_rewrite),
                                tip: mask_values(&entry.tip, &known_before_rewrite),
                            })
                            .collect(),
                    }
                }
            })?;
    let _ = progress(Progress::BranchesCreated {
        count: prepared.refs.len(),
    });
    let mut approved: Vec<Finding> = current
        .iter()
        .filter_map(|(id, finding)| {
            input.decisions.get(id).map(|review| {
                let mut finding = finding.clone();
                finding.review = review.clone();
                finding
            })
        })
        .collect();
    let review_decisions_saved = match input.reviews.save_many(input.repo, &approved) {
        Ok(result) => result.rejected.is_empty() && result.saved.len() == approved.len(),
        Err(_) => false,
    };
    approved.clear();
    let bytes: Vec<&[u8]> = selected.iter().map(|f| f.secret.as_bytes()).collect();
    let mut branches = Vec::new();
    let mut known_values: Vec<String> = current
        .values()
        .filter(|f| !f.secret.is_empty())
        .map(|f| f.secret.clone())
        .collect();
    for (index, output_ref) in prepared.refs.iter().enumerate() {
        let _ = progress(Progress::VerifyingExact {
            branch_index: index,
        });
        let exact = sherlock_git::verify_exact_values_using(
            input.repo,
            std::slice::from_ref(output_ref),
            &bytes,
            &git,
        );
        let (exact_value_check, matching_blobs) = match exact {
            Ok(results) if results.len() == 1 && results[0].tip == output_ref.tip => {
                let count = results[0].matching_blobs.len();
                (
                    if count == 0 {
                        CheckStatus::Passed
                    } else {
                        CheckStatus::Failed
                    },
                    count,
                )
            }
            _ => (CheckStatus::Incomplete, 0),
        };
        let _ = progress(Progress::Scanning {
            branch_index: index,
        });
        let scan = output_ref
            .name
            .strip_prefix("refs/heads/")
            .and_then(|name| input.pinned_scanner.scan_branch(input.repo, name).ok());
        let (scanner_check, scanner_findings, scanner_exact_matches) = match scan {
            Some(result) if result.tip == output_ref.tip => {
                let matches = result
                    .findings
                    .iter()
                    .filter(|f| selected.iter().any(|s| s.secret == f.secret))
                    .count();
                known_values.extend(
                    result
                        .findings
                        .iter()
                        .filter(|f| !f.secret.is_empty())
                        .map(|f| f.secret.clone()),
                );
                (
                    if matches == 0 {
                        CheckStatus::Passed
                    } else {
                        CheckStatus::Failed
                    },
                    Some(result.findings.len()),
                    Some(matches),
                )
            }
            _ => (CheckStatus::Incomplete, None, None),
        };
        branches.push(BranchResult {
            name: output_ref.name.clone(),
            tip: output_ref.tip.clone(),
            exact_value_check,
            matching_blobs,
            scanner_exact_value_check: scanner_check,
            scanner_findings,
            scanner_exact_matches,
        });
    }
    // Scanner discoveries can themselves appear in Git ref names or object IDs.
    // Mask all result metadata after every scan, including discoveries from later refs.
    let mask = |value: &str| mask_values(value, &known_values);
    for branch in &mut branches {
        branch.name = mask(&branch.name);
        branch.tip = mask(&branch.tip);
    }
    let verified = !branches.is_empty()
        && branches.iter().all(|b| {
            b.exact_value_check == CheckStatus::Passed
                && b.scanner_exact_value_check == CheckStatus::Passed
        });
    let _ = progress(Progress::Complete {
        selected_value_checks_passed: verified,
    });
    let mut result = ApplyResult {
        plan_id: mask(&id),
        branches,
        source_refs: refs
            .iter()
            .map(|reference| RecoveryRef {
                name: mask(&reference.name),
                tip: mask(&reference.tip),
            })
            .collect(),
        selected_value_checks_passed: verified,
        review_decisions_saved,
        operation_record_saved: true,
    };
    result.operation_record_saved = match &prepared.operation_record {
        sherlock_git::OperationRecord::Saved(path) => save_verification(path, &result).is_ok(),
        _ => false,
    };
    Ok(result)
}

fn save_verification(path: &Path, result: &ApplyResult) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|_| "Could not open operation record".to_owned())?;
    let json =
        serde_json::to_string(result).map_err(|_| "Could not serialize verification".to_owned())?;
    writeln!(file, "verification {json}")
        .and_then(|_| file.sync_all())
        .map_err(|_| "Could not save verification".to_owned())
}

fn mask_values(text: &str, secrets: &[String]) -> String {
    let mut ranges = Vec::new();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        for (start, _) in text.char_indices() {
            if text[start..].starts_with(secret) {
                ranges.push((start, start + secret.len()));
            }
        }
    }
    ranges.sort_unstable();
    let mut result = String::new();
    let mut end = 0;
    for (start, stop) in ranges {
        if start < end {
            end = end.max(stop);
            continue;
        }
        result.push_str(&text[end..start]);
        result.push_str("[MASKED]");
        end = stop;
    }
    result.push_str(&text[end..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn result_masking_covers_overlapping_values() {
        let masked = mask_values("ababa", &["aba".into(), "bab".into()]);
        assert!(!masked.contains("aba"));
        assert!(!masked.contains("bab"));
    }
    fn git(repo: &Path, args: &[&str]) {
        assert!(Command::new("git")
            .current_dir(repo)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    #[test]
    fn rejects_grafts_and_replacement_refs_before_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q"]);
        assert!(preflight(dir.path(), None).is_ok());
        std::fs::write(dir.path().join(".git/info/grafts"), "").unwrap();
        assert!(preflight(dir.path(), None).is_err());
        std::fs::remove_file(dir.path().join(".git/info/grafts")).unwrap();
        git(
            dir.path(),
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--allow-empty",
                "-qm",
                "initial",
            ],
        );
        let tip = git_output(dir.path(), &["rev-parse", "HEAD"], None)
            .unwrap()
            .trim()
            .to_string();
        git(
            dir.path(),
            &["update-ref", &format!("refs/replace/{tip}"), &tip],
        );
        assert!(preflight(dir.path(), None).is_err());
    }

    #[test]
    fn apply_creates_branches_and_reports_checks_without_secret_values() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        let secret = "sherlock-synthetic-secret-for-apply-test";
        std::fs::write(repo.join("config.txt"), secret).unwrap();
        git(repo, &["add", "config.txt"]);
        git(
            repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "initial",
            ],
        );
        let name = git_output(repo, &["symbolic-ref", "HEAD"], None)
            .unwrap()
            .trim()
            .to_string();
        let refs = sherlock_git::snapshot_refs(repo, &[name]).unwrap();
        let finding = Finding {
            scanner: "test",
            rule: "rule".into(),
            file: "config.txt".into(),
            commit: refs[0].tip.clone(),
            line: "1".into(),
            secret: secret.into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let id = "b".repeat(64);
        let decisions = BTreeMap::from([(id.clone(), Review::Redact)]);
        let findings = BTreeMap::from([(id, finding)]);
        let evidence = BTreeMap::from([("b".repeat(64), "c".repeat(64))]);
        let mut plan = Plan::create(
            repo,
            "gitleaks".into(),
            1,
            decisions.clone(),
            &refs,
            &[secret],
        )
        .unwrap();
        let exe = std::env::current_exe().unwrap();
        let git_binary = if Path::new("/opt/homebrew/bin/git").exists() {
            Path::new("/opt/homebrew/bin/git")
        } else {
            Path::new("/usr/bin/git")
        };
        let scanner = sherlock_scan::PinnedGitleaks::from_binaries(&exe, git_binary).unwrap();
        plan.bind_scanner(scanner.profile().clone()).unwrap();
        plan.bind_findings(&findings, &evidence).unwrap();
        let plan_id = plan.identifier().unwrap();
        let reviews = sherlock_reviews::ReviewStore::at(repo.join("reviews.json"));
        let tx = reviews.transaction().unwrap();
        let mut events = Vec::new();
        let result = apply(
            ApplyInput {
                repo,
                plan: &plan,
                expected_plan_id: &plan_id,
                scanner: "gitleaks",
                pinned_scanner: &scanner,
                investigation_revision: 1,
                decisions: &decisions,
                current_findings: &findings,
                current_evidence: &evidence,
                reviews: &tx,
                conflicts_acknowledged: false,
            },
            |event| events.push(event),
        )
        .unwrap();
        assert_eq!(result.branches.len(), 1);
        assert_eq!(result.branches[0].exact_value_check, CheckStatus::Passed);
        assert!(result.review_decisions_saved);
        assert!(result.operation_record_saved);
        let record = std::fs::read_dir(repo.join(".git/sherlock/apply-results"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let record = std::fs::read_to_string(record.path()).unwrap();
        assert!(record.contains(&format!("\"plan_id\":\"{plan_id}\"")));
        assert!(record.contains("\"scanner_exact_value_check\":\"incomplete\""));
        assert!(!record.contains(secret));
        assert!(!serde_json::to_string(&result).unwrap().contains(secret));
        assert!(!serde_json::to_string(&events).unwrap().contains(secret));
        assert_eq!(
            sherlock_git::snapshot_refs(repo, &[refs[0].name.clone()]).unwrap()[0].tip,
            refs[0].tip
        );
    }
}
