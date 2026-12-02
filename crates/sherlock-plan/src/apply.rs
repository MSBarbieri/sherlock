//! Experimental apply orchestration; it is not exposed by the CLI.
//!
//! Plans do not yet pin the effective scanner executable and configuration.
//! Do not expose this as a production apply workflow until that gap is resolved.
//! Callers must obtain explicit approval before invoking it.
use crate::Plan;
use serde::Serialize;
use sherlock_domain::{Finding, Review};
use sherlock_git::RefSnapshot;
use sherlock_scan::Scanner;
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
    pub selected_value_checks_passed: bool,
    pub review_decisions_saved: bool,
    /// Git's operation-record write can fail after branch creation.
    pub operation_record_saved: bool,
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
    pub investigation_revision: u64,
    pub decisions: &'a BTreeMap<String, Review>,
    pub current_findings: &'a BTreeMap<String, Finding>,
    pub reviews: &'a sherlock_reviews::ReviewTransaction<'a>,
    pub conflicts_acknowledged: bool,
}

fn git_output(repo: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|_| "Could not start Git".to_owned())?;
    if !output.status.success() {
        return Err("Could not inspect repository safety".into());
    }
    String::from_utf8(output.stdout).map_err(|_| "Invalid Git output".into())
}

fn preflight(repo: &Path) -> Result<(), String> {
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
    )?
    .trim()
    .is_empty()
    {
        return Err("Git replacement refs are unsupported".into());
    }
    let graft = git_output(repo, &["rev-parse", "--git-path", "info/grafts"])?;
    let path = PathBuf::from(graft.trim());
    let path = if path.is_absolute() {
        path
    } else {
        repo.join(path)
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
) -> Result<ApplyResult, String> {
    progress(Progress::Validating);
    let id = input.plan.identifier()?;
    if input.expected_plan_id != id {
        return Err("Plan identifier does not match approval".into());
    }
    preflight(input.repo)?;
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
    let findings = input.plan.validate(
        input.repo,
        input.scanner,
        input.investigation_revision,
        input.decisions,
        &current,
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
    let scanner = match input.scanner {
        "gitleaks" => Scanner::Gitleaks,
        "trufflehog" => Scanner::TruffleHog,
        "both" => Scanner::Both,
        _ => return Err("Unsupported scanner".into()),
    };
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
    progress(Progress::Rewriting);
    // Git errors may include repository-controlled or scanner output; do not emit them.
    let prepared = sherlock_git::apply_review_locally_reported(input.repo, &selected, &refs)
        .map_err(|error| match error {
            sherlock_git::ApplyError::BeforePublication(_) => {
                "Rewrite failed before publishing output branches".to_owned()
            }
            sherlock_git::ApplyError::PublicationUnknown { .. } => {
                "Rewrite publication outcome is unknown; inspect the repository before retrying"
                    .to_owned()
            }
        })?;
    let operation_record_saved = matches!(
        prepared.operation_record,
        sherlock_git::OperationRecord::Saved(_)
    );
    progress(Progress::BranchesCreated {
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
        progress(Progress::VerifyingExact {
            branch_index: index,
        });
        let exact =
            sherlock_git::verify_exact_values(input.repo, std::slice::from_ref(output_ref), &bytes);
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
        progress(Progress::Scanning {
            branch_index: index,
        });
        let scan = output_ref
            .name
            .strip_prefix("refs/heads/")
            .and_then(|name| sherlock_scan::scan_branch(input.repo, name, scanner).ok());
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
    progress(Progress::Complete {
        selected_value_checks_passed: verified,
    });
    Ok(ApplyResult {
        plan_id: mask(&id),
        branches,
        selected_value_checks_passed: verified,
        review_decisions_saved,
        operation_record_saved,
    })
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
        assert!(preflight(dir.path()).is_ok());
        std::fs::write(dir.path().join(".git/info/grafts"), "").unwrap();
        assert!(preflight(dir.path()).is_err());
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
        let tip = git_output(dir.path(), &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        git(
            dir.path(),
            &["update-ref", &format!("refs/replace/{tip}"), &tip],
        );
        assert!(preflight(dir.path()).is_err());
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
        let name = git_output(repo, &["symbolic-ref", "HEAD"])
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
        let mut plan = Plan::create(
            repo,
            "gitleaks".into(),
            1,
            decisions.clone(),
            &refs,
            &[secret],
        )
        .unwrap();
        plan.bind_findings(&findings).unwrap();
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
                investigation_revision: 1,
                decisions: &decisions,
                current_findings: &findings,
                reviews: &tx,
                conflicts_acknowledged: false,
            },
            |event| events.push(event),
        )
        .unwrap();
        assert_eq!(result.branches.len(), 1);
        assert_eq!(result.branches[0].exact_value_check, CheckStatus::Passed);
        assert!(result.review_decisions_saved);
        assert!(!serde_json::to_string(&result).unwrap().contains(secret));
        assert!(!serde_json::to_string(&events).unwrap().contains(secret));
        assert_eq!(
            sherlock_git::snapshot_refs(repo, &[refs[0].name.clone()]).unwrap()[0].tip,
            refs[0].tip
        );
    }
}
