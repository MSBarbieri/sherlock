//! Local, secret-free descriptions of approved rewrite scope.
//!
//! Finding IDs must be keyed identities derived by the investigation store. A
//! plan never accepts or serializes a finding or a scanner report.
pub mod apply;
pub mod storage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sherlock_domain::{Finding, Review};
use sherlock_git::RefSnapshot;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const VERSION: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedRef {
    pub name: String,
    pub tip: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    version: u32,
    repository: String,
    pub scanner: String,
    pub investigation_revision: u64,
    pub decisions: BTreeMap<String, Review>,
    pub refs: Vec<PlannedRef>,
    pub summary: PlanSummary,
    /// The complete scan identity set and accepted reviews at planning time.
    pub finding_reviews: BTreeMap<String, Review>,
    pub finding_evidence: BTreeMap<String, String>,
    /// Present only for plans prepared with the explicitly selected scanner profile.
    #[serde(default)]
    pub pinned_scanner: Option<sherlock_scan::PinnedGitleaksProfile>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanSummary {
    pub unreviewed_findings: usize,
    pub unavailable_findings: usize,
    pub conflicting_findings: usize,
    pub overridden_accepted_reviews: usize,
}

fn repository_identity(repo: &Path) -> Result<String, String> {
    repo.canonicalize()
        .map_err(|_| "Could not identify the repository".to_owned())?
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "Repository path is not UTF-8".to_owned())
}

impl Plan {
    pub fn create(
        repo: &Path,
        scanner: String,
        investigation_revision: u64,
        decisions: BTreeMap<String, Review>,
        refs: &[RefSnapshot],
        known_values: &[&str],
    ) -> Result<Self, String> {
        if !matches!(scanner.as_str(), "gitleaks" | "trufflehog" | "both")
            || refs.is_empty()
            || !decisions.values().any(|v| *v == Review::Redact)
        {
            return Err("A plan needs a scanner, selected branches, and a Redact decision".into());
        }
        if decisions
            .keys()
            .any(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("A finding identifier is missing".into());
        }
        if refs.iter().map(|r| &r.name).collect::<BTreeSet<_>>().len() != refs.len() {
            return Err("A branch was selected more than once".into());
        }
        let repository = repository_identity(repo)?;
        if known_values.iter().filter(|v| !v.is_empty()).any(|value| {
            repository.contains(value)
                || refs
                    .iter()
                    .any(|r| r.name.contains(value) || r.tip.contains(value))
                || decisions.keys().any(|id| id.contains(value))
        }) {
            return Err(
                "Plan metadata contains a detected value and cannot be stored safely".into(),
            );
        }
        Ok(Self {
            version: VERSION,
            repository,
            scanner,
            investigation_revision,
            decisions,
            refs: refs
                .iter()
                .map(|r| PlannedRef {
                    name: r.name.clone(),
                    tip: r.tip.clone(),
                })
                .collect(),
            summary: PlanSummary::default(),
            finding_reviews: BTreeMap::new(),
            finding_evidence: BTreeMap::new(),
            pinned_scanner: None,
        })
    }

    /// Bind the exact trusted Gitleaks executable and its fixed scanner profile.
    pub fn bind_scanner(
        &mut self,
        profile: sherlock_scan::PinnedGitleaksProfile,
    ) -> Result<(), String> {
        let selection = match profile.profile.as_str() {
            "gitleaks-builtin-default-isolated-git-v2" => "gitleaks",
            "trufflehog-default-isolated-git-v1" => "trufflehog",
            "gitleaks-trufflehog-default-isolated-git-v1" => "both",
            _ => return Err("Unsupported pinned scanner profile".into()),
        };
        if self.scanner != selection {
            return Err("Pinned scanner selection does not match plan".into());
        }
        self.pinned_scanner = Some(profile);
        Ok(())
    }

    /// Bind every finding and its accepted review to the plan, including
    /// unreviewed findings that do not appear in the proposed decisions.
    pub fn bind_findings(
        &mut self,
        findings: &BTreeMap<String, Finding>,
        evidence: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        if findings.is_empty()
            || findings
                .keys()
                .any(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("Cannot bind incomplete finding identities".into());
        }
        if evidence.len() != findings.len()
            || findings.keys().any(|id| !evidence.contains_key(id))
            || evidence
                .values()
                .any(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("Cannot bind incomplete scanner evidence fingerprints".into());
        }
        if findings.values().filter(|f| !f.secret.is_empty()).any(|f| {
            findings
                .keys()
                .chain(evidence.values())
                .any(|id| id.contains(&f.secret))
        }) {
            return Err(
                "Finding metadata contains a detected value and cannot be stored safely".into(),
            );
        }
        self.finding_reviews = findings
            .iter()
            .map(|(id, finding)| (id.clone(), finding.review.clone()))
            .collect();
        self.finding_evidence = evidence.clone();
        Ok(())
    }

    /// Attach review counts derived from the same scan used to create the plan.
    pub fn set_summary(&mut self, summary: PlanSummary) {
        self.summary = summary;
    }

    /// Digest of the complete canonical plan for display and confirmation.
    pub fn identifier(&self) -> Result<String, String> {
        let bytes = serde_json::to_vec(self).map_err(|_| "Could not encode plan")?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }

    /// Recheck every recorded input before using the returned in-memory findings.
    /// The caller must rescan and construct `current_findings` with keyed IDs,
    /// not use cached findings, and must recheck refs atomically when updating.
    pub fn validate<'a>(
        &self,
        repo: &Path,
        scanner: &str,
        investigation_revision: u64,
        decisions: &BTreeMap<String, Review>,
        current_findings: &'a BTreeMap<String, Finding>,
        evidence: &BTreeMap<String, String>,
    ) -> Result<Vec<&'a Finding>, String> {
        self.validate_with_context(
            repo,
            scanner,
            investigation_revision,
            decisions,
            current_findings,
            evidence,
            None,
        )
    }

    /// Validate against refs resolved by the trusted Git execution context.
    pub fn validate_using_git<'a>(
        &self,
        repo: &Path,
        scanner: &str,
        investigation_revision: u64,
        decisions: &BTreeMap<String, Review>,
        current_findings: &'a BTreeMap<String, Finding>,
        evidence: &BTreeMap<String, String>,
        git: &sherlock_git::GitContext<'_>,
    ) -> Result<Vec<&'a Finding>, String> {
        self.validate_with_context(
            repo,
            scanner,
            investigation_revision,
            decisions,
            current_findings,
            evidence,
            Some(git),
        )
    }

    pub fn validate_with_context<'a>(
        &self,
        repo: &Path,
        scanner: &str,
        investigation_revision: u64,
        decisions: &BTreeMap<String, Review>,
        current_findings: &'a BTreeMap<String, Finding>,
        evidence: &BTreeMap<String, String>,
        git: Option<&sherlock_git::GitContext<'_>>,
    ) -> Result<Vec<&'a Finding>, String> {
        if self.version != VERSION
            || !matches!(self.scanner.as_str(), "gitleaks" | "trufflehog" | "both")
            || self.repository != repository_identity(repo)?
            || self.refs.is_empty()
            || self
                .refs
                .iter()
                .map(|r| &r.name)
                .collect::<BTreeSet<_>>()
                .len()
                != self.refs.len()
            || self
                .decisions
                .keys()
                .any(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("Plan version or repository does not match; create a new plan".into());
        }
        if self.scanner != scanner
            || self.investigation_revision != investigation_revision
            || &self.decisions != decisions
        {
            return Err("Investigation changed; create a new plan".into());
        }
        let reviews: BTreeMap<_, _> = current_findings
            .iter()
            .map(|(id, finding)| (id.clone(), finding.review.clone()))
            .collect();
        if self.finding_reviews.is_empty()
            || self.finding_reviews != reviews
            || &self.finding_evidence != evidence
            || evidence.len() != current_findings.len()
            || current_findings.keys().any(|id| !evidence.contains_key(id))
        {
            return Err("Findings or accepted reviews changed; create a new plan".into());
        }
        let names: Vec<String> = self.refs.iter().map(|r| r.name.clone()).collect();
        let current = match git {
            Some(git) => sherlock_git::snapshot_refs_using(repo, &names, git),
            None => sherlock_git::snapshot_refs(repo, &names),
        }
        .map_err(|_| "A planned branch is unavailable; create a new plan".to_owned())?;
        if current
            .iter()
            .zip(&self.refs)
            .any(|(current, saved)| current.name != saved.name || current.tip != saved.tip)
        {
            return Err("A planned branch changed; create a new plan".into());
        }
        let mut redact = Vec::new();
        for (id, decision) in &self.decisions {
            let finding = current_findings
                .get(id)
                .ok_or("A planned finding is unavailable or ambiguous; create a new plan")?;
            if *decision == Review::Redact {
                if finding.secret.is_empty()
                    || finding.commit.is_empty()
                    || finding.secret.as_bytes().contains(&0)
                {
                    return Err("A planned finding cannot be redacted".into());
                }
                redact.push(finding);
            }
        }
        if redact.is_empty() {
            return Err("The plan has no redactions".into());
        }
        Ok(redact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(repo: &Path, args: &[&str]) -> String {
        let result = Command::new("git")
            .current_dir(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn plan_excludes_secrets_and_rejects_stale_or_missing_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        git(
            repo,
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
        let branch = git(repo, &["symbolic-ref", "HEAD"]);
        let refs = sherlock_git::snapshot_refs(repo, &[branch]).unwrap();
        let id = "a".repeat(64);
        let decisions = BTreeMap::from([(id.clone(), Review::Redact)]);
        let mut plan = Plan::create(
            repo,
            "gitleaks".into(),
            1,
            decisions.clone(),
            &refs,
            &["sensitive-example"],
        )
        .unwrap();
        let finding = Finding {
            scanner: "test",
            rule: "rule".into(),
            file: "file".into(),
            commit: refs[0].tip.clone(),
            line: "1".into(),
            secret: "sensitive-example".into(),
            evidence: vec![],
            review: Review::Unreviewed,
        };
        let findings = BTreeMap::from([(id, finding)]);
        let evidence = BTreeMap::from([("a".repeat(64), "b".repeat(64))]);
        plan.bind_findings(&findings, &evidence).unwrap();
        assert!(!serde_json::to_string(&plan)
            .unwrap()
            .contains("sensitive-example"));
        assert_eq!(
            plan.validate(repo, "gitleaks", 1, &decisions, &findings, &evidence)
                .unwrap()
                .len(),
            1
        );
        assert!(plan
            .validate(repo, "gitleaks", 2, &decisions, &findings, &evidence)
            .is_err());
        assert!(plan
            .validate(repo, "gitleaks", 1, &decisions, &BTreeMap::new(), &evidence)
            .is_err());
        let mut changed = findings.clone();
        changed.values_mut().next().unwrap().review = Review::AcceptedRisk;
        assert!(plan
            .validate(repo, "gitleaks", 1, &decisions, &changed, &evidence)
            .is_err());
        let changed_evidence = BTreeMap::from([("a".repeat(64), "c".repeat(64))]);
        assert!(plan
            .validate(
                repo,
                "gitleaks",
                1,
                &decisions,
                &findings,
                &changed_evidence
            )
            .is_err());
        git(
            repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--allow-empty",
                "-qm",
                "changed",
            ],
        );
        assert!(plan
            .validate(repo, "gitleaks", 1, &decisions, &findings, &evidence)
            .is_err());
    }
}
