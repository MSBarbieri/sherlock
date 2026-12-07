//! CLI redaction-plan creation and review. Applying is intentionally separate.
use super::repository;
use sherlock_domain::Finding;
use sherlock_investigation::InvestigationStore;
use sherlock_plan::{storage::PlanStore, Plan, PlanSummary};
use sherlock_scan::Scanner;
use std::{
    collections::{BTreeMap, BTreeSet},
    process::Command,
};

fn is_gitbutler_workspace_ref(name: &str) -> bool {
    matches!(
        name,
        "refs/heads/gitbutler/workspace" | "refs/heads/gitbutler/integration"
    )
}

pub fn run(command: super::args::PlanCommand) -> Result<String, String> {
    use super::args::PlanCommand;
    match command {
        PlanCommand::Create(opts) => create(opts),
        PlanCommand::Show(opts) => show(opts),
        PlanCommand::List(opts) => super::plan_store::run_list(opts),
        PlanCommand::Delete(opts) => super::plan_store::run_delete(opts),
    }
}

fn create(opts: super::args::PlanCreateArgs) -> Result<String, String> {
    let mut selected = opts.refs;
    selected.extend(opts.branches);
    let repo = opts.common.repo;
    let json = opts.common.json;
    let scanner_binary = opts.binaries.scanner_binary;
    let trufflehog_binary = opts.binaries.trufflehog_binary;
    let git_binary = opts.binaries.git_binary;
    if scanner_binary.is_some() != git_binary.is_some() {
        return Err("Pinned plans require both --scanner-binary and --git-binary.".into());
    }
    let mut pinned = match scanner_binary.as_deref() {
        Some(path) => Some(
            sherlock_scan::PinnedGitleaks::from_binaries(path, git_binary.as_deref().unwrap())
                .map_err(|_| {
                    "Could not pin the selected trusted direct scanner and Git binaries."
                })?,
        ),
        None => None,
    };
    let git = pinned
        .as_ref()
        .map(|scanner| {
            sherlock_git::GitContext::new(scanner.git_executable(), scanner.private_directory())
        })
        .transpose()
        .map_err(|_| "Could not initialize trusted Git.")?;
    use std::io::IsTerminal;
    let interactive = selected.is_empty();
    if interactive && (json || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal())
    {
        return Err("Select at least one full branch ref with --ref.".into());
    }
    let repo = match &git {
        Some(git) => sherlock_git::discover_repository_using(
            repo.as_deref().unwrap_or(std::path::Path::new(".")),
            git,
        )
        .map_err(|_| "Could not find the selected Git repository.")?,
        None => repository(repo.as_deref())?,
    };
    for name in &mut selected {
        let candidates = if name.starts_with("refs/") {
            vec![name.clone()]
        } else {
            vec![format!("refs/heads/{name}"), format!("refs/remotes/{name}")]
        };
        let mut matches = Vec::new();
        for candidate in candidates {
            if !(candidate.starts_with("refs/heads/") || candidate.starts_with("refs/remotes/")) {
                return Err("Expected a local or remote-tracking branch name or ref.".into());
            }
            let valid = git
                .as_ref()
                .map_or_else(|| Command::new("git"), |g| g.command())
                .current_dir(&repo)
                .args(["check-ref-format", &candidate])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !valid {
                return Err("Expected a valid branch name or ref.".into());
            }
            let exists = git
                .as_ref()
                .map_or_else(|| Command::new("git"), |g| g.command())
                .current_dir(&repo)
                .args(["show-ref", "--verify", "--quiet", &candidate])
                .output()
                .map_err(|_| "Could not check branch availability.")?;
            if exists.status.success() {
                matches.push(candidate);
            } else if exists.status.code() != Some(1) {
                return Err("Could not check branch availability.".into());
            }
        }
        *name = match matches.len() {
            0 => return Err("A selected branch is unavailable; plan was not created.".into()),
            1 => matches.remove(0),
            _ => return Err("A branch name is ambiguous; use its full ref.".into()),
        };
        if is_gitbutler_workspace_ref(name) {
            return Err(
                "GitButler workspace refs are managed state; select an ordinary branch instead."
                    .into(),
            );
        }
    }
    let unique: BTreeSet<_> = selected.iter().collect();
    if unique.len() != selected.len() {
        return Err("A branch was selected more than once.".into());
    }
    selected.sort();
    let store = InvestigationStore::standard(&repo).map_err(|_| "Could not open investigation.")?;
    let initial = store.load().map_err(|_| "Could not load investigation.")?;
    let scanner_name = initial
        .scanner
        .as_deref()
        .ok_or("Scan the repository before creating a plan.")?;
    let scanner = match scanner_name {
        "gitleaks" => Scanner::Gitleaks,
        "trufflehog" => Scanner::TruffleHog,
        "both" => Scanner::Both,
        _ => return Err("Invalid saved scanner selection.".into()),
    };
    drop(git);
    if let Some(path) = scanner_binary.as_deref() {
        pinned = Some(
            sherlock_scan::PinnedGitleaks::from_selection(
                path,
                trufflehog_binary.as_deref(),
                git_binary.as_deref().unwrap(),
                scanner,
            )
            .map_err(|_| "Could not pin selected scanner binaries.")?,
        );
    } else if trufflehog_binary.is_some() {
        return Err("TruffleHog binary requires pinned scanner and Git binaries.".into());
    }
    let git = pinned
        .as_ref()
        .map(|scanner| {
            sherlock_git::GitContext::new(scanner.git_executable(), scanner.private_directory())
        })
        .transpose()
        .map_err(|_| "Could not initialize trusted Git.")?;
    // Capture candidate tips before the scan. In particular, the user may leave
    // the picker open while another process changes a branch.
    let candidates = if interactive {
        let output = git
            .as_ref()
            .map_or_else(|| Command::new("git"), |g| g.command())
            .current_dir(&repo)
            .args(["for-each-ref", "--format=%(refname)", "refs/heads/"])
            .output()
            .map_err(|_| "Could not list local branches.")?;
        if !output.status.success() {
            return Err("Could not list local branches.".into());
        }
        let raw = std::str::from_utf8(&output.stdout)
            .map_err(|_| "Local branch names must be valid UTF-8.")?;
        let names: Vec<String> = raw
            .lines()
            .filter(|s| !s.is_empty())
            .filter(|s| !is_gitbutler_workspace_ref(s))
            .map(str::to_owned)
            .collect();
        if names.is_empty() {
            return Err("No local branches are available; use --ref to select a branch.".into());
        }
        names
    } else {
        selected.clone()
    };
    let before_scan = match &git {
        Some(git) => sherlock_git::snapshot_refs_using(&repo, &candidates, git),
        None => sherlock_git::snapshot_refs(&repo, &candidates),
    }
    .map_err(|_| "A selected branch is unavailable; plan was not created.")?;
    // Do not forward scanner output or stderr; they may contain secrets.
    let mut findings = match &pinned {
        Some(scanner) => scanner.scan(&repo),
        None => sherlock_scan::scan(&repo, scanner),
    }
    .map_err(|_| "Scan failed; plan was not created.")?;
    sherlock_reviews::ReviewStore::standard()
        .and_then(|store| store.restore(&repo, &mut findings))
        .map_err(|_| "Could not restore accepted desktop reviews.")?;
    let mut identified: BTreeMap<String, Finding> = BTreeMap::new();
    for finding in findings {
        if finding.commit.is_empty()
            || finding.file.is_empty()
            || finding.line.is_empty()
            || finding.secret.is_empty()
        {
            return Err(
                "A finding has an incomplete identity; resolve it before creating a plan.".into(),
            );
        }
        let id = store
            .identify(&finding)
            .map_err(|_| "Could not identify findings.")?;
        if finding.review != sherlock_domain::Review::Unreviewed
            && !initial.proposals.contains_key(&id)
        {
            return Err("An accepted desktop review is not included in proposals; propose its decision before planning.".into());
        }
        if identified.insert(id, finding).is_some() {
            return Err("Finding identities are ambiguous; plan was not created.".into());
        }
    }
    let values: Vec<&str> = identified
        .values()
        .map(|f| f.secret.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    if interactive {
        let branches = &candidates;
        let head = git
            .as_ref()
            .map_or_else(|| Command::new("git"), |git| git.command())
            .current_dir(&repo)
            .args(["symbolic-ref", "--quiet", "HEAD"])
            .output()
            .ok();
        let current = head
            .as_ref()
            .filter(|o| o.status.success())
            .and_then(|o| std::str::from_utf8(&o.stdout).ok())
            .map(str::trim);
        let defaults = current
            .and_then(|name| branches.iter().position(|b| *b == name))
            .into_iter()
            .collect();
        let mut picker = cliclack::multiselect(super::mask("Select local branches", &values))
            .max_rows(12)
            .initial_values(defaults);
        for (i, branch) in branches.iter().enumerate() {
            let safe = super::mask(branch, &values)
                .chars()
                .map(|c| {
                    if c.is_control() {
                        c.escape_default().to_string()
                    } else {
                        c.to_string()
                    }
                })
                .collect::<String>();
            picker = picker.item(i, safe, "");
        }
        let choices = picker
            .interact()
            .map_err(|_| "Branch selection cancelled; plan was not created.")?;
        if choices.is_empty() {
            return Err("Select at least one branch; plan was not created.".into());
        }
        selected = choices.into_iter().map(|i| branches[i].clone()).collect();
        selected.sort();
    }
    // Validate all metadata before persisting refs in investigation state.
    if values
        .iter()
        .any(|value| selected.iter().any(|r| r.contains(value)))
    {
        return Err(
            "Branch metadata contains a detected value and cannot be stored safely.".into(),
        );
    }
    let snapshots = match &git {
        Some(git) => sherlock_git::snapshot_refs_using(&repo, &selected, git),
        None => sherlock_git::snapshot_refs(&repo, &selected),
    }
    .map_err(|_| "A selected branch is unavailable; plan was not created.")?;
    if snapshots.iter().any(|current| {
        !before_scan
            .iter()
            .any(|previous| previous.name == current.name && previous.tip == current.tip)
    }) {
        return Err(
            "A selected branch changed during the scan or selection; create a new plan.".into(),
        );
    }
    let next_revision = if initial.refs == selected {
        initial.revision
    } else {
        initial
            .revision
            .checked_add(1)
            .ok_or("Investigation revision overflow.")?
    };
    let mut draft = Plan::create(
        &repo,
        scanner_name.to_owned(),
        next_revision,
        initial.proposals.clone(),
        &snapshots,
        &values,
    )?;
    if let Some(scanner) = &pinned {
        if values.iter().any(|value| {
            scanner.profile().profile.contains(value)
                || scanner.profile().executable_sha256.contains(value)
                || scanner.profile().git_sha256.contains(value)
                || scanner
                    .profile()
                    .trufflehog_sha256
                    .as_deref()
                    .is_some_and(|digest| digest.contains(value))
        }) {
            return Err(
                "Scanner profile metadata contains a detected value and cannot be stored safely."
                    .into(),
            );
        }
        draft.bind_scanner(scanner.profile().clone())?;
    }
    let redacted_values: Vec<&str> = initial
        .proposals
        .iter()
        .filter(|(_, review)| **review == sherlock_domain::Review::Redact)
        .filter_map(|(id, _)| identified.get(id).map(|finding| finding.secret.as_str()))
        .collect();
    let unreviewed_findings = identified
        .keys()
        .filter(|id| !initial.proposals.contains_key(*id))
        .count();
    let conflicting_findings = identified
        .iter()
        .filter(|(id, finding)| {
            redacted_values.contains(&finding.secret.as_str())
                && matches!(
                    initial.proposals.get(*id),
                    Some(
                        sherlock_domain::Review::FalsePositive
                            | sherlock_domain::Review::AcceptedRisk
                    )
                )
        })
        .count();
    let overridden_accepted_reviews = identified
        .iter()
        .filter(|(id, finding)| {
            finding.review != sherlock_domain::Review::Unreviewed
                && initial
                    .proposals
                    .get(*id)
                    .is_some_and(|proposal| *proposal != finding.review)
        })
        .count();
    draft.set_summary(PlanSummary {
        unreviewed_findings,
        unavailable_findings: 0,
        conflicting_findings,
        overridden_accepted_reviews,
    });
    let evidence: BTreeMap<String, String> = identified
        .iter()
        .map(|(id, finding)| {
            store
                .evidence_fingerprint(finding)
                .map(|fingerprint| (id.clone(), fingerprint))
        })
        .collect::<Result<_, _>>()
        .map_err(|_| "Could not fingerprint scanner evidence.")?;
    draft.bind_findings(&identified, &evidence)?;
    draft.validate_with_context(
        &repo,
        scanner_name,
        next_revision,
        &initial.proposals,
        &identified,
        &evidence,
        git.as_ref(),
    )?;
    // Check the complete serialized artifact and its derived identifier before
    // persisting or printing either: even a digest can contain a short value.
    let serialized = serde_json::to_string(&draft).map_err(|_| "Could not encode plan.")?;
    let plan_id = draft.identifier()?;
    if values
        .iter()
        .any(|value| serialized.contains(value) || plan_id.contains(value))
    {
        return Err("Plan metadata contains a detected value and cannot be stored safely.".into());
    }
    let current = if initial.refs == selected {
        store
            .load()
            .map_err(|_| "Could not reload investigation.")?
    } else {
        store
            .set_refs_if_revision(selected.clone(), initial.revision)
            .map_err(|_| "Investigation changed; create a new plan.")?
    };
    if current.revision != next_revision
        || current.scanner != initial.scanner
        || current.proposals != initial.proposals
        || current.refs != selected
    {
        return Err("Investigation changed; create a new plan.".into());
    }
    draft.validate_with_context(
        &repo,
        scanner_name,
        current.revision,
        &current.proposals,
        &identified,
        &evidence,
        git.as_ref(),
    )?;
    let id = PlanStore::standard()
        .and_then(|s| s.save(&draft))
        .map_err(|_| "Could not save plan.")?;
    Ok(display(&draft, &id, json))
}

fn show(opts: super::args::PlanShowArgs) -> Result<String, String> {
    let id = super::plan_store::resolve_id(&opts.id)?;
    let json = opts.json;
    let plan = PlanStore::standard()
        .and_then(|store| store.load(&id))
        .map_err(|_| "Could not load or validate plan.")?;
    Ok(display(&plan, &id, json))
}

pub(super) fn display(plan: &Plan, id: &str, json: bool) -> String {
    let capability = if plan.pinned_scanner.is_some() {
        "Pinned scanners use fixed defaults; Gitleaks custom rules and ignore files are excluded and TruffleHog verification is disabled. Trusted direct scanner and Git binaries are snapshotted; source clone configuration, Git helpers and runtime remain trust boundaries. Private mirrors contain sensitive history and can remain after abrupt termination."
    } else {
        "This plan is a preview only. An executable plan requires trusted direct scanner and Git binaries. Select both scanner binaries when using both scanners."
    };
    if json {
        return serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 1, "plan_id": id, "plan": plan,
            "warning": format!("Plan metadata may be sensitive. Exact values selected for redaction affect all supported history on selected branches. Verification has not run. {capability}")
        })).expect("plan is serializable");
    }
    let all = super::plan_store::all_ids().unwrap_or_default();
    let known: Vec<&str> = all.iter().map(String::as_str).collect();
    let shown_id = super::short_id(id, &known);
    let mut output = format!(
        "Plan {shown_id}\nScanner: {}\nInvestigation revision: {}\n\nSelected branches:\n",
        plan.scanner, plan.investigation_revision
    );
    for branch in &plan.refs {
        output.push_str(&format!("  {} @ {}\n", branch.name, branch.tip));
    }
    output.push_str("\nProposed decisions:\n");
    let finding_ids: Vec<&str> = plan.finding_reviews.keys().map(String::as_str).collect();
    for (id, decision) in &plan.decisions {
        let shown = super::short_id(id, &finding_ids);
        output.push_str(&format!("  {shown} · {}\n", decision.label()));
    }
    output.push_str(&format!("\nUnreviewed findings: {}\nUnavailable findings: {}\nConflicting decisions: {}\nAccepted reviews changed by proposals: {}\n", plan.summary.unreviewed_findings, plan.summary.unavailable_findings, plan.summary.conflicting_findings, plan.summary.overridden_accepted_reviews));
    output.push_str(&format!("\nRedact replaces each selected exact value throughout supported history on every selected branch. Conflicting decisions may still be affected. Verification has not run. Plan metadata may be sensitive. {capability}\n"));
    output
}

/// Render evidence from a freshly validated scan; never persist scanner fields.
pub(super) fn finding_details(
    plan: &Plan,
    findings: &BTreeMap<String, Finding>,
) -> Vec<serde_json::Value> {
    let known: Vec<&str> = findings
        .values()
        .map(|f| f.secret.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    let redact: Vec<&str> = findings
        .iter()
        .filter(|(id, _)| plan.decisions.get(*id) == Some(&sherlock_domain::Review::Redact))
        .map(|(_, f)| f.secret.as_str())
        .collect();
    findings.iter().map(|(id, finding)| {
        let proposed = plan.decisions.get(id);
        let effective = proposed.unwrap_or(&finding.review);
        serde_json::json!({
            "id": super::mask(id, &known), "scanner": super::mask(finding.scanner, &known),
            "rule": super::mask(&finding.rule, &known), "path": super::mask(&finding.file, &known),
            "line": super::mask(&finding.line, &known), "commit": super::mask(&finding.commit, &known),
            "accepted": super::mask(finding.review.label(), &known),
            "proposed": proposed.map(|review| super::mask(review.label(), &known)),
            "conflict": redact.contains(&finding.secret.as_str()) && matches!(effective, sherlock_domain::Review::FalsePositive | sherlock_domain::Review::AcceptedRisk),
        })
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sherlock_domain::Review;
    use sherlock_git::RefSnapshot;

    #[test]
    fn review_output_includes_scope_and_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let mut plan = Plan::create(
            dir.path(),
            "gitleaks".into(),
            1,
            BTreeMap::from([("f".repeat(64), Review::Redact)]),
            &[RefSnapshot {
                name: "refs/heads/main".into(),
                tip: "abcd".into(),
            }],
            &["sensitive-value"],
        )
        .unwrap();
        plan.set_summary(PlanSummary {
            unreviewed_findings: 2,
            unavailable_findings: 0,
            conflicting_findings: 1,
            overridden_accepted_reviews: 1,
        });
        let human = display(&plan, "identifier", false);
        assert!(human.contains("Unreviewed findings: 2"));
        assert!(human.contains("Conflicting decisions: 1"));
        assert!(human.contains("Verification has not run"));
        assert!(!human.contains("sensitive-value"));
        let json: serde_json::Value =
            serde_json::from_str(&display(&plan, "identifier", true)).unwrap();
        assert_eq!(json["plan"]["summary"]["conflicting_findings"], 1);
        assert!(json["warning"]
            .as_str()
            .unwrap()
            .contains("Verification has not run"));
    }
}
