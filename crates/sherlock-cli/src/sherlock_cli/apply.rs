//! CLI consent and reporting for a saved redaction plan.
use super::{planning, repository};
use sherlock_domain::Finding;
use sherlock_investigation::InvestigationStore;
use sherlock_plan::{
    apply::{self, ApplyInput, Progress},
    storage::PlanStore,
};
use sherlock_scan::Scanner;
use std::{
    collections::BTreeMap,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Default)]
struct Options {
    id: Option<String>,
    repo: Option<PathBuf>,
    json: bool,
    yes: bool,
    acknowledge_conflicts: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => opts.json = true,
            "--yes" => opts.yes = true,
            "--acknowledge-conflicts" => opts.acknowledge_conflicts = true,
            "--repo" => {
                i += 1;
                if opts.repo.is_some() {
                    return Err("Repository specified more than once.".into());
                }
                opts.repo = Some(PathBuf::from(args.get(i).ok_or("--repo requires a path.")?));
            }
            value if value.starts_with('-') => return Err("Unknown apply option.".into()),
            value if opts.id.is_none() => opts.id = Some(value.to_owned()),
            _ => {
                return Err(
                    "Use apply PLAN_ID [--repo PATH] [--yes] [--acknowledge-conflicts] [--json]."
                        .into(),
                )
            }
        }
        i += 1;
    }
    if opts.id.is_none() {
        return Err("A plan ID is required.".into());
    }
    Ok(opts)
}

fn progress(event: Progress, json: bool) {
    if json {
        eprintln!(
            "{}",
            serde_json::json!({"schema_version": 1, "type": "progress", "event": event})
        );
    } else {
        let message = match event {
            Progress::Validating => "Validating the approved plan".to_owned(),
            Progress::Rewriting => "Rewriting selected branch histories".to_owned(),
            Progress::BranchesCreated { count } => format!("Created {count} output branch(es)"),
            Progress::VerifyingExact { branch_index } => format!(
                "Checking exact values for output branch {}",
                branch_index + 1
            ),
            Progress::Scanning { branch_index } => {
                format!("Running scanners for output branch {}", branch_index + 1)
            }
            Progress::Complete {
                selected_value_checks_passed,
            } => format!(
                "Selected-value checks {}",
                if selected_value_checks_passed {
                    "passed"
                } else {
                    "failed or are incomplete"
                }
            ),
        };
        eprintln!("{message}");
    }
}

/// Confirm on a real terminal unless the caller has explicitly opted out.
fn confirm(opts: &Options, plan: &sherlock_plan::Plan, id: &str) -> Result<bool, String> {
    if opts.json {
        eprintln!(
            "{}",
            serde_json::json!({"schema_version":1,"type":"plan","plan_id":id,"plan":plan})
        );
    } else {
        eprintln!("{}", planning::display(plan, id, false));
    }
    if opts.yes {
        if plan.summary.conflicting_findings > 0 && !opts.acknowledge_conflicts {
            return Err(
                "Conflicting decisions require --acknowledge-conflicts when using --yes.".into(),
            );
        }
        return Ok(opts.acknowledge_conflicts);
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("Confirmation requires a terminal; after approval, use --yes for non-interactive execution.".into());
    }
    eprint!("Apply this plan and acknowledge any listed conflicts? [y/N] ");
    io::stderr()
        .flush()
        .map_err(|_| "Could not display confirmation.")?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|_| "Could not read confirmation.")?;
    if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
        return Err("Apply cancelled.".into());
    }
    Ok(true)
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let opts = parse(args)?;
    let id = opts.id.as_deref().ok_or("A plan ID is required.")?;
    let plan = PlanStore::standard()
        .and_then(|store| store.load(id))
        .map_err(|_| "Could not load or validate plan.")?;
    let repo = repository(opts.repo.as_deref())?;
    let store = InvestigationStore::standard(&repo).map_err(|_| "Could not open investigation.")?;
    let state = store.load().map_err(|_| "Could not load investigation.")?;
    let scanner_name = state
        .scanner
        .as_deref()
        .ok_or("Scan the repository before applying a plan.")?;
    let scanner = match scanner_name {
        "gitleaks" => Scanner::Gitleaks,
        "trufflehog" => Scanner::TruffleHog,
        "both" => Scanner::Both,
        _ => return Err("Invalid saved scanner selection.".into()),
    };
    let reviews = sherlock_reviews::ReviewStore::standard()
        .map_err(|_| "Could not open accepted reviews.")?;
    let mut findings =
        sherlock_scan::scan(&repo, scanner).map_err(|_| "Scan failed; plan was not applied.")?;
    reviews
        .restore(&repo, &mut findings)
        .map_err(|_| "Could not restore accepted reviews.")?;
    let mut identified: BTreeMap<String, Finding> = BTreeMap::new();
    for finding in findings {
        if finding.commit.is_empty()
            || finding.file.is_empty()
            || finding.line.is_empty()
            || finding.secret.is_empty()
        {
            return Err("A finding has an incomplete identity; plan was not applied.".into());
        }
        let key = store
            .identify(&finding)
            .map_err(|_| "Could not identify findings.")?;
        if identified.insert(key, finding).is_some() {
            return Err("Finding identities are ambiguous; plan was not applied.".into());
        }
    }
    // A changed repository may introduce values appearing in previously safe plan metadata.
    if identified.values().any(|f| {
        !f.secret.is_empty()
            && (id.contains(&f.secret)
                || plan
                    .refs
                    .iter()
                    .any(|r| r.name.contains(&f.secret) || r.tip.contains(&f.secret)))
    }) {
        return Err("Plan metadata contains a detected value; plan was not applied.".into());
    }
    plan.validate(
        &repo,
        scanner_name,
        state.revision,
        &state.proposals,
        &identified,
    )
    .map_err(|_| "Plan is stale or a finding is unavailable; create a new plan.")?;
    let acknowledged = confirm(&opts, &plan, id)?;
    // Keep proposals and accepted reviews stable from final rescan through mutation.
    // Locks are acquired in a consistent order: investigation, then reviews.
    let result = store.with_locked_snapshot(|current, identify| {
        if current != &state {
            return Err("Investigation changed; create a new plan.".into());
        }
        let transaction = reviews
            .transaction()
            .map_err(|_| "Could not lock accepted reviews.")?;
        let mut latest = sherlock_scan::scan(&repo, scanner)
            .map_err(|_| "Scan failed; plan was not applied.")?;
        transaction
            .restore(&repo, &mut latest)
            .map_err(|_| "Could not restore accepted reviews.")?;
        let mut current_findings = BTreeMap::new();
        for finding in latest {
            if finding.commit.is_empty()
                || finding.file.is_empty()
                || finding.line.is_empty()
                || finding.secret.is_empty()
            {
                return Err("A finding has an incomplete identity; plan was not applied.".into());
            }
            let key = identify(&finding).map_err(|_| "Could not identify findings.")?;
            if current_findings.insert(key, finding).is_some() {
                return Err("Finding identities are ambiguous; plan was not applied.".into());
            }
        }
        plan.validate(
            &repo,
            scanner_name,
            current.revision,
            &current.proposals,
            &current_findings,
        )
        .map_err(|_| "Plan is stale or a finding is unavailable; create a new plan.")?;
        apply::apply(
            ApplyInput {
                repo: &repo,
                plan: &plan,
                expected_plan_id: id,
                scanner: scanner_name,
                investigation_revision: current.revision,
                decisions: &current.proposals,
                current_findings: &current_findings,
                reviews: &transaction,
                conflicts_acknowledged: acknowledged,
            },
            |event| progress(event, opts.json),
        )
    })?;
    if opts.json {
        println!(
            "{}",
            serde_json::json!({"schema_version":1,"type":"result","result":result})
        );
    } else {
        println!("Plan {}", result.plan_id);
        for branch in &result.branches {
            println!("{} @ {}: exact-value check {:?}; scanner selected-value check {:?}; scanner findings: {}", branch.name, branch.tip, branch.exact_value_check, branch.scanner_exact_value_check, branch.scanner_findings.map(|n| n.to_string()).unwrap_or_else(|| "unavailable".into()));
        }
        println!(
            "Selected-value checks: {}. Accepted reviews saved: {}. Operation record saved: {}.",
            if result.selected_value_checks_passed {
                "passed"
            } else {
                "failed or incomplete"
            },
            result.review_decisions_saved,
            result.operation_record_saved
        );
        println!("Checks cover selected values and stated history only. Original refs remain sensitive; rotate credentials separately.");
    }
    Ok(
        if result.selected_value_checks_passed
            && result.review_decisions_saved
            && result.operation_record_saved
        {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_exactly_one_plan_and_explicit_flags() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["id".into(), "other".into()]).is_err());
        let options = parse(&["id".into(), "--yes".into(), "--json".into()]).unwrap();
        assert!(options.yes && options.json);
    }
}
