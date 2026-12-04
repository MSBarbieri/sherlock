//! Terminal entry point for Sherlock. The desktop application remains the default binary.
use sherlock_domain::Finding;
use sherlock_investigation::InvestigationStore;
use sherlock_scan::Scanner;
use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[path = "sherlock_cli/apply.rs"]
mod apply_cli;
#[path = "sherlock_cli/plan_store.rs"]
mod plan_store;
#[path = "sherlock_cli/planning.rs"]
mod planning;
#[path = "sherlock_cli/skill.rs"]
mod skill;

const HELP: &str = "\
Sherlock CLI

Usage: sherlock-cli scan [--repo PATH] [--scanner gitleaks|trufflehog|both] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json] [--explicit]
       sherlock-cli propose --id ID --decision redact|false-positive|accepted-risk|unreviewed [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]
       sherlock-cli plan create --ref FULL_REF [--ref FULL_REF ...] [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]
       sherlock-cli apply PLAN_ID --scanner-binary PATH --git-binary PATH [--trufflehog-binary PATH] [--repo PATH] [--yes] [--acknowledge-conflicts] [--json]
       sherlock-cli plan show PLAN_ID [--json]
       sherlock-cli plan list [--repo PATH] [--json]
       sherlock-cli plan delete PLAN_ID [--repo PATH] [--json]
       sherlock-cli skill
       sherlock-cli skill reference investigation|planning|execution
       sherlock-cli skill install --project|--global

Scan committed repository history with installed scanners. Detected values are masked
by default. --explicit reveals values in this command's output, including JSON.
Paths and other metadata can also be sensitive. Findings are not persisted by scan.
Pinned Gitleaks uses built-in rules only and excludes repository custom rules and
ignore files. For both, --scanner-binary selects Gitleaks and --trufflehog-binary
selects TruffleHog; for either scanner alone, --scanner-binary selects that scanner.
Apply requires an explicitly approved pinned plan.
";

fn command_help(args: &[String]) -> Option<&'static str> {
    let words: Vec<&str> = args
        .iter()
        .take_while(|arg| !arg.starts_with('-'))
        .map(String::as_str)
        .collect();
    match words.as_slice() {
        [] => Some(HELP),
        ["scan"] => Some("Usage: sherlock-cli scan [--repo PATH] [--scanner gitleaks|trufflehog|both] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json] [--explicit]\n\nScan committed history. Values are masked unless --explicit is supplied.\nExample: sherlock-cli scan --scanner gitleaks\n"),
        ["propose"] => Some("Usage: sherlock-cli propose --id ID --decision redact|false-positive|accepted-risk|unreviewed [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]\n\nSave a proposed decision for a finding from the latest scan.\nExample: sherlock-cli propose --id FINDING_ID --decision redact\n"),
        ["plan"] => Some("Usage: sherlock-cli plan create|show|list|delete [OPTIONS]\n\nUse sherlock-cli plan COMMAND --help for command-specific usage.\n"),
        ["plan", "create"] => Some("Usage: sherlock-cli plan create --ref FULL_REF [--ref FULL_REF ...] [--repo PATH] [--scanner-binary PATH --git-binary PATH] [--trufflehog-binary PATH] [--json]\n\nCreate a reviewable plan from proposed decisions. Pinned binaries are required for an executable plan.\nExample: sherlock-cli plan create --ref refs/heads/main\n"),
        ["plan", "show"] => Some("Usage: sherlock-cli plan show PLAN_ID [--json]\n\nShow a saved plan for review.\n"),
        ["plan", "list"] => Some("Usage: sherlock-cli plan list [--repo PATH] [--json]\n\nList saved plans for the repository.\n"),
        ["plan", "delete"] => Some("Usage: sherlock-cli plan delete PLAN_ID [--repo PATH] [--json]\n\nDelete a saved local plan.\n"),
        ["apply"] => Some("Usage: sherlock-cli apply PLAN_ID --scanner-binary PATH --git-binary PATH [--trufflehog-binary PATH] [--repo PATH] [--yes] [--acknowledge-conflicts] [--json]\n\nApply an approved pinned plan and verify the resulting redacted branches.\n"),
        ["skill"] | ["skill", "reference"] | ["skill", "install"] => Some("Usage: sherlock-cli skill [reference investigation|planning|execution | install --project|--global]\n\nShow, inspect, or install the bundled agent skill.\n"),
        _ => None,
    }
}

#[derive(Default)]
struct Options {
    repo: Option<PathBuf>,
    scanner: Option<Scanner>,
    scanner_binary: Option<PathBuf>,
    trufflehog_binary: Option<PathBuf>,
    git_binary: Option<PathBuf>,
    json: bool,
    explicit: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => opts.json = true,
            "--explicit" => opts.explicit = true,
            "--repo" => {
                i += 1;
                opts.repo = Some(PathBuf::from(args.get(i).ok_or("--repo requires a path")?));
            }
            "--scanner" => {
                i += 1;
                opts.scanner = Some(match args.get(i).map(String::as_str) {
                    Some("gitleaks") => Scanner::Gitleaks,
                    Some("trufflehog") => Scanner::TruffleHog,
                    Some("both") => Scanner::Both,
                    _ => return Err("--scanner requires gitleaks, trufflehog, or both".into()),
                });
            }
            "--scanner-binary" => {
                i += 1;
                if opts.scanner_binary.is_some() {
                    return Err("Scanner binary specified more than once".into());
                }
                opts.scanner_binary = Some(PathBuf::from(
                    args.get(i).ok_or("--scanner-binary requires a path")?,
                ));
            }
            "--git-binary" => {
                i += 1;
                if opts.git_binary.is_some() {
                    return Err("Git binary specified more than once".into());
                }
                opts.git_binary = Some(PathBuf::from(
                    args.get(i).ok_or("--git-binary requires a path")?,
                ));
            }
            "--trufflehog-binary" => {
                i += 1;
                if opts.trufflehog_binary.is_some() {
                    return Err("TruffleHog binary specified more than once".into());
                }
                opts.trufflehog_binary = Some(PathBuf::from(
                    args.get(i).ok_or("--trufflehog-binary requires a path")?,
                ));
            }
            _ => return Err("Unknown argument. Run sherlock-cli --help for usage.".into()),
        }
        i += 1;
    }
    Ok(opts)
}

fn available(program: &str) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .any(|dir| dir.join(program).is_file())
}

fn scanner_or_default(scanner: Option<Scanner>) -> Result<Scanner, String> {
    if let Some(scanner) = scanner {
        return Ok(scanner);
    }
    match (available("gitleaks"), available("trufflehog")) {
        (true, true) => Ok(Scanner::Both),
        (true, false) => Ok(Scanner::Gitleaks),
        (false, true) => Ok(Scanner::TruffleHog),
        _ => Err("No supported scanner found on PATH. Install Gitleaks or TruffleHog, or select one with --scanner.".into()),
    }
}

fn repository(path: Option<&Path>) -> Result<PathBuf, String> {
    let path = path.unwrap_or(Path::new("."));
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(path)
        .output()
        .map_err(|_| "Could not start Git or open the repository directory.")?;
    if !output.status.success() {
        return Err("Could not find a Git working tree at the selected path.".into());
    }
    let root = String::from_utf8(output.stdout).map_err(|_| "Repository path is not UTF-8.")?;
    sherlock_git::open_repository(Path::new(root.trim_end_matches(['\r', '\n'])))
        .map_err(|_| "Could not open the Git repository.".into())
}

/// Mask all occurrences, including overlapping values, without exposing scanner metadata.
fn mask(text: &str, secrets: &[&str]) -> String {
    let mut ranges = Vec::new();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        for (start, _) in text.match_indices(secret) {
            ranges.push((start, start + secret.len()));
        }
        // match_indices skips overlaps of the same value.
        for (start, _) in text.char_indices() {
            if text[start..].starts_with(secret) {
                ranges.push((start, start + secret.len()));
            }
        }
    }
    ranges.sort_unstable();
    let mut out = String::new();
    let mut end = 0;
    for (start, stop) in ranges {
        if start < end {
            if stop > end {
                end = stop;
            }
            continue;
        }
        if start > end {
            out.push_str(&text[end..start]);
        }
        out.push_str("[MASKED]");
        end = stop;
    }
    out.push_str(&text[end..]);
    out
}

fn render(
    findings: &[Finding],
    scanner: Scanner,
    explicit: bool,
    json: bool,
    ids: &[Option<String>],
    proposals: &std::collections::BTreeMap<String, sherlock_domain::Review>,
) -> String {
    let values: Vec<&str> = findings
        .iter()
        .map(|f| f.secret.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    let safe = |s: &str| {
        if explicit {
            s.to_owned()
        } else {
            mask(s, &values)
        }
    };
    let entries: Vec<_> = findings.iter().enumerate().map(|(index, f)| serde_json::json!({
        "id": ids.get(index).and_then(|id| id.as_ref()),
        "proposal": ids.get(index).and_then(|id| id.as_ref()).and_then(|id| proposals.get(id)).map(|review| review.label()),
        "scanner": safe(f.scanner), "rule": safe(&f.rule), "path": safe(&f.file),
        "commit": safe(&f.commit), "line": safe(&f.line),
        "value": if f.secret.is_empty() { serde_json::Value::Null } else if explicit {
            serde_json::Value::String(f.secret.clone())
        } else { serde_json::Value::String("[MASKED]".into()) },
        "review": f.review.label(),
        "identity_complete": !f.commit.is_empty() && !f.file.is_empty() && !f.line.is_empty() && !f.secret.is_empty(),
    })).collect();
    if json {
        serde_json::to_string_pretty(&serde_json::json!({"schema_version": 1, "scanner": scanner.label(), "findings": entries})).expect("JSON values serialize")
    } else {
        let mut out = format!(
            "Scanner: {}\nFindings: {}\n",
            scanner.label(),
            entries.len()
        );
        for e in entries {
            out.push_str(&format!(
                "{} · {} · {} · {}:{} · commit {} · {} · proposal {} · value {}\n",
                e["id"].as_str().unwrap_or("(unavailable)"),
                e["scanner"].as_str().unwrap_or(""),
                e["rule"].as_str().unwrap_or(""),
                e["path"].as_str().unwrap_or(""),
                e["line"].as_str().unwrap_or(""),
                e["commit"].as_str().unwrap_or(""),
                e["review"].as_str().unwrap_or(""),
                e["proposal"].as_str().unwrap_or("(none)"),
                e["value"].as_str().unwrap_or("(unavailable)")
            ));
        }
        out
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        return match command_help(&args) {
            Some(help) => {
                print!("{help}");
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("Error: Unknown command. Run sherlock-cli --help for usage.");
                ExitCode::FAILURE
            }
        };
    }
    let json = args.iter().any(|a| a == "--json");
    if args[0] == "apply" {
        return match apply_cli::run(&args[1..]) {
            Ok(code) => code,
            Err(message) => {
                if json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"schema_version":1,"type":"error","error":{"message":message}})
                    );
                } else {
                    eprintln!("Error: {message}");
                }
                ExitCode::FAILURE
            }
        };
    }
    let result = (|| -> Result<String, String> {
        if args[0] == "plan" {
            return planning::run(&args[1..]);
        }
        if args[0] == "skill" {
            return match &args[1..] {
                [] => Ok(skill::text().to_owned()),
                [action, name] if action == "reference" => {
                    skill::reference(name).map(str::to_owned).ok_or_else(|| {
                        "Choose a skill reference: investigation, planning, or execution.".into()
                    })
                }
                [action, scope] if action == "install" => {
                    let base = match scope.as_str() {
                        "--project" => repository(None)?.join(".agents/skills"),
                        "--global" => PathBuf::from(
                            env::var_os("HOME").ok_or("Could not determine home directory.")?,
                        )
                        .join(".agents/skills"),
                        _ => {
                            return Err(
                                "Choose --project or --global for skill installation.".into()
                            )
                        }
                    };
                    let installed = skill::install(&base)
                        .map_err(|e| format!("Could not install skill: {e}"))?;
                    Ok(format!("Installed skill at {}", installed.display()))
                }
                _ => Err(
                    "Use skill, skill reference NAME, or skill install --project|--global.".into(),
                ),
            };
        }
        if args[0] == "propose" {
            let mut id = None;
            let mut decision = None;
            let mut opts_args = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--id" || args[i] == "--decision" {
                    let value = args.get(i + 1).ok_or("Missing proposal argument.")?;
                    if args[i] == "--id" {
                        id = Some(value.as_str());
                    } else {
                        decision = Some(value.as_str());
                    }
                    i += 2;
                } else {
                    opts_args.push(args[i].clone());
                    if args[i] == "--repo"
                        || args[i] == "--scanner-binary"
                        || args[i] == "--git-binary"
                        || args[i] == "--trufflehog-binary"
                    {
                        i += 1;
                        opts_args.push(args.get(i).ok_or("--repo requires a path")?.clone());
                    }
                    i += 1;
                }
            }
            let opts = parse(&opts_args)?;
            if opts.scanner_binary.is_some() != opts.git_binary.is_some() {
                return Err("Pinned scans require both --scanner-binary and --git-binary.".into());
            }
            if opts.explicit || opts.scanner.is_some() {
                return Err("Proposal uses the scanner from the saved investigation.".into());
            }
            let id = id.ok_or("A finding --id is required.")?;
            let review = match decision {
                Some("redact") => sherlock_domain::Review::Redact,
                Some("false-positive") => sherlock_domain::Review::FalsePositive,
                Some("accepted-risk") => sherlock_domain::Review::AcceptedRisk,
                Some("unreviewed") => sherlock_domain::Review::Unreviewed,
                _ => return Err("Choose a valid --decision.".into()),
            };
            let mut pinned = match opts.scanner_binary.as_deref() {
                Some(path) => Some(
                    sherlock_scan::PinnedGitleaks::from_binaries(
                        path,
                        opts.git_binary.as_deref().unwrap(),
                    )
                    .map_err(|_| "Could not pin trusted scanner and Git binaries.")?,
                ),
                None => None,
            };
            let repo = match &pinned {
                Some(scanner) => {
                    let git = sherlock_git::GitContext::new(
                        scanner.git_executable(),
                        scanner.private_directory(),
                    )
                    .map_err(|_| "Could not initialize trusted Git.")?;
                    sherlock_git::discover_repository_using(
                        opts.repo.as_deref().unwrap_or(Path::new(".")),
                        &git,
                    )
                    .map_err(|_| "Could not find the selected Git repository.")?
                }
                None => repository(opts.repo.as_deref())?,
            };
            let store =
                InvestigationStore::standard(&repo).map_err(|_| "Could not open investigation.")?;
            let state = store.load().map_err(|_| "Could not load investigation.")?;
            let scanner = match state.scanner.as_deref() {
                Some("gitleaks") => Scanner::Gitleaks,
                Some("trufflehog") => Scanner::TruffleHog,
                Some("both") => Scanner::Both,
                _ => return Err("Scan the repository before proposing a decision.".into()),
            };
            if let Some(path) = opts.scanner_binary.as_deref() {
                pinned = Some(
                    sherlock_scan::PinnedGitleaks::from_selection(
                        path,
                        opts.trufflehog_binary.as_deref(),
                        opts.git_binary.as_deref().unwrap(),
                        scanner,
                    )
                    .map_err(|_| "Could not pin trusted scanner and Git binaries.")?,
                );
            } else if opts.trufflehog_binary.is_some() {
                return Err("TruffleHog binary requires pinned scanner and Git binaries.".into());
            }
            let findings = match &pinned {
                Some(pinned) => pinned.scan(&repo),
                None => sherlock_scan::scan(&repo, scanner),
            }
            .map_err(|_| "Scan failed; proposal was not saved.")?;
            let mut matching = Vec::new();
            for finding in &findings {
                match store.identify(finding) {
                    Ok(current) if current == id => matching.push(finding),
                    Ok(_) => {}
                    Err(_)
                        if finding.commit.is_empty()
                            || finding.file.is_empty()
                            || finding.line.is_empty()
                            || finding.secret.is_empty() => {}
                    Err(_) => {
                        return Err("Could not identify findings; proposal was not saved.".into())
                    }
                }
            }
            if matching.len() != 1 {
                return Err("Finding is missing or ambiguous; proposal was not saved.".into());
            }
            store
                .propose_if_revision(matching[0], review, state.revision)
                .map_err(|_| "Investigation changed or proposal could not be saved.")?;
            return if opts.json {
                Ok(serde_json::json!({"schema_version":1,"id":id,"proposal":decision,"scanner_profile":pinned.as_ref().map(|p| p.profile().profile.as_str()).unwrap_or("standard")}).to_string())
            } else {
                Ok(format!(
                    "Saved proposal for {id}: {} (scanner profile: {})",
                    decision.unwrap_or(""),
                    pinned
                        .as_ref()
                        .map(|p| p.profile().profile.as_str())
                        .unwrap_or("standard")
                ))
            };
        }
        if args[0] != "scan" {
            return Err("Unknown command. Run sherlock-cli --help for usage.".into());
        }
        let opts = parse(&args[1..])?;
        if opts.scanner_binary.is_some() != opts.git_binary.is_some() {
            return Err("Pinned scans require both --scanner-binary and --git-binary.".into());
        }
        let selected = if opts.scanner_binary.is_some() {
            opts.scanner.unwrap_or(Scanner::Gitleaks)
        } else {
            scanner_or_default(opts.scanner)?
        };
        let pinned = match opts.scanner_binary.as_deref() {
            Some(path) => Some(
                sherlock_scan::PinnedGitleaks::from_selection(
                    path,
                    opts.trufflehog_binary.as_deref(),
                    opts.git_binary.as_deref().unwrap(),
                    selected,
                )
                .map_err(|_| "Could not pin trusted scanner and Git binaries.")?,
            ),
            None if opts.trufflehog_binary.is_none() => None,
            None => {
                return Err("TruffleHog binary requires pinned scanner and Git binaries.".into())
            }
        };
        let repo = match &pinned {
            Some(scanner) => {
                let git = sherlock_git::GitContext::new(
                    scanner.git_executable(),
                    scanner.private_directory(),
                )
                .map_err(|_| "Could not initialize trusted Git.")?;
                sherlock_git::discover_repository_using(
                    opts.repo.as_deref().unwrap_or(Path::new(".")),
                    &git,
                )
                .map_err(|_| "Could not find the selected Git repository.")?
            }
            None => repository(opts.repo.as_deref())?,
        };
        let scanner = selected;
        let store =
            InvestigationStore::standard(&repo).map_err(|_| "Could not open investigation.")?;
        let current = store.load().map_err(|_| "Could not load investigation.")?;
        let scanner_name = match scanner {
            Scanner::Gitleaks => "gitleaks",
            Scanner::TruffleHog => "trufflehog",
            Scanner::Both => "both",
        };
        // Scanner stderr and parser errors may contain secrets: do not echo them.
        let mut findings = match &pinned {
            Some(scanner) => scanner.scan(&repo),
            None => sherlock_scan::scan(&repo, scanner),
        }
        .map_err(|_| {
            format!(
                "{} scan failed. Check scanner installation and repository access.",
                scanner.label()
            )
        })?;
        sherlock_reviews::ReviewStore::standard()
            .and_then(|store| store.restore(&repo, &mut findings))
            .map_err(|_| "Could not restore saved reviews.")?;
        let mut ids = Vec::with_capacity(findings.len());
        for f in &findings {
            if f.commit.is_empty() || f.file.is_empty() || f.line.is_empty() || f.secret.is_empty()
            {
                ids.push(None);
            } else {
                ids.push(Some(
                    store
                        .identify(f)
                        .map_err(|_| "Could not identify finding.")?,
                ));
            }
        }
        let state = if current.scanner.as_deref() != Some(scanner_name) {
            store
                .set_scanner(scanner_name.to_owned())
                .map_err(|_| "Could not save scanner selection.")?
        } else {
            current
        };
        let rendered = render(
            &findings,
            scanner,
            opts.explicit,
            opts.json,
            &ids,
            &state.proposals,
        );
        if opts.scanner_binary.is_some() {
            let warning = "Pinned scanners use fixed defaults; Gitleaks repository rules, ignore files and inline allowances are excluded. TruffleHog credential verification is disabled. Trusted direct scanner and Git binaries are snapshotted. Source clone configuration, Git helpers and runtime remain trust boundaries. Private mirrors contain sensitive history and can remain after abrupt termination.";
            if opts.json {
                let mut value: serde_json::Value =
                    serde_json::from_str(&rendered).map_err(|_| "Could not encode scan output")?;
                value["scanner_profile_warning"] = serde_json::Value::String(warning.into());
                Ok(value.to_string())
            } else {
                Ok(format!("{warning}\n{rendered}"))
            }
        } else {
            Ok(rendered)
        }
    })();
    match result {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({"schema_version":1,"error":{"message":message}})
                );
            } else {
                eprintln!("Error: {message}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sherlock_domain::Review;
    fn finding(secret: &str, path: &str) -> Finding {
        Finding {
            scanner: "test",
            rule: format!("rule-{secret}"),
            file: path.into(),
            commit: "abc".into(),
            line: "1".into(),
            secret: secret.into(),
            evidence: vec![],
            review: Review::Unreviewed,
        }
    }
    #[test]
    fn masking_covers_metadata_overlaps_and_both_output_formats() {
        let findings = vec![finding("aba", "ababa.env"), finding("bab", "bab.txt")];
        for json in [false, true] {
            let output = render(
                &findings,
                Scanner::Gitleaks,
                false,
                json,
                &[],
                &Default::default(),
            );
            assert!(!output.contains("aba"));
            assert!(!output.contains("bab"));
            assert!(render(
                &findings,
                Scanner::Gitleaks,
                true,
                json,
                &[],
                &Default::default()
            )
            .contains("aba"));
        }
    }
    #[test]
    fn help_is_specific_to_nested_commands() {
        let args = vec!["plan".into(), "create".into(), "--help".into()];
        let help = command_help(&args).unwrap();
        assert!(help.contains("plan create --ref"));
        assert!(!help.contains("plan delete"));
        assert!(command_help(&["plan".into(), "unknown".into(), "--help".into()]).is_none());
    }
    #[test]
    fn rejects_unknown_scanner() {
        assert!(parse(&["--scanner".into(), "other".into()]).is_err());
    }
}
