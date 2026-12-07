//! Terminal entry point for Sherlock. The desktop application remains the default binary.
use clap::{CommandFactory, Parser};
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
#[path = "sherlock_cli/args.rs"]
mod args;
#[path = "sherlock_cli/plan_store.rs"]
mod plan_store;
#[path = "sherlock_cli/planning.rs"]
mod planning;
#[path = "sherlock_cli/proposal.rs"]
mod proposal_cli;
#[path = "sherlock_cli/skill.rs"]
mod skill;

fn short_id<'a>(id: &'a str, ids: &[&str]) -> &'a str {
    for len in 4..=id.len() {
        if ids
            .iter()
            .all(|other| *other == id || !other.starts_with(&id[..len]))
        {
            return &id[..len];
        }
    }
    id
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

fn available(program: &str) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|dir| {
        let path = dir.join(program);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            path.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            path.is_file()
        }
    })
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

fn escape_terminal(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().to_string().chars().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

fn render(
    findings: &[Finding],
    scanner: Scanner,
    explicit: bool,
    json: bool,
    ids: &[Option<String>],
    proposals: &std::collections::BTreeMap<String, sherlock_domain::Review>,
) -> String {
    let mut seen_values = std::collections::HashSet::new();
    let values: Vec<&str> = findings
        .iter()
        .map(|f| f.secret.as_str())
        .filter(|s| !s.is_empty() && seen_values.insert(*s))
        .collect();
    let safe = |s: &str| {
        if explicit {
            s.to_owned()
        } else {
            mask(s, &values)
        }
    };
    let entries: Vec<_> = findings.iter().enumerate().map(|(index, f)| serde_json::json!({
        "id": ids.get(index).and_then(|id| id.as_ref()).filter(|id| explicit || !values.iter().any(|value| id.contains(value))),
        "proposal": ids.get(index).and_then(|id| id.as_ref()).and_then(|id| proposals.get(id)).map(|review| safe(review.label())),
        "scanner": safe(f.scanner), "rule": safe(&f.rule), "path": safe(&f.file),
        "commit": safe(&f.commit), "line": safe(&f.line),
        "value": if f.secret.is_empty() { serde_json::Value::Null } else if explicit {
            serde_json::Value::String(f.secret.clone())
        } else { serde_json::Value::String("[MASKED]".into()) },
        "review": safe(f.review.label()),
        "identity_complete": !f.commit.is_empty() && !f.file.is_empty() && !f.line.is_empty() && !f.secret.is_empty(),
    })).collect();
    if json {
        serde_json::to_string_pretty(&serde_json::json!({"schema_version": 1, "scanner": safe(scanner.label()), "findings": entries})).expect("JSON values serialize")
    } else {
        let mut out = format!(
            "Scanner: {}\nFindings: {}\n",
            safe(scanner.label()),
            entries.len()
        );
        let known_ids: Vec<&str> = ids.iter().filter_map(|id| id.as_deref()).collect();
        for (index, e) in entries.into_iter().enumerate() {
            let visible_id = ids
                .get(index)
                .and_then(|id| id.as_deref())
                .map(|id| short_id(id, &known_ids))
                .filter(|id| explicit || !values.iter().any(|value| id.contains(value)))
                .unwrap_or("(unavailable)");
            out.push_str(&format!(
                "{} · {} · {} · {}:{} · commit {} · {} · proposal {} · value {}\n",
                visible_id,
                escape_terminal(e["scanner"].as_str().unwrap_or("")),
                escape_terminal(e["rule"].as_str().unwrap_or("")),
                escape_terminal(e["path"].as_str().unwrap_or("")),
                escape_terminal(e["line"].as_str().unwrap_or("")),
                escape_terminal(e["commit"].as_str().unwrap_or("")),
                escape_terminal(e["review"].as_str().unwrap_or("")),
                escape_terminal(e["proposal"].as_str().unwrap_or("(none)")),
                escape_terminal(e["value"].as_str().unwrap_or("(unavailable)"))
            ));
        }
        out.push_str("Metadata such as paths and commits may be sensitive.\n");
        if ids.iter().any(Option::is_some) {
            out.push_str("Next: sherlock-cli propose --id ID --decision redact|false-positive|accepted-risk|unreviewed\n");
        }
        out
    }
}

fn main() -> ExitCode {
    let raw: Vec<std::ffi::OsString> = env::args_os().collect();
    let json = raw.iter().any(|a| a == "--json");
    let is_apply = raw.get(1).is_some_and(|a| a == "apply");
    let cli = match args::Cli::try_parse_from(&raw) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            let invalid_arg = error
                .get(clap::error::ContextKind::InvalidArg)
                .map(ToString::to_string);
            let message = match error.kind() {
                clap::error::ErrorKind::InvalidValue | clap::error::ErrorKind::ValueValidation
                    if invalid_arg.as_deref().is_some_and(|arg| arg.starts_with("--scanner ")) =>
                    "--scanner requires gitleaks, trufflehog, or both.",
                clap::error::ErrorKind::InvalidValue | clap::error::ErrorKind::ValueValidation
                    if invalid_arg.as_deref().is_some_and(|arg| arg.starts_with("--repo ")) =>
                    "--repo requires a path.",
                clap::error::ErrorKind::InvalidValue | clap::error::ErrorKind::ValueValidation =>
                    "An option value is missing or invalid. Run the command with --help for accepted values.",
                clap::error::ErrorKind::MissingRequiredArgument
                    if raw.get(1).is_some_and(|arg| arg == "propose") =>
                    "Propose requires --id and --decision redact|false-positive|accepted-risk|unreviewed.",
                clap::error::ErrorKind::MissingRequiredArgument
                    if raw.get(1).is_some_and(|arg| arg == "plan") && raw.get(2).is_some_and(|arg| arg == "create") =>
                    "Select at least one full branch ref with --ref.",
                clap::error::ErrorKind::MissingRequiredArgument if is_apply =>
                    "Apply requires PLAN_ID. Run plan list to see saved plans.",
                clap::error::ErrorKind::MissingRequiredArgument | clap::error::ErrorKind::MissingSubcommand =>
                    "A required argument or command is missing. Run the command with --help for usage.",
                clap::error::ErrorKind::ArgumentConflict =>
                    "Arguments conflict or were repeated. Run the command with --help for usage.",
                clap::error::ErrorKind::TooFewValues =>
                    "An option requires a value. Run the command with --help for usage.",
                _ => "Invalid command or arguments. Run sherlock-cli --help for usage.",
            };
            if json {
                if is_apply {
                    eprintln!(
                        "{}",
                        serde_json::json!({"schema_version":1,"type":"error","error":{"message":message}})
                    );
                } else {
                    eprintln!(
                        "{}",
                        serde_json::json!({"schema_version":1,"error":{"message":message}})
                    );
                }
            } else {
                eprintln!("Error: {message}");
            }
            return ExitCode::FAILURE;
        }
    };
    let Some(command) = cli.command else {
        let _ = args::Cli::command().print_help();
        println!();
        return ExitCode::SUCCESS;
    };
    if let args::Command::Apply(opts) = command {
        return match apply_cli::run(opts) {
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
        let opts = match command {
            args::Command::Plan(opts) => return planning::run(opts.command),
            args::Command::Skill(opts) => {
                return match opts.command {
                    None => Ok(skill::text().to_owned()),
                    Some(args::SkillCommand::Reference { name }) => skill::reference(name.label())
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            "Choose a skill reference: investigation, planning, or execution."
                                .into()
                        }),
                    Some(args::SkillCommand::Install(scope)) => {
                        let base = if scope.project {
                            repository(None)?.join(".agents/skills")
                        } else {
                            PathBuf::from(
                                env::var_os("HOME").ok_or("Could not determine home directory.")?,
                            )
                            .join(".agents/skills")
                        };
                        let installed = skill::install(&base)
                            .map_err(|e| format!("Could not install skill: {e}"))?;
                        Ok(format!("Installed skill at {}", installed.display()))
                    }
                }
            }
            args::Command::Propose(proposal) => {
                let mut requested = proposal.ids;
                if let Some(id) = proposal.id {
                    requested.push(id);
                }
                use std::io::IsTerminal;
                let interactive = requested.is_empty() && proposal.decision.is_none();
                if interactive
                    && (!std::io::stdin().is_terminal()
                        || !std::io::stderr().is_terminal()
                        || proposal.common.json)
                {
                    return Err(
                        "Non-interactive proposals require finding IDs and --decision.".into(),
                    );
                }
                if !interactive && (requested.is_empty() || proposal.decision.is_none()) {
                    return Err("Propose requires finding IDs and --decision.".into());
                }
                let opts = Options {
                    repo: proposal.common.repo,
                    json: proposal.common.json,
                    scanner_binary: proposal.binaries.scanner_binary,
                    trufflehog_binary: proposal.binaries.trufflehog_binary,
                    git_binary: proposal.binaries.git_binary,
                    ..Options::default()
                };
                if opts.scanner_binary.is_some() != opts.git_binary.is_some() {
                    return Err(
                        "Pinned scans require both --scanner-binary and --git-binary.".into(),
                    );
                }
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
                let store = InvestigationStore::standard(&repo)
                    .map_err(|_| "Could not open investigation.")?;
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
                    return Err(
                        "TruffleHog binary requires pinned scanner and Git binaries.".into(),
                    );
                }
                let mut findings = match &pinned {
                    Some(pinned) => pinned.scan(&repo),
                    None => sherlock_scan::scan(&repo, scanner),
                }
                .map_err(|_| "Scan failed; proposal was not saved.")?;
                sherlock_reviews::ReviewStore::standard()
                    .and_then(|store| store.restore(&repo, &mut findings))
                    .map_err(|_| "Could not restore accepted desktop reviews.")?;
                let mut known = Vec::new();
                for finding in &findings {
                    match store.identify(finding) {
                        Ok(id) => known.push((id, finding)),
                        Err(_)
                            if finding.commit.is_empty()
                                || finding.file.is_empty()
                                || finding.line.is_empty()
                                || finding.secret.is_empty() => {}
                        Err(_) => {
                            return Err(
                                "Could not identify findings; proposal was not saved.".into()
                            )
                        }
                    }
                }
                let known_ids: Vec<String> = known.iter().map(|(id, _)| id.clone()).collect();
                let mut values: Vec<&str> = findings
                    .iter()
                    .map(|f| f.secret.as_str())
                    .filter(|v| !v.is_empty())
                    .collect();
                let mut selected: Vec<(&String, &Finding, sherlock_domain::Review)> = Vec::new();
                if interactive {
                    if known.is_empty() {
                        return Err("No identifiable findings are available.".into());
                    }
                    let chosen = proposal_cli::choose(&known, &state.proposals, &values)?;
                    for (id, finding) in &known {
                        if let Some(review) = chosen.get(id) {
                            selected.push((id, finding, review.clone()));
                        }
                    }
                    if selected.is_empty() {
                        return Ok("No proposals changed.".into());
                    }
                } else {
                    let review = proposal.decision.unwrap().review();
                    for id in &requested {
                        if id.len() < 4
                            || !id
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                        {
                            return Err("Finding ID must be a lowercase hexadecimal prefix of at least four characters.".into());
                        }
                        let matching: Vec<_> = known
                            .iter()
                            .filter(|(current, _)| current.starts_with(id))
                            .collect();
                        if matching.is_empty() {
                            return Err("Finding ID was not found; proposal was not saved.".into());
                        }
                        if matching.len() != 1 {
                            let known_refs: Vec<&str> =
                                known_ids.iter().map(String::as_str).collect();
                            let choices: Vec<&str> = matching
                                .iter()
                                .map(|(id, _)| short_id(id, &known_refs))
                                .filter(|id| !values.iter().any(|v| id.contains(v)))
                                .collect();
                            let options = if choices.is_empty() {
                                String::new()
                            } else {
                                format!(" Choose one of: {}.", choices.join(", "))
                            };
                            return Err(format!(
                                "Finding ID is ambiguous.{options} Proposal was not saved."
                            ));
                        }
                        if !selected
                            .iter()
                            .any(|(selected_id, _, _)| *selected_id == &matching[0].0)
                        {
                            selected.push((&matching[0].0, matching[0].1, review.clone()));
                        }
                    }
                }
                let current = match &pinned {
                    Some(scanner) => scanner.scan(&repo),
                    None => sherlock_scan::scan(&repo, scanner),
                }
                .map_err(|_| "Could not recheck findings; no proposals saved.")?;
                values.extend(
                    current
                        .iter()
                        .map(|finding| finding.secret.as_str())
                        .filter(|value| !value.is_empty()),
                );
                let current_ids: std::collections::HashSet<String> = current
                    .iter()
                    .filter_map(|f| store.identify(f).ok())
                    .collect();
                if selected.iter().any(|(id, _, _)| !current_ids.contains(*id)) {
                    return Err("Findings changed; no proposals saved. Scan and try again.".into());
                }
                if requested.iter().any(|prefix| {
                    current_ids
                        .iter()
                        .filter(|id| id.starts_with(prefix))
                        .count()
                        != 1
                }) {
                    return Err(
                        "Finding IDs changed or became ambiguous; no proposals saved.".into(),
                    );
                }
                let batch: Vec<_> = selected
                    .iter()
                    .map(|(_, finding, review)| (*finding, review.clone()))
                    .collect();
                store
                    .propose_batch_if_revision(&batch, state.revision)
                    .map_err(|_| "Investigation changed or proposal could not be saved.")?;
                let id = selected[0].0;
                let decision = proposal.decision.map(|d| mask(d.label(), &values));
                return if opts.json {
                    let safe_id = (!values.iter().any(|value| id.contains(value))).then_some(id);
                    Ok(serde_json::json!({"schema_version":1,"id":safe_id,"proposal":decision,"ids":selected.iter().map(|(id, _, _)| (!values.iter().any(|value| id.contains(value))).then_some(*id)).collect::<Vec<_>>(),"scanner_profile":mask(pinned.as_ref().map(|p| p.profile().profile.as_str()).unwrap_or("standard"), &values)}).to_string())
                } else {
                    let known: Vec<&str> = known_ids.iter().map(String::as_str).collect();
                    let prefix = short_id(id, &known);
                    let shown_id = if values.iter().any(|value| prefix.contains(value)) {
                        "(unavailable)"
                    } else {
                        prefix
                    };
                    let message = if selected.len() == 1 {
                        format!(
                            "Saved proposal for {shown_id}: {} (scanner profile: {})",
                            decision.as_deref().unwrap_or("updated"),
                            pinned
                                .as_ref()
                                .map(|p| p.profile().profile.as_str())
                                .unwrap_or("standard")
                        )
                    } else {
                        format!(
                            "Saved proposals for {} findings (scanner profile: {}).",
                            selected.len(),
                            pinned
                                .as_ref()
                                .map(|p| p.profile().profile.as_str())
                                .unwrap_or("standard")
                        )
                    };
                    Ok(mask(&message, &values))
                };
            }
            args::Command::Scan(scan) => Options {
                repo: scan.common.repo,
                json: scan.common.json,
                scanner_binary: scan.binaries.scanner_binary,
                trufflehog_binary: scan.binaries.trufflehog_binary,
                git_binary: scan.binaries.git_binary,
                scanner: scan.scanner.map(Into::into),
                explicit: scan.explicit,
            },
            args::Command::Apply(_) => unreachable!(),
        };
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
    fn rejects_unknown_scanner() {
        assert!(args::Cli::try_parse_from(["sherlock-cli", "scan", "--scanner", "other"]).is_err());
    }
}
