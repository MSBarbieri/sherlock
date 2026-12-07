//! Repository-scoped listing and explicit deletion of local plans.
use super::repository;
use sherlock_plan::storage::PlanStore;
use std::fs;

pub(super) fn all_ids() -> Result<Vec<String>, String> {
    let store = PlanStore::standard().map_err(|_| "Could not open plan storage.")?;
    let entries = match fs::read_dir(store.directory()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("Could not list saved plans.".into()),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let name = entry
            .map_err(|_| "Could not list saved plans.")?
            .file_name();
        if let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".json")) {
            if id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                ids.push(id.to_owned());
            }
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

pub(super) fn resolve_id(prefix: &str) -> Result<String, String> {
    resolve_from(prefix, all_ids()?)
}

pub(super) fn resolve_id_for_repo(prefix: &str, repo: &std::path::Path) -> Result<String, String> {
    let ids = PlanStore::standard()
        .and_then(|store| store.list(repo))
        .map_err(|_| "Could not list saved plans for this repository.")?;
    resolve_from(prefix, ids)
}

fn resolve_from(prefix: &str, ids: Vec<String>) -> Result<String, String> {
    if prefix.len() < 4
        || prefix.len() > 64
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            "Plan ID must be a lowercase hexadecimal prefix of at least four characters.".into(),
        );
    }
    let matches: Vec<_> = ids
        .into_iter()
        .filter(|id| id.starts_with(prefix))
        .collect();
    match matches.as_slice() {
        [] => Err("Plan ID was not found.".into()),
        [id] => Ok(id.clone()),
        _ => {
            let known: Vec<&str> = matches.iter().map(String::as_str).collect();
            let choices: Vec<&str> = known.iter().map(|id| super::short_id(id, &known)).collect();
            Err(format!(
                "Plan ID is ambiguous; choose one of: {}.",
                choices.join(", ")
            ))
        }
    }
}

pub fn run_list(opts: super::args::PlanListArgs) -> Result<String, String> {
    run("list", opts.common.repo, opts.common.json, None)
}

pub fn run_delete(opts: super::args::PlanDeleteArgs) -> Result<String, String> {
    run("delete", opts.common.repo, opts.common.json, Some(opts.id))
}

pub fn run_reset_order(opts: super::args::PlanResetOrderArgs) -> Result<String, String> {
    if !opts.acknowledge_order_loss {
        return Err("Reset requires --acknowledge-order-loss.".into());
    }
    let store = PlanStore::standard().map_err(|_| "Could not open plan storage.")?;
    store
        .reset_order()
        .map_err(|_| "Could not reset plan ordering.")?;
    if opts.json {
        Ok(serde_json::json!({"schema_version": 1, "ordering": "unknown", "scope": "all_repositories"}).to_string())
    } else {
        Ok("Ordering reset for all repositories. Existing plans were preserved; their order is unknown. Specify a plan ID when applying an existing plan.".into())
    }
}

fn run(
    command: &str,
    repo: Option<std::path::PathBuf>,
    json: bool,
    id: Option<String>,
) -> Result<String, String> {
    let repo = repository(repo.as_deref())?;
    let store = PlanStore::standard().map_err(|_| "Could not open plan storage.")?;
    match command {
        "list" => {
            let ids = store
                .list(&repo)
                .map_err(|_| "Could not list saved plans.")?;
            if json {
                Ok(serde_json::json!({"schema_version":1,"plans":ids}).to_string())
            } else if ids.is_empty() {
                Ok("No saved plans for this repository.".into())
            } else {
                let known: Vec<&str> = ids.iter().map(String::as_str).collect();
                let short: Vec<&str> = ids.iter().map(|id| super::short_id(id, &known)).collect();
                Ok(format!("Saved plan IDs:\n{}", short.join("\n")))
            }
        }
        "delete" => {
            let id = resolve_id_for_repo(&id.ok_or("A plan ID is required.")?, &repo)?;
            let all = store
                .list(&repo)
                .map_err(|_| "Could not list saved plans.")?;
            let known: Vec<&str> = all.iter().map(String::as_str).collect();
            let shown_id = super::short_id(&id, &known);
            store
                .delete(&repo, &id)
                .map_err(|_| "Could not delete the specified plan for this repository.")?;
            if json {
                Ok(serde_json::json!({"schema_version":1,"deleted_plan_id":id}).to_string())
            } else {
                Ok(format!("Deleted local plan {shown_id}."))
            }
        }
        _ => Err("Unknown plan command.".into()),
    }
}
