//! Repository-scoped listing and explicit deletion of local plans.
use super::repository;
use sherlock_plan::storage::PlanStore;
use std::path::PathBuf;

pub fn run(command: &str, args: &[String]) -> Result<String, String> {
    let mut repo = None;
    let mut id = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json => json = true,
            "--repo" if repo.is_none() => {
                i += 1;
                repo = Some(PathBuf::from(args.get(i).ok_or("--repo requires a path.")?));
            }
            value if command == "delete" && id.is_none() && !value.starts_with('-') => {
                id = Some(value.to_owned());
            }
            _ => return Err("Use plan list [--repo PATH] [--json] or plan delete PLAN_ID [--repo PATH] [--json].".into()),
        }
        i += 1;
    }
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
                Ok(format!("Saved plan IDs:\n{}", ids.join("\n")))
            }
        }
        "delete" => {
            let id = id.ok_or("A plan ID is required.")?;
            store
                .delete(&repo, &id)
                .map_err(|_| "Could not delete the specified plan for this repository.")?;
            if json {
                Ok(serde_json::json!({"schema_version":1,"deleted_plan_id":id}).to_string())
            } else {
                Ok(format!("Deleted local plan {id}."))
            }
        }
        _ => Err("Unknown plan command.".into()),
    }
}
