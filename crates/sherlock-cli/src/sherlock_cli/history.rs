//! Durable, repository-scoped records of CLI operations.
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

pub struct History {
    directory: PathBuf,
}

impl History {
    pub fn for_repo(repo: &Path) -> Result<Self, String> {
        Self::for_repo_command(repo, Command::new("git"))
    }

    pub fn for_repo_using(repo: &Path, git: &sherlock_git::GitContext<'_>) -> Result<Self, String> {
        Self::for_repo_command(repo, git.command())
    }

    fn for_repo_command(repo: &Path, mut command: Command) -> Result<Self, String> {
        let output = command
            .args(["rev-parse", "--git-common-dir"])
            .current_dir(repo)
            .output()
            .map_err(|_| "Could not locate operation history.")?;
        if !output.status.success() {
            return Err("Could not locate operation history.".into());
        }
        let path = String::from_utf8(output.stdout).map_err(|_| "Invalid Git directory.")?;
        let dir = PathBuf::from(path.trim_end_matches(['\r', '\n']));
        let dir = if dir.is_absolute() {
            dir
        } else {
            repo.join(dir)
        };
        Ok(Self {
            directory: dir.join("sherlock").join("history"),
        })
    }

    fn prepare(&self) -> Result<(), String> {
        fs::create_dir_all(&self.directory).map_err(|_| "Could not create operation history.")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))
                .map_err(|_| "Could not protect operation history.")?;
        }
        Ok(())
    }

    pub fn start(&self, plan_id: &str, known_values: &[&str]) -> Result<serde_json::Value, String> {
        self.prepare()?;
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(self.directory.join("sequence.lock"))
            .map_err(|_| "Could not open history ordering lock.")?;
        lock.lock_exclusive()
            .map_err(|_| "Could not lock operation ordering.")?;
        let counter_path = self.directory.join("sequence");
        let previous = match fs::read_to_string(&counter_path) {
            Ok(value) => value
                .parse::<u64>()
                .map_err(|_| "Invalid history ordering sequence.")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Records written by versions that did not persist order cannot
                // be ordered against one another; new records follow that cohort.
                if self.all()?.iter().any(|r| r["sequence"].as_u64().is_some()) {
                    return Err("History ordering sequence is missing.".into());
                }
                0
            }
            Err(_) => return Err("Could not read history ordering sequence.".into()),
        };
        if self
            .all()?
            .iter()
            .filter_map(|r| r["sequence"].as_u64())
            .any(|n| n > previous)
        {
            return Err("History ordering sequence is inconsistent.".into());
        }
        let sequence = previous
            .checked_add(1)
            .ok_or("History ordering sequence is full.")?;
        let mut counter = tempfile::NamedTempFile::new_in(&self.directory)
            .map_err(|_| "Could not create history ordering sequence.")?;
        write!(&mut counter, "{sequence}")
            .map_err(|_| "Could not encode history ordering sequence.")?;
        counter
            .as_file()
            .sync_all()
            .map_err(|_| "Could not sync history ordering sequence.")?;
        counter
            .persist(&counter_path)
            .map_err(|_| "Could not save history ordering sequence.")?;
        fs::File::open(&self.directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| "Could not sync history ordering sequence.")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "Could not determine operation time.")?
            .as_nanos();
        for n in 0..1024_u32 {
            let seed = format!("{now:032x}{:08x}{n:08x}", std::process::id());
            let id = format!("{:x}", Sha256::digest(seed.as_bytes()));
            if known_values
                .iter()
                .any(|value| !value.is_empty() && id.contains(value))
            {
                continue;
            }
            let path = self.directory.join(format!("{id}.json"));
            let mut file = tempfile::NamedTempFile::new_in(&self.directory)
                .map_err(|_| "Could not create operation record.")?;
            let record = serde_json::json!({"schema_version": 1, "id": id, "type": "apply", "plan_id": plan_id, "started_ns": now.to_string(), "sequence": sequence, "outcome": "incomplete", "progress": "starting", "sources": [], "mapping_status": "pending", "mappings": [], "verification": null});
            serde_json::to_writer(&mut file, &record)
                .map_err(|_| "Could not encode operation record.")?;
            file.flush()
                .and_then(|_| file.as_file().sync_all())
                .map_err(|_| "Could not save operation record.")?;
            match file.persist_noclobber(&path) {
                Ok(_) => {}
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err("Could not create operation record.".into()),
            }
            fs::File::open(&self.directory)
                .and_then(|d| d.sync_all())
                .map_err(|_| "Could not sync operation history.")?;
            return Ok(record);
        }
        Err("Could not allocate operation ID.".into())
    }

    pub fn update(&self, record: &serde_json::Value) -> Result<(), String> {
        let id = record["id"].as_str().ok_or("Invalid operation ID.")?;
        if !valid_id(id) {
            return Err("Invalid operation ID.".into());
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)
            .map_err(|_| "Could not create operation record.")?;
        serde_json::to_writer(&mut file, record)
            .map_err(|_| "Could not encode operation record.")?;
        file.as_file()
            .sync_all()
            .map_err(|_| "Could not sync operation record.")?;
        file.persist(self.directory.join(format!("{id}.json")))
            .map_err(|_| "Could not update operation record.")?;
        fs::File::open(&self.directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| "Could not sync operation history.")?;
        Ok(())
    }

    fn all(&self) -> Result<Vec<serde_json::Value>, String> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(_) => return Err("Could not read operation history.".into()),
        };
        let mut records = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| "Could not read operation history.")?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".json")) else {
                continue;
            };
            if !valid_id(id) {
                continue;
            }
            let value: serde_json::Value = serde_json::from_slice(
                &fs::read(entry.path()).map_err(|_| "Could not read operation record.")?,
            )
            .map_err(|_| "Invalid operation record.")?;
            if value["id"] != id
                || value["schema_version"] != 1
                || value["type"] != "apply"
                || !matches!(
                    value["outcome"].as_str(),
                    Some("incomplete" | "failed" | "succeeded")
                )
            {
                return Err("Invalid or unsupported operation record.".into());
            }
            records.push(value);
        }
        let mut sequences = std::collections::BTreeSet::new();
        for record in &records {
            if let Some(value) = record.get("sequence") {
                let sequence = value
                    .as_u64()
                    .filter(|n| *n > 0)
                    .ok_or("Invalid operation sequence.")?;
                if !sequences.insert(sequence) {
                    return Err("Duplicate operation sequence.".into());
                }
            }
        }
        records.sort_by(|a, b| {
            b["sequence"]
                .as_u64()
                .cmp(&a["sequence"].as_u64())
                .then_with(|| b["id"].as_str().cmp(&a["id"].as_str()))
        });
        Ok(records)
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn run(opts: super::args::HistoryArgs) -> Result<String, String> {
    let repo = opts.common.repo;
    let json = opts.common.json;
    let id = opts.id.as_deref();
    let repo = super::repository(repo.as_deref())?;
    let records = History::for_repo(&repo)?.all()?;
    let all_ids: Vec<String> = records
        .iter()
        .filter_map(|r| r["id"].as_str().map(str::to_owned))
        .collect();
    let selected: Vec<_> = if let Some(id) = id {
        if id.len() < 4 {
            return Err("Operation ID must have at least four characters.".into());
        }
        let matches: Vec<_> = records
            .into_iter()
            .filter(|r| r["id"].as_str().is_some_and(|v| v.starts_with(id)))
            .collect();
        if matches.is_empty() {
            return Err("No matching operation ID.".into());
        }
        if matches.len() > 1 {
            let known: Vec<&str> = all_ids.iter().map(String::as_str).collect();
            return Err(format!(
                "Ambiguous operation ID; choices: {}",
                matches
                    .iter()
                    .filter_map(|r| r["id"].as_str())
                    .map(|id| super::short_id(id, &known))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        matches
    } else {
        records
    };
    let has_legacy = selected
        .iter()
        .any(|record| record.get("sequence").is_none());
    if json {
        return Ok(serde_json::json!({"schema_version":1,"operations":selected,"legacy_order_unknown":has_legacy}).to_string());
    }
    if selected.is_empty() {
        return Ok("No operations recorded for this repository.".into());
    }
    let mut out = String::from("Operation history (metadata may be sensitive):\n");
    if has_legacy {
        out.push_str("Order among legacy operations is unknown.\n");
    }
    let ids: Vec<&str> = all_ids.iter().map(String::as_str).collect();
    for r in &selected {
        out.push_str(&format!(
            "{} · {} · {} · {}\n",
            super::short_id(r["id"].as_str().unwrap(), &ids),
            r["type"].as_str().unwrap(),
            r["outcome"].as_str().unwrap(),
            r["progress"]
                .as_str()
                .or_else(|| r["progress"]["stage"].as_str())
                .unwrap_or("unknown")
        ));
        if id.is_some() {
            out.push_str(&format!(
                "{}\n",
                serde_json::to_string_pretty(&r)
                    .map_err(|_| "Could not encode operation record.")?
            ));
        }
    }
    Ok(out)
}
