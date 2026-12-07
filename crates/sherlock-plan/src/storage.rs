//! Private, local storage for immutable executable plans.
//!
//! Identifiers are complete lowercase SHA-256 digests of the serialized plan.
//! The digest detects accidental or intentional file edits relative to the
//! requested identifier; it is not an authorization signature.
use crate::Plan;
use directories::ProjectDirs;
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub struct PlanStore {
    directory: PathBuf,
}

const INCOMPLETE_ORDER: &str = "Plan ordering is inconsistent. Review `sherlock-cli plan reset-order --help` for recovery; resetting loses the order of all saved plans.";

fn valid_identifier(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl PlanStore {
    /// Store plans in Sherlock's per-user application data directory.
    pub fn standard() -> Result<Self, String> {
        let dirs = ProjectDirs::from("", "", "sherlock")
            .ok_or("Could not determine an application data directory")?;
        Ok(Self::at(dirs.data_local_dir().join("plans")))
    }

    /// Use the given directory, primarily for isolated callers and tests.
    pub fn at(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }

    fn prepare_directory(&self) -> Result<(), String> {
        fs::create_dir_all(&self.directory).map_err(|_| "Could not create plan directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))
                .map_err(|_| "Could not protect plan directory")?;
        }
        Ok(())
    }

    fn lock_order(&self) -> Result<fs::File, String> {
        self.prepare_directory()?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.directory.join("order.lock"))
            .map_err(|_| "Could not open plan ordering lock")?;
        file.lock_exclusive()
            .map_err(|_| "Could not lock plan ordering")?;
        Ok(file)
    }

    fn order(&self) -> Result<Option<BTreeMap<String, u64>>, String> {
        match fs::read(self.directory.join("order.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| INCOMPLETE_ORDER.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("Could not read plan ordering index".into()),
        }
    }

    fn write_order(&self, order: &BTreeMap<String, u64>) -> Result<(), String> {
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)
            .map_err(|_| "Could not create plan ordering index")?;
        serde_json::to_writer(&mut file, order)
            .map_err(|_| "Could not encode plan ordering index")?;
        file.as_file()
            .sync_all()
            .map_err(|_| "Could not sync plan ordering index")?;
        file.persist(self.directory.join("order.json"))
            .map_err(|_| "Could not save plan ordering index")?;
        fs::File::open(&self.directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| "Could not sync plan directory")?;
        Ok(())
    }

    fn plan_ids(&self) -> Result<Vec<String>, String> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(_) => return Err("Could not list saved plans".into()),
        };
        let mut result = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| "Could not list saved plans")?;
            let name = entry.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) {
                if valid_identifier(id) {
                    result.push(id.to_owned());
                }
            }
        }
        Ok(result)
    }

    fn path(&self, identifier: &str) -> Result<PathBuf, String> {
        if !valid_identifier(identifier) {
            return Err("Invalid plan identifier".into());
        }
        Ok(self.directory.join(format!("{identifier}.json")))
    }

    /// Atomically persist a plan without overwriting an existing artifact.
    pub fn save(&self, plan: &Plan) -> Result<String, String> {
        let identifier = plan.identifier()?;
        let path = self.path(&identifier)?;
        let _lock = self.lock_order()?;
        let mut order = match self.order()? {
            Some(order) => {
                let ids = self.plan_ids()?;
                if ids.len() != order.len() || ids.iter().any(|id| !order.contains_key(id)) {
                    return Err(INCOMPLETE_ORDER.into());
                }
                order
            }
            None => self.plan_ids()?.into_iter().map(|id| (id, 0)).collect(),
        };
        // Publish the baseline before the plan. An interrupted subsequent write
        // leaves an unindexed plan, which latest() rejects rather than guessing.
        self.write_order(&order)?;
        let next = order
            .values()
            .copied()
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("Plan ordering index is full")?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.directory)
            .map_err(|_| "Could not create temporary plan file")?;
        serde_json::to_writer(&mut temp, plan).map_err(|_| "Could not encode plan")?;
        temp.as_file()
            .sync_all()
            .map_err(|_| "Could not sync plan")?;
        temp.persist_noclobber(&path).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                "Plan already exists".to_string()
            } else {
                "Could not save plan".to_string()
            }
        })?;
        order.insert(identifier.clone(), next);
        self.write_order(&order)?;
        Ok(identifier)
    }

    /// Load a saved plan and reject content that no longer matches its name.
    pub fn load(&self, identifier: &str) -> Result<Plan, String> {
        let path = self.path(identifier)?;
        let bytes = fs::read(path).map_err(|_| "Could not read saved plan")?;
        let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| "Invalid saved plan")?;
        if plan.identifier()? != identifier {
            return Err("Saved plan does not match its identifier".into());
        }
        Ok(plan)
    }

    // Inspect older formats too: their IDs hash the exact bytes written to disk.
    fn belongs_to(&self, repo: &Path, identifier: &str) -> Result<bool, String> {
        let bytes = fs::read(self.path(identifier)?).map_err(|_| "Could not read saved plan")?;
        if format!("{:x}", Sha256::digest(&bytes)) != identifier {
            return Err("Saved plan does not match its identifier".into());
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid saved plan")?;
        let path = value
            .get("repository")
            .and_then(serde_json::Value::as_str)
            .ok_or("Invalid saved plan")?;
        let repo = repo
            .canonicalize()
            .map_err(|_| "Could not identify repository")?;
        Ok(repo.to_str() == Some(path))
    }

    /// List verified plan IDs for a repository without exposing other plans.
    pub fn list(&self, repo: &Path) -> Result<Vec<String>, String> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err("Could not list saved plans".into()),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| "Could not list saved plans")?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".json")) else {
                continue;
            };
            if !valid_identifier(id) {
                continue;
            }
            if self.belongs_to(repo, id)? {
                ids.push(id.to_owned());
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    /// Select the latest plan using the durable insertion index. Older plans
    /// predate the index and share an unknown rank; ties are never guessed.
    pub fn latest(&self, repo: &Path) -> Result<Option<String>, String> {
        let _lock = self.lock_order()?;
        let order = self.order()?;
        if let Some(order) = &order {
            let all_ids = self.plan_ids()?;
            if all_ids.len() != order.len() || all_ids.iter().any(|id| !order.contains_key(id)) {
                return Err(INCOMPLETE_ORDER.into());
            }
        }
        let ids = self.list(repo)?;
        if ids.is_empty() {
            return Ok(None);
        }
        if order.is_none() {
            return Err(INCOMPLETE_ORDER.into());
        }
        let mut latest: Option<(u64, String)> = None;
        let mut ambiguous = false;
        for id in ids {
            let rank = match &order {
                Some(order) => *order.get(&id).ok_or(INCOMPLETE_ORDER)?,
                None => 0,
            };
            match &latest {
                Some((previous, _)) if *previous == rank => ambiguous = true,
                Some((previous, _)) if *previous > rank => {}
                _ => {
                    latest = Some((rank, id));
                    ambiguous = false;
                }
            }
        }
        if ambiguous {
            return Err("Plan creation order is ambiguous".into());
        }
        if latest.as_ref().is_some_and(|(rank, _)| *rank == 0) {
            return Err("Plan creation order is unknown; specify a plan ID".into());
        }
        Ok(latest.map(|(_, id)| id))
    }

    /// Reset unknown ordering without deleting plan files or choosing a latest plan.
    /// All existing plans form one unordered cohort; a later save gets a new rank.
    pub fn reset_order(&self) -> Result<(), String> {
        let _lock = self.lock_order()?;
        let order = self.plan_ids()?.into_iter().map(|id| (id, 0)).collect();
        self.write_order(&order)
    }

    /// Delete one verified plan belonging to the selected repository.
    pub fn delete(&self, repo: &Path, identifier: &str) -> Result<(), String> {
        let _lock = self.lock_order()?;
        if !self.belongs_to(repo, identifier)? {
            return Err("Plan belongs to another repository".into());
        }
        if let Some(mut order) = self.order()? {
            if order.remove(identifier).is_some() {
                // Publishing the index first makes an interrupted delete fail closed:
                // the still-present plan will be unindexed until recovery.
                self.write_order(&order)?;
            }
        }
        fs::remove_file(self.path(identifier)?).map_err(|_| "Could not remove saved plan")?;
        fs::File::open(&self.directory)
            .and_then(|d| d.sync_all())
            .map_err(|_| "Could not sync plan directory".into())
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlannedRef;
    use sherlock_domain::Review;
    use std::collections::BTreeMap;

    fn plan() -> Plan {
        Plan {
            version: 3,
            repository: "/test/repository".into(),
            scanner: "gitleaks".into(),
            investigation_revision: 3,
            decisions: BTreeMap::from([("a".repeat(64), Review::Redact)]),
            summary: crate::PlanSummary::default(),
            finding_reviews: BTreeMap::from([("a".repeat(64), Review::Unreviewed)]),
            finding_evidence: BTreeMap::from([("a".repeat(64), "b".repeat(64))]),
            pinned_scanner: None,
            refs: vec![PlannedRef {
                name: "refs/heads/main".into(),
                tip: "abcdef".into(),
            }],
        }
    }

    #[test]
    fn saves_privately_without_overwriting_and_detects_tampering() {
        let directory = tempfile::tempdir().unwrap();
        let store = PlanStore::at(directory.path().join("plans"));
        let original = plan();
        let id = store.save(&original).unwrap();
        assert_eq!(store.load(&id).unwrap(), original);
        assert!(store
            .save(&original)
            .unwrap_err()
            .contains("already exists"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(store.directory())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(store.path(&id).unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let mut altered = original;
        altered.scanner = "both".into();
        fs::write(
            store.path(&id).unwrap(),
            serde_json::to_vec(&altered).unwrap(),
        )
        .unwrap();
        assert!(store.load(&id).unwrap_err().contains("does not match"));
    }

    #[test]
    fn latest_selects_newest_plan_for_repository_and_refuses_tampering() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let store = PlanStore::at(root.path().join("plans"));
        assert!(store.latest(&repo).unwrap().is_none());
        let mut original = plan();
        original.repository = repo.canonicalize().unwrap().to_str().unwrap().into();
        let first = store.save(&original).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        original.scanner = "both".into();
        let second = store.save(&original).unwrap();
        assert_ne!(first, second);
        assert_eq!(store.latest(&repo).unwrap(), Some(second.clone()));
        let first_file = fs::OpenOptions::new()
            .write(true)
            .open(store.path(&first).unwrap())
            .unwrap();
        first_file
            .set_times(fs::FileTimes::new().set_modified(std::time::SystemTime::now()))
            .unwrap();
        assert_eq!(store.latest(&repo).unwrap(), Some(second.clone()));
        let mut unindexed = original.clone();
        unindexed.investigation_revision += 1;
        let missing_id = unindexed.identifier().unwrap();
        fs::write(
            store.path(&missing_id).unwrap(),
            serde_json::to_vec(&unindexed).unwrap(),
        )
        .unwrap();
        assert!(store.latest(&repo).is_err());
        fs::remove_file(store.path(&missing_id).unwrap()).unwrap();
        fs::write(store.path(&second).unwrap(), b"corrupt").unwrap();
        assert!(store.latest(&repo).is_err());
    }

    #[test]
    fn latest_refuses_missing_indexed_plan_but_allows_intentional_delete() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let store = PlanStore::at(root.path().join("plans"));
        let mut first = plan();
        first.repository = repo.canonicalize().unwrap().to_str().unwrap().into();
        let older = store.save(&first).unwrap();
        first.scanner = "both".into();
        let newer = store.save(&first).unwrap();
        let bytes = fs::read(store.path(&newer).unwrap()).unwrap();
        fs::remove_file(store.path(&newer).unwrap()).unwrap();
        assert!(
            store.latest(&repo).is_err(),
            "must not fall back after an unexpected loss"
        );
        fs::write(store.path(&newer).unwrap(), bytes).unwrap();
        store.delete(&repo, &newer).unwrap();
        assert_eq!(store.latest(&repo).unwrap(), Some(older));
    }

    #[test]
    fn explicit_order_recovery_preserves_plans_without_guessing_their_order() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let store = PlanStore::at(root.path().join("plans"));
        let mut p = plan();
        p.repository = repo.canonicalize().unwrap().to_str().unwrap().into();
        let first = store.save(&p).unwrap();
        p.scanner = "both".into();
        let second = store.save(&p).unwrap();
        p.scanner = "trufflehog".into();
        let lost = store.save(&p).unwrap();
        fs::remove_file(store.path(&lost).unwrap()).unwrap();
        assert!(store.latest(&repo).is_err());
        store.reset_order().unwrap();
        assert!(
            store.latest(&repo).is_err(),
            "old order must remain unknown"
        );
        assert_eq!(store.list(&repo).unwrap().len(), 2);
        assert!(store.load(&first).is_ok());
        assert!(store.load(&second).is_ok());
        store.delete(&repo, &second).unwrap();
        assert!(
            store.latest(&repo).is_err(),
            "even one recovered plan has unknown order"
        );
        p.scanner = "new-scanner".into();
        let newly_created = store.save(&p).unwrap();
        assert_eq!(store.latest(&repo).unwrap(), Some(newly_created));
    }

    #[test]
    fn rejects_invalid_identifiers_before_accessing_files() {
        let directory = tempfile::tempdir().unwrap();
        let store = PlanStore::at(directory.path());
        for id in ["../state.json", "", "A", &"A".repeat(64)] {
            assert_eq!(store.load(id).unwrap_err(), "Invalid plan identifier");
        }
    }

    #[test]
    fn lists_and_deletes_only_the_selected_repositories_verified_plans() {
        let root = tempfile::tempdir().unwrap();
        let first_repo = root.path().join("first");
        let second_repo = root.path().join("second");
        fs::create_dir_all(&first_repo).unwrap();
        fs::create_dir_all(&second_repo).unwrap();
        let store = PlanStore::at(root.path().join("plans"));
        assert!(store.list(&first_repo).unwrap().is_empty());
        let mut first = plan();
        first.repository = first_repo.canonicalize().unwrap().to_str().unwrap().into();
        let mut second = first.clone();
        second.repository = second_repo.canonicalize().unwrap().to_str().unwrap().into();
        let first_id = store.save(&first).unwrap();
        let second_id = store.save(&second).unwrap();
        // A preview from an older format remains discoverable and removable.
        let legacy = serde_json::json!({"version":1,"repository":first.repository});
        let bytes = serde_json::to_vec(&legacy).unwrap();
        let legacy_id = format!("{:x}", Sha256::digest(&bytes));
        fs::write(store.path(&legacy_id).unwrap(), bytes).unwrap();
        let ids = store.list(&first_repo).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&first_id));
        assert!(ids.contains(&legacy_id));
        assert!(store.delete(&first_repo, &second_id).is_err());
        assert!(store.delete(&first_repo, "../state").is_err());
        store.delete(&first_repo, &first_id).unwrap();
        store.delete(&first_repo, &legacy_id).unwrap();
        assert!(store.list(&first_repo).unwrap().is_empty());
        assert_eq!(store.list(&second_repo).unwrap(), vec![second_id]);
    }
}
