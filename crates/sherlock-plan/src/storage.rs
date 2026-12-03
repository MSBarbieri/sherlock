//! Private, local storage for immutable executable plans.
//!
//! Identifiers are complete lowercase SHA-256 digests of the serialized plan.
//! The digest detects accidental or intentional file edits relative to the
//! requested identifier; it is not an authorization signature.
use crate::Plan;
use directories::ProjectDirs;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub struct PlanStore {
    directory: PathBuf,
}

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
        self.prepare_directory()?;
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

    /// Delete one verified plan belonging to the selected repository.
    pub fn delete(&self, repo: &Path, identifier: &str) -> Result<(), String> {
        if !self.belongs_to(repo, identifier)? {
            return Err("Plan belongs to another repository".into());
        }
        fs::remove_file(self.path(identifier)?).map_err(|_| "Could not remove saved plan".into())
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
