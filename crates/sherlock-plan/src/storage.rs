//! Private, local storage for immutable executable plans.
//!
//! Identifiers are complete lowercase SHA-256 digests of the serialized plan.
//! The digest detects accidental or intentional file edits relative to the
//! requested identifier; it is not an authorization signature.
use crate::Plan;
use directories::ProjectDirs;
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
            version: 2,
            repository: "/test/repository".into(),
            scanner: "gitleaks".into(),
            investigation_revision: 3,
            decisions: BTreeMap::from([("a".repeat(64), Review::Redact)]),
            summary: crate::PlanSummary::default(),
            finding_reviews: BTreeMap::from([("a".repeat(64), Review::Unreviewed)]),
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
}
