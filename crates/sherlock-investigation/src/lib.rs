//! Persistent, repository-scoped investigation proposals without secret values.
//!
//! Finding identifiers use a local random HMAC key; they are stable only while
//! the repository remains at the same canonical path and the key is retained.
//! The state and key are local sensitive data and are not shareable plan files.
use directories::ProjectDirs;
use fs2::FileExt;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sherlock_domain::{Finding, Review};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;
const VERSION: u32 = 1;

/// A snapshot of proposed decisions, not the desktop's accepted reviews.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Investigation {
    pub version: u32,
    pub revision: u64,
    pub scanner: Option<String>,
    pub refs: Vec<String>,
    pub proposals: BTreeMap<String, Review>,
}

impl Default for Investigation {
    fn default() -> Self {
        Self {
            version: VERSION,
            revision: 0,
            scanner: None,
            refs: Vec::new(),
            proposals: BTreeMap::new(),
        }
    }
}

/// Each store is scoped to the canonical path of an existing repository.
pub struct InvestigationStore {
    repo: PathBuf,
    directory: PathBuf,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn secure_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path)
        .map_err(|e| format!("Could not create investigation directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Could not protect investigation directory: {e}"))?;
    }
    Ok(())
}

impl InvestigationStore {
    /// Use Sherlock's platform-specific local application data directory.
    pub fn standard(repo: impl AsRef<Path>) -> Result<Self, String> {
        let dirs = ProjectDirs::from("", "", "sherlock")
            .ok_or("Could not determine an application data directory")?;
        Self::at(dirs.data_local_dir().join("investigations"), repo)
    }

    /// Use a caller-specified parent directory. The repository is canonicalized,
    /// so moving or cloning it deliberately selects a different investigation.
    pub fn at(root: impl AsRef<Path>, repo: impl AsRef<Path>) -> Result<Self, String> {
        let repo = repo
            .as_ref()
            .canonicalize()
            .map_err(|e| format!("Could not identify repository: {e}"))?;
        let mut digest = Sha256::new();
        // Use the platform's path representation rather than lossy display text.
        digest.update(repo.as_os_str().as_encoded_bytes());
        let directory = root.as_ref().join(hex(&digest.finalize()));
        Ok(Self { repo, directory })
    }

    pub fn repository(&self) -> &Path {
        &self.repo
    }

    fn lock(&self) -> Result<File, String> {
        secure_dir(&self.directory)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(self.directory.join("lock"))
            .map_err(|e| format!("Could not open investigation lock: {e}"))?;
        file.lock_exclusive()
            .map_err(|e| format!("Could not lock investigation: {e}"))?;
        Ok(file)
    }

    fn key(&self) -> Result<[u8; 32], String> {
        let path = self.directory.join("identity.key");
        match fs::read(&path) {
            Ok(bytes) => bytes
                .try_into()
                .map_err(|_| "Invalid investigation identity key".to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.directory.join("state.json").exists() {
                    return Err("Investigation identity key is missing; existing proposals cannot be matched".into());
                }
                let mut key = [0u8; 32];
                getrandom::fill(&mut key)
                    .map_err(|_| "Could not generate investigation identity key")?;
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options
                    .open(&path)
                    .map_err(|e| format!("Could not create investigation identity key: {e}"))?;
                file.write_all(&key)
                    .and_then(|_| file.sync_all())
                    .map_err(|e| format!("Could not save investigation identity key: {e}"))?;
                Ok(key)
            }
            Err(e) => Err(format!("Could not read investigation identity key: {e}")),
        }
    }

    fn identity(&self, key: &[u8; 32], finding: &Finding) -> Result<String, String> {
        if finding.commit.is_empty()
            || finding.file.is_empty()
            || finding.line.is_empty()
            || finding.secret.is_empty()
        {
            return Err("Finding has incomplete identity and cannot be matched reliably".into());
        }
        let mut mac =
            HmacSha256::new_from_slice(key).map_err(|_| "Invalid investigation identity key")?;
        for part in [
            self.repo.as_os_str().as_encoded_bytes(),
            finding.commit.as_bytes(),
            finding.file.as_bytes(),
            finding.line.as_bytes(),
            finding.secret.as_bytes(),
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        Ok(hex(&mac.finalize().into_bytes()))
    }

    /// Return a stable, opaque ID for a complete finding. Never returns its value.
    pub fn identify(&self, finding: &Finding) -> Result<String, String> {
        let _lock = self.lock()?;
        self.identity(&self.key()?, finding)
    }

    fn evidence_identity(&self, key: &[u8; 32], finding: &Finding) -> Result<String, String> {
        let mut mac =
            HmacSha256::new_from_slice(key).map_err(|_| "Invalid investigation identity key")?;
        mac.update(b"sherlock-finding-evidence-v1\0");
        for part in [finding.scanner.as_bytes(), finding.rule.as_bytes()] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        for report in &finding.evidence {
            let raw = serde_json::to_vec(&report.raw)
                .map_err(|_| "Could not fingerprint scanner evidence")?;
            for part in [
                report.scanner.as_bytes(),
                report.rule.as_bytes(),
                raw.as_slice(),
            ] {
                mac.update(&(part.len() as u64).to_be_bytes());
                mac.update(part);
            }
        }
        Ok(hex(&mac.finalize().into_bytes()))
    }

    /// Keyed fingerprint of scanner metadata and raw evidence; does not expose it.
    pub fn evidence_fingerprint(&self, finding: &Finding) -> Result<String, String> {
        let _lock = self.lock()?;
        self.evidence_identity(&self.key()?, finding)
    }

    fn read_state(&self) -> Result<Investigation, String> {
        let path = self.directory.join("state.json");
        match fs::read(path) {
            Ok(bytes) => {
                let state: Investigation = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("Could not read investigation: {e}"))?;
                if state.version != VERSION {
                    return Err("Unsupported investigation version".into());
                }
                Ok(state)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Investigation::default()),
            Err(e) => Err(format!("Could not read investigation: {e}")),
        }
    }

    /// Read one consistent snapshot; creation of the identity key is synchronized.
    pub fn load(&self) -> Result<Investigation, String> {
        let _lock = self.lock()?;
        self.key()?;
        self.read_state()
    }

    /// Hold the investigation lock while validating and performing an operation.
    /// Use the supplied identity function instead of calling store methods from
    /// inside the callback, which would attempt to acquire the same lock again.
    pub fn with_locked_snapshot<T>(
        &self,
        operation: impl FnOnce(
            &Investigation,
            &dyn Fn(&Finding) -> Result<String, String>,
            &dyn Fn(&Finding) -> Result<String, String>,
            &dyn Fn() -> Result<(), String>,
        ) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = self.lock()?;
        let key = self.key()?;
        let state = self.read_state()?;
        operation(
            &state,
            &|finding| self.identity(&key, finding),
            &|finding| self.evidence_identity(&key, finding),
            &|| {
                let mut next = state.clone();
                next.revision = next
                    .revision
                    .checked_add(1)
                    .ok_or("Investigation revision overflow")?;
                self.persist_state(&next)
            },
        )
    }

    fn persist_state(&self, state: &Investigation) -> Result<(), String> {
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)
            .map_err(|e| format!("Could not create investigation file: {e}"))?;
        serde_json::to_writer(&mut tmp, state)
            .map_err(|e| format!("Could not write investigation: {e}"))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("Could not sync investigation: {e}"))?;
        tmp.persist(self.directory.join("state.json"))
            .map_err(|e| format!("Could not save investigation: {}", e.error))?;
        #[cfg(unix)]
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|e| format!("Could not sync investigation directory: {e}"))?;
        Ok(())
    }

    fn update(
        &self,
        change: impl FnOnce(&mut Investigation, &[u8; 32]) -> Result<(), String>,
    ) -> Result<Investigation, String> {
        let _lock = self.lock()?;
        let key = self.key()?;
        let mut state = self.read_state()?;
        change(&mut state, &key)?;
        state.revision = state
            .revision
            .checked_add(1)
            .ok_or("Investigation revision overflow")?;
        self.persist_state(&state)?;
        Ok(state)
    }

    pub fn propose(&self, finding: &Finding, review: Review) -> Result<Investigation, String> {
        self.update(|state, key| {
            let id = self.identity(key, finding)?;
            if review == Review::Unreviewed {
                state.proposals.remove(&id);
            } else {
                state.proposals.insert(id, review);
            }
            Ok(())
        })
    }

    /// Apply a proposal only if the snapshot used to choose it is still current.
    pub fn propose_if_revision(
        &self,
        finding: &Finding,
        review: Review,
        expected_revision: u64,
    ) -> Result<Investigation, String> {
        self.update(|state, key| {
            if state.revision != expected_revision {
                return Err("Investigation changed; rescan and try again".into());
            }
            let id = self.identity(key, finding)?;
            if review == Review::Unreviewed {
                state.proposals.remove(&id);
            } else {
                state.proposals.insert(id, review);
            }
            Ok(())
        })
    }

    /// Atomically apply a group of proposals against the chosen snapshot.
    pub fn propose_batch_if_revision(
        &self,
        findings: &[(&Finding, Review)],
        expected_revision: u64,
    ) -> Result<Investigation, String> {
        self.update(|state, key| {
            if state.revision != expected_revision {
                return Err("Investigation changed; rescan and try again".into());
            }
            for (finding, review) in findings {
                let id = self.identity(key, finding)?;
                if *review == Review::Unreviewed {
                    state.proposals.remove(&id);
                } else {
                    state.proposals.insert(id, review.clone());
                }
            }
            Ok(())
        })
    }

    pub fn set_refs(&self, mut refs: Vec<String>) -> Result<Investigation, String> {
        refs.sort();
        refs.dedup();
        if refs.iter().any(|r| r.is_empty()) {
            return Err("Ref names cannot be empty".into());
        }
        self.update(|state, _| {
            state.refs = refs;
            Ok(())
        })
    }

    /// Set selected refs only while the caller's investigation snapshot is current.
    pub fn set_refs_if_revision(
        &self,
        mut refs: Vec<String>,
        expected_revision: u64,
    ) -> Result<Investigation, String> {
        refs.sort();
        refs.dedup();
        if refs.iter().any(|r| r.is_empty()) {
            return Err("Ref names cannot be empty".into());
        }
        self.update(|state, _| {
            if state.revision != expected_revision {
                return Err("Investigation changed; rescan and try again".into());
            }
            state.refs = refs;
            Ok(())
        })
    }

    pub fn set_scanner(&self, scanner: String) -> Result<Investigation, String> {
        if !matches!(scanner.as_str(), "gitleaks" | "trufflehog" | "both") {
            return Err("Scanner must be gitleaks, trufflehog, or both".into());
        }
        self.update(|state, _| {
            state.scanner = Some(scanner);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(secret: &str) -> Finding {
        Finding {
            scanner: "test",
            rule: "rule".into(),
            file: "config.env".into(),
            commit: "012345".into(),
            line: "7".into(),
            secret: secret.into(),
            evidence: vec![],
            review: Review::Unreviewed,
        }
    }

    #[test]
    fn proposals_survive_reopen_without_persisting_values() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let root = temp.path().join("data");
        let store = InvestigationStore::at(&root, &repo).unwrap();
        let secret = "synthetic-sensitive-value";
        let id = store.identify(&finding(secret)).unwrap();
        store.propose(&finding(secret), Review::Redact).unwrap();
        store.set_scanner("both".into()).unwrap();
        store.set_refs(vec!["refs/heads/main".into()]).unwrap();
        let reopened = InvestigationStore::at(&root, &repo).unwrap();
        assert_eq!(reopened.identify(&finding(secret)).unwrap(), id);
        let state = reopened.load().unwrap();
        assert_eq!(state.proposals.get(&id), Some(&Review::Redact));
        assert_eq!(state.revision, 3);
        assert_eq!(state.scanner.as_deref(), Some("both"));
        assert_eq!(state.refs, ["refs/heads/main"]);
        let data = fs::read_to_string(store.directory.join("state.json")).unwrap();
        assert!(!data.contains(secret));
        assert!(!data.contains("config.env"));
        assert_ne!(id, reopened.identify(&finding("other")).unwrap());
    }

    #[test]
    fn incomplete_findings_fail_and_lost_key_does_not_reset_existing_state() {
        let temp = tempfile::tempdir().unwrap();
        let store = InvestigationStore::at(temp.path().join("data"), temp.path()).unwrap();
        let mut incomplete = finding("test");
        incomplete.line.clear();
        assert!(store.propose(&incomplete, Review::Redact).is_err());
        store
            .propose(&finding("test"), Review::AcceptedRisk)
            .unwrap();
        fs::remove_file(store.directory.join("identity.key")).unwrap();
        assert!(store.load().unwrap_err().contains("key is missing"));
    }

    #[test]
    fn concurrent_updates_do_not_lose_proposals() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let repo = temp.path().to_path_buf();
        let workers: Vec<_> = (0..8)
            .map(|i| {
                let root = root.clone();
                let repo = repo.clone();
                std::thread::spawn(move || {
                    let store = InvestigationStore::at(root, repo).unwrap();
                    store
                        .propose(&finding(&format!("test-{i}")), Review::FalsePositive)
                        .unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let state = InvestigationStore::at(root, repo).unwrap().load().unwrap();
        assert_eq!(state.proposals.len(), 8);
        assert_eq!(state.revision, 8);
    }

    #[test]
    fn proposal_compare_and_set_rejects_a_stale_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let store = InvestigationStore::at(temp.path().join("data"), temp.path()).unwrap();
        let snapshot = store.load().unwrap();
        store.set_scanner("gitleaks".into()).unwrap();
        assert!(store
            .propose_if_revision(&finding("test"), Review::Redact, snapshot.revision)
            .is_err());
        assert!(store.load().unwrap().proposals.is_empty());
        store
            .propose_if_revision(&finding("test"), Review::Redact, 1)
            .unwrap();
        assert_eq!(store.load().unwrap().proposals.len(), 1);
    }

    #[test]
    fn interrupted_operation_still_invalidates_its_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let store = InvestigationStore::at(temp.path().join("data"), temp.path()).unwrap();
        let before = store.set_scanner("gitleaks".into()).unwrap();
        let result: Result<(), String> = store.with_locked_snapshot(|state, _, _, invalidate| {
            assert_eq!(state.revision, before.revision);
            invalidate()?;
            Err("simulated interruption after publication".into())
        });
        assert!(result.is_err());
        let reopened = InvestigationStore::at(temp.path().join("data"), temp.path()).unwrap();
        assert_eq!(reopened.load().unwrap().revision, before.revision + 1);
        assert!(reopened
            .propose_if_revision(&finding("test"), Review::Redact, before.revision)
            .is_err());
    }

    #[test]
    fn evidence_fingerprint_binds_reports_without_disclosing_their_contents() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let store = InvestigationStore::at(&root, temp.path()).unwrap();
        let mut entry = finding("synthetic-secret");
        entry.evidence.push(sherlock_domain::ScannerReport {
            scanner: "test",
            rule: "test-rule".into(),
            raw: serde_json::json!({"secret": "synthetic-secret", "detector": "first"}),
        });
        let fingerprint = store.evidence_fingerprint(&entry).unwrap();
        assert_eq!(fingerprint.len(), 64);
        assert!(!fingerprint.contains("synthetic-secret"));
        assert_eq!(
            fingerprint,
            InvestigationStore::at(&root, temp.path())
                .unwrap()
                .evidence_fingerprint(&entry)
                .unwrap()
        );
        let identity = store.identify(&entry).unwrap();
        entry.evidence[0].raw["detector"] = serde_json::json!("second");
        assert_eq!(identity, store.identify(&entry).unwrap());
        assert_ne!(fingerprint, store.evidence_fingerprint(&entry).unwrap());
        entry.evidence[0].raw["detector"] = serde_json::json!("first");
        entry.rule = "different-rule".into();
        assert_ne!(fingerprint, store.evidence_fingerprint(&entry).unwrap());
    }
}
