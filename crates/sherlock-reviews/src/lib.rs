//! Local persistence for review decisions; raw scanner reports are never written.
use fs2::FileExt;
use sha2::{Digest, Sha256};
use sherlock_domain::{Finding, Review};
use std::path::{Path, PathBuf};

/// Persist review choices only; scanner reports and secret values are never serialized.
fn review_key(repo: &Path, finding: &Finding) -> Result<String, String> {
    if finding.commit.is_empty()
        || finding.file.is_empty()
        || finding.line.is_empty()
        || finding.secret.is_empty()
    {
        return Err(
            "This report has incomplete location data, so its review cannot be persisted.".into(),
        );
    }
    let repo = repo
        .canonicalize()
        .map_err(|e| format!("Could not identify repository: {e}"))?;
    let mut hash = Sha256::new();
    for part in [
        repo.to_string_lossy().as_bytes(),
        finding.commit.as_bytes(),
        finding.file.as_bytes(),
        finding.line.as_bytes(),
        finding.secret.as_bytes(),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn reviews_path() -> Result<PathBuf, String> {
    let dirs = directories::ProjectDirs::from("", "", "sherlock")
        .ok_or("Could not determine an application data directory")?;
    Ok(dirs.data_local_dir().join("reviews.json"))
}

fn read_reviews(path: &Path) -> Result<std::collections::HashMap<String, Review>, String> {
    match std::fs::read(path) {
        Ok(data) => {
            serde_json::from_slice(&data).map_err(|e| format!("Could not read saved reviews: {e}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(e) => Err(format!("Could not read saved reviews: {e}")),
    }
}

fn save_review_at(path: &Path, repo: &Path, finding: &Finding) -> Result<(), String> {
    let key = review_key(repo, finding)?;
    let mut reviews = read_reviews(path)?;
    if finding.review == Review::Unreviewed {
        reviews.remove(&key);
    } else {
        reviews.insert(key, finding.review.clone());
    }
    write_reviews(path, &reviews)
}

fn write_reviews(
    path: &Path,
    reviews: &std::collections::HashMap<String, Review>,
) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("Could not create review directory: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| format!("Could not create review file: {e}"))?;
    serde_json::to_writer(&mut tmp, reviews)
        .map_err(|e| format!("Could not write reviews: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Could not sync reviews: {e}"))?;
    tmp.persist(path)
        .map_err(|e| format!("Could not save reviews: {}", e.error))?;
    Ok(())
}

/// A local review store. The file contains only digests and review decisions.
/// Writers coordinate through a permanent sidecar lock. Do not remove the
/// lock file while any Sherlock process may be using this store.
pub struct ReviewStore {
    path: PathBuf,
}

/// Exclusive access to a review store. Use this transaction's methods while
/// it is held; calling a locking `ReviewStore` method would deadlock.
pub struct ReviewTransaction<'a> {
    store: &'a ReviewStore,
    _lock: std::fs::File,
}

/// Indices refer to the supplied slice; each rejected entry explains why it was skipped.
pub struct BatchSaveResult {
    pub saved: Vec<usize>,
    pub rejected: Vec<(usize, String)>,
}

impl ReviewStore {
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn standard() -> Result<Self, String> {
        Ok(Self::at(reviews_path()?))
    }

    /// Acquire the same exclusive lock used by all review writers. The lock
    /// remains held until the returned transaction is dropped.
    pub fn transaction(&self) -> Result<ReviewTransaction<'_>, String> {
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Could not create review directory: {e}"))?;
        let mut lock_name = self.path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(PathBuf::from(lock_name))
            .map_err(|e| format!("Could not open review lock: {e}"))?;
        lock.lock_exclusive()
            .map_err(|e| format!("Could not lock reviews: {e}"))?;
        Ok(ReviewTransaction {
            store: self,
            _lock: lock,
        })
    }

    pub fn restore(&self, repo: &Path, findings: &mut [Finding]) -> Result<(), String> {
        restore_reviews(&self.path, repo, findings)
    }

    pub fn save(&self, repo: &Path, finding: &Finding) -> Result<(), String> {
        self.transaction()?.save(repo, finding)
    }

    /// Save eligible decisions in one file replacement. An I/O error means no
    /// decision in this batch was saved; rejected indices can be shown to the user.
    pub fn save_many(&self, repo: &Path, findings: &[Finding]) -> Result<BatchSaveResult, String> {
        self.transaction()?.save_many(repo, findings)
    }
}

fn restore_reviews(path: &Path, repo: &Path, findings: &mut [Finding]) -> Result<(), String> {
    let reviews = read_reviews(path)?;
    for finding in findings {
        if let Ok(key) = review_key(repo, finding) {
            if let Some(review) = reviews.get(&key) {
                finding.review = review.clone();
            }
        }
    }
    Ok(())
}

impl ReviewTransaction<'_> {
    pub fn restore(&self, repo: &Path, findings: &mut [Finding]) -> Result<(), String> {
        restore_reviews(&self.store.path, repo, findings)
    }

    pub fn save(&self, repo: &Path, finding: &Finding) -> Result<(), String> {
        save_review_at(&self.store.path, repo, finding)
    }

    /// Save eligible decisions in one file replacement. An I/O error means no
    /// decision in this batch was saved; rejected indices can be shown to the user.
    pub fn save_many(&self, repo: &Path, findings: &[Finding]) -> Result<BatchSaveResult, String> {
        let mut result = BatchSaveResult {
            saved: Vec::new(),
            rejected: Vec::new(),
        };
        let mut reviews = read_reviews(&self.store.path)?;
        let mut decisions = std::collections::HashMap::<String, Review>::new();
        for (index, finding) in findings.iter().enumerate() {
            match review_key(repo, finding) {
                Ok(key) => {
                    if decisions
                        .get(&key)
                        .is_some_and(|review| review != &finding.review)
                    {
                        result
                            .rejected
                            .push((index, "Conflicting decisions for the same finding.".into()));
                        continue;
                    }
                    decisions.insert(key.clone(), finding.review.clone());
                    if finding.review == Review::Unreviewed {
                        reviews.remove(&key);
                    } else {
                        reviews.insert(key, finding.review.clone());
                    }
                    result.saved.push(index);
                }
                Err(error) => result.rejected.push((index, error)),
            }
        }
        if !result.saved.is_empty() {
            write_reviews(&self.store.path, &reviews)?;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sherlock_domain::ScannerReport;
    fn report(scanner: &'static str, line: &str, secret: &str) -> Finding {
        Finding {
            scanner,
            rule: "rule".into(),
            file: "config".into(),
            commit: "abc123".into(),
            line: line.into(),
            secret: secret.into(),
            review: Review::Unreviewed,
            evidence: vec![ScannerReport {
                scanner,
                rule: "rule".into(),
                raw: serde_json::json!({"detector": scanner}),
            }],
        }
    }
    #[test]
    fn review_storage_does_not_store_secret_and_can_be_cleared() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("reviews.json");
        let mut finding = report("Gitleaks", "2", "a-secret-to-keep-private");
        finding.review = Review::AcceptedRisk;
        ReviewStore::at(&path).save(tmp.path(), &finding).unwrap();
        let data = std::fs::read_to_string(&path).unwrap();
        assert!(!data.contains("a-secret-to-keep-private"));
        assert!(!data.contains("config"));
        assert_eq!(
            read_reviews(&path)
                .unwrap()
                .get(&review_key(tmp.path(), &finding).unwrap()),
            Some(&Review::AcceptedRisk)
        );
        finding.review = Review::Unreviewed;
        ReviewStore::at(&path).save(tmp.path(), &finding).unwrap();
        assert!(read_reviews(&path).unwrap().is_empty());
        finding.line.clear();
        assert!(ReviewStore::at(&path).save(tmp.path(), &finding).is_err());
    }

    #[test]
    fn concurrent_writers_preserve_all_decisions() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("reviews.json");
        let repo = tmp.path().to_owned();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
        let workers: Vec<_> = (0..16)
            .map(|i| {
                let path = path.clone();
                let repo = repo.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let mut finding = report("Gitleaks", &i.to_string(), &format!("secret-{i}"));
                    finding.review = Review::Redact;
                    barrier.wait();
                    ReviewStore::at(path).save(&repo, &finding).unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(read_reviews(&path).unwrap().len(), 16);
    }

    #[test]
    fn transaction_holds_exclusive_lock_until_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("reviews.json");
        let repo = tmp.path().to_owned();
        let store = ReviewStore::at(&path);
        let transaction = store.transaction().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut finding = report("Gitleaks", "1", "test-value");
            finding.review = Review::AcceptedRisk;
            started_tx.send(()).unwrap();
            let result = ReviewStore::at(path).save(&repo, &finding);
            done_tx.send(result).unwrap();
        });
        started_rx.recv().unwrap();
        assert!(done_rx
            .recv_timeout(std::time::Duration::from_millis(100))
            .is_err());
        let mut finding = report("Gitleaks", "2", "other-value");
        finding.review = Review::Redact;
        transaction.save(tmp.path(), &finding).unwrap();
        drop(transaction);
        done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        let mut findings = [finding, report("Gitleaks", "1", "test-value")];
        store.restore(tmp.path(), &mut findings).unwrap();
        assert_eq!(findings[0].review, Review::Redact);
        assert_eq!(findings[1].review, Review::AcceptedRisk);
    }
}

pub mod links;
