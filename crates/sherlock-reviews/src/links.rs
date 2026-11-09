//! Historical completion records and encrypted mirror aliases.
//! The legacy file and credential-store key are retained for compatibility.
use chacha20poly1305::{
    aead::{Aead, Payload as AeadPayload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use fs2::FileExt;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    path::{Path, PathBuf},
};

type HmacSha256 = Hmac<Sha256>;
fn digest(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut h = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    h.update(message);
    h.finalize().into_bytes().to_vec()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[derive(Default, Serialize, Deserialize)]
struct Payload {
    version: u8,
    edges: BTreeSet<(String, String)>,
    #[serde(default)]
    repositories: BTreeMap<String, BTreeSet<(String, String)>>,
    #[serde(default)]
    completions: BTreeMap<String, BTreeMap<String, CompletionRecord>>,
    #[serde(default)]
    aliases: BTreeMap<String, Alias>,
}
#[derive(Serialize, Deserialize)]
struct Alias {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Developer-supplied historical review context, not a claim of current safety.
/// Callers must never put secret values or scanner output in these fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionRecord {
    pub output_tips: Vec<CompletionTip>,
    pub scanners: Vec<String>,
    pub checks_summary: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionTip {
    pub reference: String,
    pub commit: String,
}
#[derive(Serialize, Deserialize)]
struct Envelope {
    payload: String,
    tag: Vec<u8>,
}
trait Keys {
    fn get(&self) -> Result<Option<Vec<u8>>, String>;
    fn set(&self, key: &[u8]) -> Result<(), String>;
}
struct KeyringKey {
    account: String,
}
impl Keys for KeyringKey {
    fn get(&self) -> Result<Option<Vec<u8>>, String> {
        let entry = keyring::Entry::new("sherlock.secret-links.v1", &self.account)
            .map_err(|e| format!("Could not open credential store: {e}"))?;
        match entry.get_secret() {
            Ok(key) => Ok(Some(key)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("Could not read historical records key: {e}")),
        }
    }
    fn set(&self, key: &[u8]) -> Result<(), String> {
        keyring::Entry::new("sherlock.secret-links.v1", &self.account)
            .and_then(|e| e.set_secret(key))
            .map_err(|e| format!("Could not save historical records key: {e}"))
    }
}
/// A historical-record file and its permanent sidecar lock. All Sherlock writers must use
/// this API. Never remove the lock file while Sherlock may be running.
pub struct LinkStore {
    path: PathBuf,
    account: String,
}
impl LinkStore {
    pub fn standard() -> Result<Self, String> {
        let dirs = directories::ProjectDirs::from("", "", "sherlock")
            .ok_or("Could not determine application data directory")?;
        Self::at(dirs.data_local_dir().join("secret-links.json"))
    }
    pub fn at(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let dir = path.parent().ok_or("Invalid historical records path")?;
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Could not create records directory: {e}"))?;
        let dir = dir
            .canonicalize()
            .map_err(|e| format!("Could not identify records directory: {e}"))?;
        let path = dir.join(
            path.file_name()
                .ok_or("Invalid historical records filename")?,
        );
        // Identifies the store, not a secret. No secret-derived unkeyed hash.
        let account = path
            .to_str()
            .ok_or("Links path is not valid UTF-8")?
            .to_owned();
        Ok(Self { path, account })
    }
    fn locked<T>(&self, op: impl FnOnce(&dyn Keys) -> Result<T, String>) -> Result<T, String> {
        let lock_path = self.path.with_extension("lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(|e| format!("Could not open records lock: {e}"))?;
        file.lock_exclusive()
            .map_err(|e| format!("Could not lock historical records: {e}"))?;
        op(&KeyringKey {
            account: self.account.clone(),
        })
    }
    fn key(&self, keys: &dyn Keys, create: bool) -> Result<Option<Vec<u8>>, String> {
        match keys.get()? {
            Some(k) if k.len() == 32 => Ok(Some(k)),
            Some(_) => Err("Historical records key has an invalid length".into()),
            None if self
                .path
                .try_exists()
                .map_err(|e| format!("Could not check historical records: {e}"))? =>
            {
                Err(
                    "Historical records key is missing; restore it from the credential store backup"
                        .into(),
                )
            }
            None if !create => Ok(None),
            None => {
                let mut k = vec![0u8; 32];
                getrandom::fill(&mut k)
                    .map_err(|e| format!("Could not generate historical records key: {e}"))?;
                keys.set(&k)?;
                Ok(Some(k))
            }
        }
    }
    fn id(key: &[u8], repo: &Path, value: &str) -> Result<String, String> {
        if value.is_empty() {
            return Err("Cannot link an empty value".into());
        }
        let repo = repo
            .canonicalize()
            .map_err(|e| format!("Could not identify repository: {e}"))?;
        let repo = repo.to_str().ok_or("Repository path is not valid UTF-8")?;
        let mut msg = b"sherlock-link-value-v1\0".to_vec();
        for part in [repo.as_bytes(), value.as_bytes()] {
            msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
            msg.extend_from_slice(part);
        }
        Ok(hex(&digest(key, &msg)))
    }
    fn repo_id(key: &[u8], repo: &Path) -> Result<String, String> {
        let repo = repo
            .canonicalize()
            .map_err(|e| format!("Could not identify repository: {e}"))?;
        let path = repo.to_str().ok_or("Repository path is not valid UTF-8")?;
        let mut message = b"sherlock-link-repository-v1\0".to_vec();
        message.extend_from_slice(path.as_bytes());
        Ok(hex(&digest(key, &message)))
    }
    fn resolve_repo(&self, keys: &dyn Keys, repo: &Path) -> Result<PathBuf, String> {
        let repo = repo
            .canonicalize()
            .map_err(|e| format!("Could not identify repository: {e}"))?;
        if !self
            .path
            .try_exists()
            .map_err(|e| format!("Could not check historical records: {e}"))?
        {
            return Ok(repo);
        }
        let key = self
            .key(keys, false)?
            .ok_or("Historical records key is missing")?;
        let p = self.read(&key)?;
        let id = Self::repo_id(&key, &repo)?;
        let Some(alias) = p.aliases.get(&id) else {
            return Ok(repo);
        };
        if alias.nonce.len() != 24 {
            return Err("Invalid repository alias nonce".into());
        }
        let encryption_key = digest(&key, b"sherlock-repository-alias-key-v1");
        let cipher =
            XChaCha20Poly1305::new_from_slice(&encryption_key).map_err(|_| "Invalid alias key")?;
        let bytes = cipher
            .decrypt(
                XNonce::from_slice(&alias.nonce),
                AeadPayload {
                    msg: &alias.ciphertext,
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| "Repository alias authentication failed")?;
        let path = String::from_utf8(bytes).map_err(|_| "Invalid repository alias path")?;
        PathBuf::from(path)
            .canonicalize()
            .map_err(|e| format!("Could not access original repository for this mirror: {e}"))
    }
    fn register_alias_with(
        &self,
        keys: &dyn Keys,
        source: &Path,
        mirror: &Path,
    ) -> Result<(), String> {
        let source = self.resolve_repo(keys, source)?;
        let mirror = mirror
            .canonicalize()
            .map_err(|e| format!("Could not identify mirror: {e}"))?;
        if source == mirror {
            return Err("A repository cannot be its own mirror alias".into());
        }
        let key = self
            .key(keys, true)?
            .ok_or("Historical records key is missing")?;
        let mut p = self.read(&key)?;
        let id = Self::repo_id(&key, &mirror)?;
        if p.completions.get(&id).is_some_and(|c| !c.is_empty()) {
            return Err(
                "Mirror already has independent workspace data; refusing to hide it".into(),
            );
        }
        if p.aliases.contains_key(&id) {
            let existing = self.resolve_repo(keys, &mirror)?;
            if existing == source {
                return Ok(());
            }
            return Err("Mirror is already linked to a different repository".into());
        }
        let mut nonce = vec![0u8; 24];
        getrandom::fill(&mut nonce).map_err(|e| format!("Could not generate alias nonce: {e}"))?;
        let encryption_key = digest(&key, b"sherlock-repository-alias-key-v1");
        let cipher =
            XChaCha20Poly1305::new_from_slice(&encryption_key).map_err(|_| "Invalid alias key")?;
        let plaintext = source
            .to_str()
            .ok_or("Repository path is not valid UTF-8")?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                AeadPayload {
                    msg: plaintext.as_bytes(),
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| "Could not encrypt repository alias")?;
        p.aliases.insert(id, Alias { nonce, ciphertext });
        self.write(&key, &p)
    }
    /// Associate a verified Sherlock-created mirror with its original repository.
    /// The original path must remain available; changing paths requires a new alias.
    pub fn register_mirror(&self, source: &Path, mirror: &Path) -> Result<(), String> {
        self.locked(|keys| self.register_alias_with(keys, source, mirror))
    }
    fn read(&self, key: &[u8]) -> Result<Payload, String> {
        let bytes = match std::fs::read(&self.path) {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Payload {
                    version: 1,
                    ..Default::default()
                })
            }
            Err(e) => return Err(format!("Could not read historical records: {e}")),
        };
        let env: Envelope = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid historical records: {e}"))?;
        let mut h = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
        h.update(env.payload.as_bytes());
        h.verify_slice(&env.tag)
            .map_err(|_| "Historical records authentication failed")?;
        let p: Payload = serde_json::from_str(&env.payload)
            .map_err(|e| format!("Invalid authenticated historical records: {e}"))?;
        if p.version != 1 {
            return Err("Unsupported historical records version".into());
        }
        Ok(p)
    }
    fn write(&self, key: &[u8], p: &Payload) -> Result<(), String> {
        let payload = serde_json::to_string(p).map_err(|e| e.to_string())?;
        let env = Envelope {
            tag: digest(key, payload.as_bytes()),
            payload,
        };
        let mut tmp =
            tempfile::NamedTempFile::new_in(self.path.parent().ok_or("Invalid links path")?)
                .map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut tmp, &env).map_err(|e| e.to_string())?;
        tmp.persist(&self.path)
            .map_err(|e| format!("Could not save historical records: {}", e.error))?;
        Ok(())
    }
    fn component_id(
        key: &[u8],
        repo: &str,
        anchor: String,
        edges: &BTreeSet<(String, String)>,
    ) -> String {
        let mut nodes = BTreeSet::from([anchor]);
        loop {
            let n = nodes.len();
            for (a, b) in edges {
                if nodes.contains(a) || nodes.contains(b) {
                    nodes.insert(a.clone());
                    nodes.insert(b.clone());
                }
            }
            if n == nodes.len() {
                break;
            }
        }
        let mut msg = b"sherlock-completed-component-v1\0".to_vec();
        msg.extend_from_slice(repo.as_bytes());
        for id in nodes {
            msg.extend_from_slice(id.as_bytes());
        }
        hex(&digest(key, &msg))
    }
    fn completion_with(
        &self,
        keys: &dyn Keys,
        repo: &Path,
        value: &str,
        update: Option<Option<&CompletionRecord>>,
    ) -> Result<Option<CompletionRecord>, String> {
        if value.is_empty() {
            return Err("A secret value is required to identify the workspace".into());
        }
        if update.is_none()
            && !self
                .path
                .try_exists()
                .map_err(|e| format!("Could not check historical records: {e}"))?
        {
            return Ok(None);
        }
        let create = matches!(update, Some(Some(_)));
        let Some(key) = self.key(keys, create)? else {
            return Ok(None);
        };
        let repo_id = Self::repo_id(&key, repo)?;
        let anchor = Self::id(&key, repo, value)?;
        let mut p = self.read(&key)?;
        // Singleton IDs match legacy records created without related-value links.
        // A former multi-value component cannot be attributed to this value.
        let component = Self::component_id(&key, &repo_id, anchor, &BTreeSet::new());
        let previous = p
            .completions
            .get(&repo_id)
            .and_then(|m| m.get(&component))
            .cloned();
        if let Some(change) = update {
            match change {
                Some(record) => {
                    if record.output_tips.is_empty()
                        || record
                            .output_tips
                            .iter()
                            .any(|t| t.reference.is_empty() || t.commit.is_empty())
                        || record.scanners.is_empty()
                        || record.scanners.iter().any(String::is_empty)
                        || record.checks_summary.is_empty()
                    {
                        return Err(
                            "Completion requires output tips, scanners, and a checks summary"
                                .into(),
                        );
                    }
                    p.completions
                        .entry(repo_id)
                        .or_default()
                        .insert(component, record.clone());
                }
                None => {
                    if let Some(records) = p.completions.get_mut(&repo_id) {
                        records.remove(&component);
                    }
                }
            }
            self.write(&key, &p)?;
        }
        Ok(previous)
    }
    /// Historical developer decision; does not establish current coverage or cleanliness.
    pub fn previously_completed(
        &self,
        repo: &Path,
        value: &str,
    ) -> Result<Option<CompletionRecord>, String> {
        self.locked(|keys| {
            let repo = self.resolve_repo(keys, repo)?;
            self.completion_with(keys, &repo, value, None)
        })
    }
    /// Mark or clear completion after explicit developer review. The caller is
    /// responsible for supplying accurate, non-sensitive historical evidence.
    pub fn set_completion(
        &self,
        repo: &Path,
        value: &str,
        record: Option<&CompletionRecord>,
    ) -> Result<(), String> {
        self.locked(|keys| {
            let repo = self.resolve_repo(keys, repo)?;
            self.completion_with(keys, &repo, value, Some(record))
                .map(|_| ())
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    #[derive(Default)]
    struct Fake(Mutex<Option<Vec<u8>>>);
    impl Keys for Fake {
        fn get(&self) -> Result<Option<Vec<u8>>, String> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn set(&self, k: &[u8]) -> Result<(), String> {
            *self.0.lock().unwrap() = Some(k.to_vec());
            Ok(())
        }
    }
    fn record() -> CompletionRecord {
        CompletionRecord {
            output_tips: vec![CompletionTip {
                reference: "refs/heads/main".into(),
                commit: "abc123".into(),
            }],
            scanners: vec!["Gitleaks".into()],
            checks_summary: "Exact value checked".into(),
        }
    }
    #[test]
    fn legacy_singleton_survives_and_multi_value_completion_is_not_attributed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("links.json");
        let store = LinkStore::at(&path).unwrap();
        let keys = Fake::default();
        let key = [4; 32];
        keys.set(&key).unwrap();
        let repo = LinkStore::repo_id(&key, dir.path()).unwrap();
        let a = LinkStore::id(&key, dir.path(), "a").unwrap();
        let b = LinkStore::id(&key, dir.path(), "b").unwrap();
        let c = LinkStore::id(&key, dir.path(), "c").unwrap();
        let edges = BTreeSet::from([(a.clone(), b.clone())]);
        let mut payload = Payload {
            version: 1,
            ..Default::default()
        };
        payload.repositories.insert(repo.clone(), edges.clone());
        payload.completions.entry(repo.clone()).or_default().insert(
            LinkStore::component_id(&key, &repo, a.clone(), &edges),
            record(),
        );
        payload.completions.entry(repo.clone()).or_default().insert(
            LinkStore::component_id(&key, &repo, c, &BTreeSet::new()),
            record(),
        );
        store.write(&key, &payload).unwrap();
        let reopened = LinkStore::at(&path).unwrap();
        assert_eq!(
            reopened
                .completion_with(&keys, dir.path(), "a", None)
                .unwrap(),
            None
        );
        assert_eq!(
            reopened
                .completion_with(&keys, dir.path(), "b", None)
                .unwrap(),
            None
        );
        assert_eq!(
            reopened
                .completion_with(&keys, dir.path(), "c", None)
                .unwrap(),
            Some(record())
        );
        reopened
            .completion_with(&keys, dir.path(), "a", Some(Some(&record())))
            .unwrap();
        assert_eq!(
            reopened
                .completion_with(&keys, dir.path(), "a", None)
                .unwrap(),
            Some(record())
        );
        assert_eq!(
            reopened
                .completion_with(&keys, dir.path(), "b", None)
                .unwrap(),
            None
        );
        assert_eq!(reopened.read(&key).unwrap().repositories[&repo], edges);
    }
    #[test]
    fn mirror_alias_and_completion_survive_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        let mirror = dir.path().join("mirror");
        std::fs::create_dir_all(&original).unwrap();
        std::fs::create_dir_all(&mirror).unwrap();
        let path = dir.path().join("links.json");
        let keys = Fake::default();
        let store = LinkStore::at(&path).unwrap();
        store
            .completion_with(&keys, &original, "one", Some(Some(&record())))
            .unwrap();
        store
            .register_alias_with(&keys, &original, &mirror)
            .unwrap();
        let reopened = LinkStore::at(&path).unwrap();
        let resolved = reopened.resolve_repo(&keys, &mirror).unwrap();
        assert_eq!(
            reopened
                .completion_with(&keys, &resolved, "one", None)
                .unwrap(),
            Some(record())
        );
        assert!(!std::fs::read_to_string(path).unwrap().contains("original"));
        assert!(reopened.resolve_repo(&Fake::default(), &mirror).is_err());
    }
    #[test]
    fn authentication_failure_does_not_overwrite_record() {
        let dir = tempfile::tempdir().unwrap();
        let store = LinkStore::at(dir.path().join("links.json")).unwrap();
        let keys = Fake::default();
        store
            .completion_with(&keys, dir.path(), "a", Some(Some(&record())))
            .unwrap();
        let mut envelope: Envelope =
            serde_json::from_slice(&std::fs::read(&store.path).unwrap()).unwrap();
        envelope.payload.push(' ');
        let tampered = serde_json::to_vec(&envelope).unwrap();
        std::fs::write(&store.path, &tampered).unwrap();
        assert!(store
            .completion_with(&keys, dir.path(), "a", Some(Some(&record())))
            .is_err());
        assert_eq!(std::fs::read(&store.path).unwrap(), tampered);
    }
}
