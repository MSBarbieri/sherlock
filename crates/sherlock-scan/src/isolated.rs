//! Private Git mirror and Git executable snapshot for reproducible scanner runs.
//!
//! The caller must provide a trusted direct Git executable. A native executable
//! can itself be a launcher, and its operating system and dynamic dependencies
//! are not captured. Reading/cloning the original repository still consults its
//! local Git configuration, so the source repository is also a trust boundary.
//! The private temporary mirror contains a copy of sensitive Git objects. It is
//! removed on normal drop; process crashes or termination may leave remnants.
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

pub struct IsolatedRepo {
    _directory: tempfile::TempDir,
    source: PathBuf,
    mirror: PathBuf,
    git: PathBuf,
    executable_sha256: String,
    source_refs: Vec<u8>,
    path: OsString,
    home: PathBuf,
}

impl IsolatedRepo {
    /// Clone all source refs into a private mirror using a private copy of the
    /// supplied direct Git binary. Ref changes during cloning are rejected.
    pub fn new(repo: &Path, git_binary: &Path) -> Result<Self, String> {
        let source = repo
            .canonicalize()
            .map_err(|_| "Could not identify repository")?;
        let git_source = git_binary
            .canonicalize()
            .map_err(|_| "Could not identify Git executable")?;
        if git_source.components().any(|part| {
            part.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case("shims")
        }) {
            return Err("Select a trusted direct Git binary, not a shim".into());
        }
        let bytes = fs::read(&git_source).map_err(|_| "Could not read Git executable")?;
        if !native_executable(&bytes) {
            return Err("Select a trusted native Git executable, not a script".into());
        }
        let executable_sha256 = format!("{:x}", Sha256::digest(&bytes));
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder
            .tempdir()
            .map_err(|_| "Could not create private Git directory")?;
        let bin = directory.path().join("bin");
        let home = directory.path().join("home");
        fs::create_dir(&bin)
            .and_then(|_| fs::create_dir(&home))
            .map_err(|_| "Could not initialize private Git directory")?;
        let git = bin.join(if cfg!(windows) { "git.exe" } else { "git" });
        fs::write(&git, bytes).map_err(|_| "Could not snapshot Git executable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&git, fs::Permissions::from_mode(0o700))
                .map_err(|_| "Could not protect Git executable")?;
        }
        let mut paths = vec![bin];
        #[cfg(unix)]
        paths.extend([PathBuf::from("/usr/bin"), PathBuf::from("/bin")]);
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            paths.push(PathBuf::from(root).join("System32"));
        }
        let path =
            std::env::join_paths(paths).map_err(|_| "Could not configure private Git path")?;
        let mirror = directory.path().join("repository.git");
        let mut isolated = Self {
            _directory: directory,
            source,
            mirror,
            git,
            executable_sha256,
            source_refs: Vec::new(),
            path,
            home,
        };
        isolated.require_complete_local_history()?;
        isolated.source_refs = isolated.refs(&isolated.source)?;
        let mut clone = Command::new(&isolated.git);
        isolated.configure(&mut clone);
        let output = clone
            .args([
                "-c",
                "protocol.file.allow=always",
                "clone",
                "--mirror",
                "--no-local",
                "--",
            ])
            .arg(&isolated.source)
            .arg(&isolated.mirror)
            .output()
            .map_err(|_| "Could not start Git clone")?;
        if !output.status.success() {
            return Err("Could not create isolated Git mirror".into());
        }
        isolated.require_complete_local_history()?;
        if isolated.refs(&isolated.mirror)? != isolated.source_refs
            || isolated.refs(&isolated.source)? != isolated.source_refs
        {
            return Err("Repository refs changed while creating the scanner mirror".into());
        }
        Ok(isolated)
    }

    pub fn path(&self) -> &Path {
        &self.mirror
    }
    pub fn git_sha256(&self) -> &str {
        &self.executable_sha256
    }

    /// Resolve a local branch only inside the stable mirror. The full ref name
    /// prevents option injection and symbolic revision expression expansion.
    pub fn branch_tip(&self, branch: &str) -> Result<String, String> {
        if branch.is_empty() || branch.starts_with('-') {
            return Err("Expected a local branch name".into());
        }
        let reference = format!("refs/heads/{branch}");
        let mut check = Command::new(&self.git);
        self.configure(&mut check);
        if !check
            .args(["check-ref-format", &reference])
            .status()
            .map_err(|_| "Could not validate branch")?
            .success()
        {
            return Err("Expected a valid local branch name".into());
        }
        let mut command = Command::new(&self.git);
        self.configure(&mut command);
        let revision = format!("{reference}^{{commit}}");
        let output = command
            .arg("-C")
            .arg(&self.mirror)
            .args(["rev-parse", "--verify", "--end-of-options", &revision])
            .output()
            .map_err(|_| "Could not inspect branch")?;
        if !output.status.success() {
            return Err("Branch is unavailable in scanner mirror".into());
        }
        let tip = String::from_utf8(output.stdout)
            .map_err(|_| "Invalid Git output")?
            .trim()
            .to_owned();
        if !matches!(tip.len(), 40 | 64) || !tip.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid branch commit ID".into());
        }
        Ok(tip)
    }

    /// Clear inherited environment and use only the private Git snapshot,
    /// isolated home/config, and standard system tool paths. Apply this to
    /// both the scanner process and every direct Git subprocess it starts.
    pub fn configure(&self, command: &mut Command) {
        command
            .env_clear()
            .env("PATH", &self.path)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            // Prevent promisor repositories from fetching objects on demand.
            // Older Git versions may not understand this variable; reject
            // known promisor repositories separately before cloning.
            .env("GIT_NO_LAZY_FETCH", "1")
            .env(
                "GIT_GRAFT_FILE",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "advice.graftFileDeprecated")
            .env("GIT_CONFIG_VALUE_0", "false")
            .env("GIT_TERMINAL_PROMPT", "0");
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
    }

    /// Check that no source ref changed since the mirror was constructed.
    /// Call after the scanner completes, before accepting its output.
    pub fn verify_source_refs(&self) -> Result<(), String> {
        self.require_complete_local_history()?;
        if self.refs(&self.source)? != self.source_refs {
            return Err("Repository refs changed during scanning".into());
        }
        Ok(())
    }

    fn require_complete_local_history(&self) -> Result<(), String> {
        let mut shallow = Command::new(&self.git);
        self.configure(&mut shallow);
        let output = shallow
            .arg("-C")
            .arg(&self.source)
            .args(["rev-parse", "--is-shallow-repository"])
            .output()
            .map_err(|_| "Could not inspect repository completeness")?;
        if !output.status.success()
            || std::str::from_utf8(&output.stdout).map(str::trim).ok() != Some("false")
        {
            return Err("Scanner requires complete, non-shallow local history".into());
        }
        // Any configured promisor, including one explicitly set to false, is
        // treated conservatively as unsupported rather than triggering fetches.
        let mut config = Command::new(&self.git);
        self.configure(&mut config);
        let output = config
            .arg("-C")
            .arg(&self.source)
            .args([
                "config",
                "--get-regexp",
                r"^(extensions\.partialclone|remote\..*\.promisor)$",
            ])
            .output()
            .map_err(|_| "Could not inspect repository completeness")?;
        match output.status.code() {
            Some(1) if output.stdout.is_empty() => {}
            _ => {
                return Err(
                    "Partial or promisor repositories are not supported for isolated scanning"
                        .into(),
                )
            }
        }
        // Promisor packs can remain after configuration has been removed.
        let mut pack = Command::new(&self.git);
        self.configure(&mut pack);
        let output = pack
            .arg("-C")
            .arg(&self.source)
            .args(["rev-parse", "--git-path", "objects/pack"])
            .output()
            .map_err(|_| "Could not inspect repository completeness")?;
        if !output.status.success() {
            return Err("Could not inspect repository completeness".into());
        }
        let path = String::from_utf8(output.stdout)
            .map_err(|_| "Could not inspect repository completeness")?;
        let path = PathBuf::from(path.trim());
        let path = if path.is_absolute() {
            path
        } else {
            self.source.join(path)
        };
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(|_| "Could not inspect repository completeness")?;
                    if entry
                        .path()
                        .extension()
                        .is_some_and(|ext| ext == "promisor")
                    {
                        return Err("Partial or promisor repositories are not supported for isolated scanning".into());
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Could not inspect repository completeness".into()),
        }
        Ok(())
    }

    fn refs(&self, repo: &Path) -> Result<Vec<u8>, String> {
        let mut command = Command::new(&self.git);
        self.configure(&mut command);
        let output: Output = command
            .args(["-C"])
            .arg(repo)
            .args([
                "for-each-ref",
                "--sort=refname",
                "--format=%(refname) %(objectname)",
            ])
            .output()
            .map_err(|_| "Could not inspect repository refs")?;
        if !output.status.success() {
            return Err("Could not inspect repository refs".into());
        }
        Ok(output.stdout)
    }
}

fn native_executable(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || matches!(
            bytes.get(..4),
            Some(
                [0xfe, 0xed, 0xfa, 0xce]
                    | [0xce, 0xfa, 0xed, 0xfe]
                    | [0xfe, 0xed, 0xfa, 0xcf]
                    | [0xcf, 0xfa, 0xed, 0xfe]
                    | [0xca, 0xfe, 0xba, 0xbe]
                    | [0xbe, 0xba, 0xfe, 0xca]
                    | [0xca, 0xfe, 0xba, 0xbf]
                    | [0xbf, 0xba, 0xfe, 0xca]
            )
        )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    fn git(repo: &Path, args: &[&str]) -> String {
        let output = Command::new("/usr/bin/git")
            .current_dir(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn mirror_isolates_info_attributes_and_detects_changed_source_refs() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        fs::write(repo.join("file.txt"), "fixture\n").unwrap();
        git(&repo, &["add", "file.txt"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "initial",
            ],
        );
        let tip = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["update-ref", "refs/remotes/origin/feature", &tip]);
        fs::write(repo.join(".git/info/attributes"), "* -diff\n").unwrap();
        let real_git = if Path::new("/opt/homebrew/bin/git").exists() {
            Path::new("/opt/homebrew/bin/git")
        } else {
            Path::new("/usr/bin/git")
        };
        let isolated = IsolatedRepo::new(&repo, real_git).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(isolated.path().parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        assert!(!isolated.path().join("info/attributes").exists());
        let branch = git(&repo, &["symbolic-ref", "--short", "HEAD"]);
        assert_eq!(isolated.branch_tip(&branch).unwrap(), tip);
        assert!(isolated.branch_tip("../invalid").is_err());
        assert!(isolated.verify_source_refs().is_ok());
        git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--allow-empty",
                "-qm",
                "next",
            ],
        );
        assert!(isolated.verify_source_refs().is_err());
    }

    #[test]
    fn rejects_source_config_that_hides_a_ref_from_the_clone() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--allow-empty",
                "-qm",
                "initial",
            ],
        );
        let tip = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["update-ref", "refs/heads/hidden", &tip]);
        git(
            &repo,
            &["config", "uploadpack.hideRefs", "refs/heads/hidden"],
        );
        let real_git = if Path::new("/opt/homebrew/bin/git").exists() {
            Path::new("/opt/homebrew/bin/git")
        } else {
            Path::new("/usr/bin/git")
        };
        assert!(IsolatedRepo::new(&repo, real_git).is_err());
    }

    #[test]
    fn rejects_shallow_and_promisor_repositories_without_fetching() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--allow-empty",
                "-qm",
                "initial",
            ],
        );
        let tip = git(&repo, &["rev-parse", "HEAD"]);
        let real_git = if Path::new("/opt/homebrew/bin/git").exists() {
            Path::new("/opt/homebrew/bin/git")
        } else {
            Path::new("/usr/bin/git")
        };
        let shallow = repo.join(".git/shallow");
        fs::write(&shallow, format!("{tip}\n")).unwrap();
        assert!(IsolatedRepo::new(&repo, real_git)
            .err()
            .unwrap()
            .contains("non-shallow"));
        fs::remove_file(shallow).unwrap();
        git(&repo, &["config", "remote.origin.promisor", "true"]);
        assert!(IsolatedRepo::new(&repo, real_git)
            .err()
            .unwrap()
            .contains("promisor"));
        git(&repo, &["config", "--unset", "remote.origin.promisor"]);
        let marker = repo.join(".git/objects/pack/pack-fixture.promisor");
        fs::write(marker, "").unwrap();
        assert!(IsolatedRepo::new(&repo, real_git)
            .err()
            .unwrap()
            .contains("promisor"));
    }

    #[test]
    #[ignore = "requires SHERLOCK_REAL_GITLEAKS with a direct trusted Gitleaks executable"]
    fn real_scanner_sees_history_despite_source_info_attributes() {
        let scanner = std::env::var_os("SHERLOCK_REAL_GITLEAKS").expect("scanner path");
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        let value = concat!("ghp_", "tN3h8Jq1Mx9P0c7bR6wV5e4Y2uI1oA9sD8fG");
        fs::write(repo.join("file.txt"), format!("GITHUB_TOKEN={value}\n")).unwrap();
        git(&repo, &["add", "file.txt"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "initial",
            ],
        );
        fs::write(repo.join(".git/info/attributes"), "* -diff\n").unwrap();
        let real_git = if Path::new("/opt/homebrew/bin/git").exists() {
            Path::new("/opt/homebrew/bin/git")
        } else {
            Path::new("/usr/bin/git")
        };
        let isolated = IsolatedRepo::new(&repo, real_git).unwrap();
        let config = temp.path().join("scanner.toml");
        fs::write(&config, "title = \"test\"\n[extend]\nuseDefault = true\n").unwrap();
        let ignore = temp.path().join("ignore");
        fs::create_dir(&ignore).unwrap();
        let report = temp.path().join("report.json");
        let mut cmd = Command::new(scanner);
        isolated.configure(&mut cmd);
        let output = cmd
            .arg("git")
            .arg(isolated.path())
            .args([
                "--report-format",
                "json",
                "--exit-code",
                "0",
                "--no-banner",
                "--log-level",
                "error",
                "--ignore-gitleaks-allow",
            ])
            .arg("--config")
            .arg(config)
            .arg("--gitleaks-ignore-path")
            .arg(ignore)
            .arg("--report-path")
            .arg(&report)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let contents = fs::read_to_string(report).unwrap();
        assert!(contents.contains("github-pat"));
        assert!(isolated.verify_source_refs().is_ok());
    }
}
