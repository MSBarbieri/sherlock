//! Opt-in scanner profiles for reviewable, repeatable plan/apply scans.
//!
//! The caller supplies trusted *direct* scanner executables. Sherlock snapshots
//! their bytes into a private temporary directory; digests bind them and the
//! fixed profiles to the plan. Gitleaks uses built-in defaults and an empty
//! ignore file; TruffleHog uses its defaults with credential verification disabled.
//!
//! A native executable can itself be an opaque launcher, and dynamic libraries,
//! Git helpers, the source clone, and the operating system remain trust boundaries.
//! Callers must choose trusted real binaries; arbitrary native wrappers cannot
//! be detected. Temporary mirrors contain sensitive history and may survive a crash.
use crate::{merge_findings, parse_gitleaks, parse_trufflehog, BranchScan, IsolatedRepo, Scanner};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sherlock_domain::Finding;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const PROFILE: &str = "gitleaks-builtin-default-isolated-git-v2";
const CONFIG: &str = "title = \"Sherlock pinned scanner profile\"\n[extend]\nuseDefault = true\n";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedGitleaksProfile {
    pub profile: String,
    pub executable_sha256: String,
    pub git_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trufflehog_sha256: Option<String>,
}

/// Private scanner executable snapshots that remain fixed for their lifetime.
pub struct PinnedGitleaks {
    _directory: tempfile::TempDir,
    executable: PathBuf,
    trufflehog: Option<PathBuf>,
    git: PathBuf,
    config: PathBuf,
    ignore: PathBuf,
    profile: PinnedGitleaksProfile,
}

impl PinnedGitleaks {
    /// Snapshot the explicitly selected, trusted native Gitleaks binary.
    /// Resolve package-manager shims to the actual executable before calling.
    pub fn from_binaries(path: &Path, git_binary: &Path) -> Result<Self, String> {
        let path = path
            .canonicalize()
            .map_err(|_| "Could not resolve the selected Gitleaks binary")?;
        if path.components().any(|part| {
            part.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case("shims")
        }) {
            return Err(
                "Select the actual Gitleaks binary instead of a package-manager shim".into(),
            );
        }
        let bytes = fs::read(&path).map_err(|_| "Could not read the selected Gitleaks binary")?;
        if !is_native_executable(&bytes) {
            return Err(
                "Select a native Gitleaks executable; scripts and unknown formats are unsupported"
                    .into(),
            );
        }
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let git_binary = git_binary
            .canonicalize()
            .map_err(|_| "Could not resolve the selected Git binary")?;
        if git_binary.components().any(|part| {
            part.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case("shims")
        }) {
            return Err("Select the actual Git binary instead of a package-manager shim".into());
        }
        let git_bytes =
            fs::read(&git_binary).map_err(|_| "Could not read the selected Git binary")?;
        if !is_native_executable(&git_bytes) {
            return Err(
                "Select a native Git executable; scripts and unknown formats are unsupported"
                    .into(),
            );
        }
        let git_sha256 = format!("{:x}", Sha256::digest(&git_bytes));
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder
            .tempdir()
            .map_err(|_| "Could not create private scanner directory")?;
        let executable = directory.path().join(if cfg!(windows) {
            "gitleaks.exe"
        } else {
            "gitleaks"
        });
        fs::write(&executable, bytes).map_err(|_| "Could not snapshot Gitleaks")?;
        let git = directory
            .path()
            .join(if cfg!(windows) { "git.exe" } else { "git" });
        fs::write(&git, git_bytes).map_err(|_| "Could not snapshot Git")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
                .map_err(|_| "Could not protect scanner snapshot")?;
            fs::set_permissions(&git, fs::Permissions::from_mode(0o700))
                .map_err(|_| "Could not protect Git snapshot")?;
        }
        let config = directory.path().join("profile.toml");
        fs::write(&config, CONFIG).map_err(|_| "Could not create scanner configuration")?;
        let ignore = directory.path().join("ignore");
        fs::create_dir(&ignore).map_err(|_| "Could not create scanner ignore directory")?;
        Ok(Self {
            _directory: directory,
            executable,
            trufflehog: None,
            git,
            config,
            ignore,
            profile: PinnedGitleaksProfile {
                profile: PROFILE.into(),
                executable_sha256: digest,
                git_sha256,
                trufflehog_sha256: None,
            },
        })
    }

    /// Pin the selected scanner executables together with the Git executable.
    /// For a single scanner, `primary` is that scanner; for both, `primary` is
    /// Gitleaks and `secondary` is TruffleHog.
    pub fn from_selection(
        primary: &Path,
        secondary: Option<&Path>,
        git: &Path,
        scanner: Scanner,
    ) -> Result<Self, String> {
        let mut pinned = Self::from_binaries(primary, git)?;
        match scanner {
            Scanner::Gitleaks if secondary.is_none() => {}
            Scanner::TruffleHog if secondary.is_none() => {
                pinned.profile.profile = "trufflehog-default-isolated-git-v1".into();
            }
            Scanner::Both => {
                let path = secondary
                    .ok_or("Both scanners require a TruffleHog binary")?
                    .canonicalize()
                    .map_err(|_| "Could not resolve TruffleHog")?;
                if path.components().any(|part| {
                    part.as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case("shims")
                }) {
                    return Err("Select the actual TruffleHog binary instead of a shim".into());
                }
                let bytes = fs::read(path).map_err(|_| "Could not read TruffleHog")?;
                if !is_native_executable(&bytes) {
                    return Err("Select a native TruffleHog executable".into());
                }
                pinned.profile.trufflehog_sha256 = Some(format!("{:x}", Sha256::digest(&bytes)));
                let snapshot = pinned._directory.path().join(if cfg!(windows) {
                    "trufflehog.exe"
                } else {
                    "trufflehog"
                });
                fs::write(&snapshot, bytes).map_err(|_| "Could not snapshot TruffleHog")?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o700))
                        .map_err(|_| "Could not protect TruffleHog snapshot")?;
                }
                pinned.trufflehog = Some(snapshot);
                pinned.profile.profile = "gitleaks-trufflehog-default-isolated-git-v1".into();
            }
            _ => return Err("Unexpected secondary scanner binary".into()),
        }
        Ok(pinned)
    }

    pub fn selection(&self) -> Scanner {
        match self.profile.profile.as_str() {
            "trufflehog-default-isolated-git-v1" => Scanner::TruffleHog,
            "gitleaks-trufflehog-default-isolated-git-v1" => Scanner::Both,
            _ => Scanner::Gitleaks,
        }
    }

    pub fn profile(&self) -> &PinnedGitleaksProfile {
        &self.profile
    }

    /// The private Git snapshot, valid only while this scanner is alive.
    pub fn git_executable(&self) -> &Path {
        &self.git
    }

    /// Owner-only directory suitable for a sanitized Git home.
    pub fn private_directory(&self) -> &Path {
        self._directory.path()
    }

    /// Scan repository history with the pinned executable and fixed profile.
    pub fn scan(&self, repo: &Path) -> Result<Vec<Finding>, String> {
        let isolated = IsolatedRepo::new(repo, &self.git)?;
        self.scan_selected(&isolated, None, None)
    }

    /// Scan a local branch at a stable tip with the same scanner snapshot.
    pub fn scan_branch(&self, repo: &Path, branch: &str) -> Result<BranchScan, String> {
        let isolated = IsolatedRepo::new(repo, &self.git)?;
        let tip = isolated.branch_tip(branch)?;
        let findings = self.scan_selected(&isolated, Some(&tip), Some(branch))?;
        if isolated.branch_tip(branch)? != tip {
            return Err("Branch tip changed during scanning; scan the branch again".into());
        }
        Ok(BranchScan {
            branch: branch.to_owned(),
            tip,
            scanner: self.selection(),
            findings,
        })
    }

    fn scan_selected(
        &self,
        isolated: &IsolatedRepo,
        tip: Option<&str>,
        branch: Option<&str>,
    ) -> Result<Vec<Finding>, String> {
        if isolated.git_sha256() != self.profile.git_sha256 {
            return Err("Pinned Git binary changed".into());
        }
        let mut findings = if self.selection() != Scanner::TruffleHog {
            self.scan_at(isolated, tip)?
        } else {
            Vec::new()
        };
        if self.selection() != Scanner::Gitleaks {
            let executable = self.trufflehog.as_ref().unwrap_or(&self.executable);
            let mut command = Command::new(executable);
            isolated.configure(&mut command);
            command.env("TMPDIR", self._directory.path());
            command.args([
                "git",
                "--bare",
                "--json",
                "--no-update",
                "--no-verification",
                "--fail-on-scan-errors",
                "--log-level=-1",
            ]);
            if let Some(branch) = branch {
                command.args(["--skip-additional-refs", "--branch", branch]);
            }
            command.arg(format!("file://{}", isolated.path().display()));
            let output = command
                .output()
                .map_err(|_| "Could not start pinned TruffleHog")?;
            if !output.status.success() || !output.stderr.is_empty() {
                return Err("Pinned TruffleHog failed".into());
            }
            isolated.verify_source_refs()?;
            let text = String::from_utf8(output.stdout).map_err(|_| "Invalid TruffleHog output")?;
            let mut other =
                parse_trufflehog(&text).map_err(|_| "Invalid pinned TruffleHog report")?;
            // The mirror path changes on every invocation; bind the original
            // repository identity separately instead of ephemeral clone paths.
            for finding in &mut other {
                for report in &mut finding.evidence {
                    if let Some(git) = report.raw.pointer_mut("/SourceMetadata/Data/Git") {
                        if let Some(repo) = git.get_mut("repository") {
                            *repo = serde_json::Value::String("[isolated repository]".into());
                        }
                        if let Some(path) = git.get_mut("repository_local_path") {
                            *path = serde_json::Value::String("[isolated repository]".into());
                        }
                    }
                }
            }
            merge_findings(&mut findings, other);
        }
        Ok(findings)
    }

    fn scan_at(&self, isolated: &IsolatedRepo, tip: Option<&str>) -> Result<Vec<Finding>, String> {
        if isolated.git_sha256() != self.profile.git_sha256 {
            return Err("Pinned Git binary changed".into());
        }
        let report = tempfile::NamedTempFile::new_in(self._directory.path())
            .map_err(|_| "Could not create scanner report")?;
        let mut command = Command::new(&self.executable);
        isolated.configure(&mut command);
        command
            .args(["git"])
            .arg(isolated.path())
            .args([
                "--report-format",
                "json",
                "--exit-code",
                "0",
                "--no-banner",
                "--log-level",
                "error",
            ])
            .arg("--report-path")
            .arg(report.path())
            .arg("--config")
            .arg(&self.config)
            .arg("--gitleaks-ignore-path")
            .arg(&self.ignore)
            .arg("--ignore-gitleaks-allow");
        if let Some(tip) = tip {
            command.arg("--log-opts").arg(tip);
        }
        let result = command
            .output()
            .map_err(|_| "Could not start the pinned scanner")?;
        if !result.status.success() || !result.stderr.is_empty() {
            return Err("Pinned scanner failed".into());
        }
        isolated.verify_source_refs()?;
        let text =
            fs::read_to_string(report.path()).map_err(|_| "Could not read the scanner report")?;
        parse_gitleaks(&text).map_err(|_| "Invalid pinned scanner report".into())
    }
}

fn is_native_executable(bytes: &[u8]) -> bool {
    // ELF, PE, Mach-O and universal Mach-O. This is an initial format check,
    // not proof that the program is really Gitleaks or not a native launcher.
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore]
    fn real_truffle_evidence_is_stable_across_mirrors() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        let secret = "ghp_tN3h8Jq1Mx9P0c7bR6wV5e4Y2uI1oA9sD8fG";
        fs::write(repo.join("credentials"), format!("GITHUB_TOKEN={secret}\n")).unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "credentials"][..],
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                "commit",
                "-qm",
                "fixture",
            ][..],
        ] {
            assert!(Command::new("git")
                .current_dir(repo)
                .args(args)
                .status()
                .unwrap()
                .success());
        }
        let scanner = PinnedGitleaks::from_selection(
            Path::new(&std::env::var("SHERLOCK_REAL_TRUFFLEHOG").unwrap()),
            None,
            Path::new(&std::env::var("SHERLOCK_REAL_GIT").unwrap()),
            Scanner::TruffleHog,
        )
        .unwrap();
        let a = scanner.scan(repo).unwrap();
        let b = scanner.scan(repo).unwrap();
        assert_eq!(a.len(), b.len());
        assert!(!a.is_empty());
        assert_eq!(a[0].evidence[0].raw, b[0].evidence[0].raw);
    }
    #[test]
    #[ignore = "requires SHERLOCK_REAL_GITLEAKS pointing to a trusted direct Gitleaks executable"]
    fn real_scanner_uses_builtin_rules_and_ignores_external_config() {
        use std::process::Command;
        let binary = std::env::var_os("SHERLOCK_REAL_GITLEAKS").expect("direct binary path");
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| {
            let result = Command::new("git")
                .current_dir(&repo)
                .args(args)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        };
        git(&["init", "-q"]);
        let secret = "ghp_tN3h8Jq1Mx9P0c7bR6wV5e4Y2uI1oA9sD8fG";
        fs::write(
            repo.join("credentials.txt"),
            format!("GITHUB_TOKEN={secret} #gitleaks:allow\n"),
        )
        .unwrap();
        // An invalid repository config would make the scan fail if read.
        fs::write(repo.join(".gitleaks.toml"), "not = [ valid toml").unwrap();
        git(&["add", "credentials.txt", ".gitleaks.toml"]);
        git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "fixture",
        ]);
        let git_binary = std::env::var_os("SHERLOCK_REAL_GIT").expect("direct Git binary path");
        let scanner =
            PinnedGitleaks::from_binaries(Path::new(&binary), Path::new(&git_binary)).unwrap();
        let findings = scanner.scan(&repo).unwrap();
        assert!(
            findings.iter().any(|finding| finding.secret == secret),
            "built-in default GitHub token rule did not run"
        );
        let again = scanner.scan(&repo).unwrap();
        let evidence = |items: &[Finding]| {
            items
                .iter()
                .find(|f| f.secret == secret)
                .map(|f| f.evidence[0].raw.clone())
                .unwrap()
        };
        assert_eq!(
            evidence(&findings),
            evidence(&again),
            "isolated mirror paths must not alter scanner evidence"
        );
        let branch = Command::new("git")
            .current_dir(&repo)
            .args(["symbolic-ref", "--short", "HEAD"])
            .output()
            .unwrap();
        let branch = String::from_utf8(branch.stdout).unwrap();
        assert!(scanner
            .scan_branch(&repo, branch.trim())
            .unwrap()
            .findings
            .iter()
            .any(|finding| finding.secret == secret));
    }
    #[test]
    fn snapshot_binds_bytes_and_rejects_scripts_and_known_shims() {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("gitleaks");
        let git = dir.path().join("git");
        fs::write(&git, b"\x7fELFfake-git").unwrap();
        fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
        assert!(PinnedGitleaks::from_binaries(&binary, &git).is_err());
        fs::write(&binary, b"\x7fELFfake-one").unwrap();
        let first = PinnedGitleaks::from_binaries(&binary, &git).unwrap();
        let profile = first.profile().clone();
        fs::write(&binary, b"\x7fELFfake-two").unwrap();
        let second = PinnedGitleaks::from_binaries(&binary, &git).unwrap();
        assert_ne!(profile, *second.profile());
        let second_profile = second.profile().clone();
        fs::write(&git, b"\x7fELFchanged-git").unwrap();
        let changed_git = PinnedGitleaks::from_binaries(&binary, &git).unwrap();
        assert_ne!(second_profile.git_sha256, changed_git.profile().git_sha256);
        assert_eq!(fs::read(first.executable).unwrap(), b"\x7fELFfake-one");
        let shims = dir.path().join("shims");
        fs::create_dir(&shims).unwrap();
        fs::write(shims.join("gitleaks"), b"\x7fELFfake").unwrap();
        assert!(PinnedGitleaks::from_binaries(&shims.join("gitleaks"), &git).is_err());
        let truffle = dir.path().join("trufflehog");
        fs::write(&truffle, b"\x7fELFtruffle-one").unwrap();
        assert!(PinnedGitleaks::from_selection(&binary, None, &git, Scanner::Both).is_err());
        let both =
            PinnedGitleaks::from_selection(&binary, Some(&truffle), &git, Scanner::Both).unwrap();
        assert_eq!(both.selection(), Scanner::Both);
        let first_profile = both.profile().clone();
        fs::write(&truffle, b"\x7fELFtruffle-two").unwrap();
        let changed =
            PinnedGitleaks::from_selection(&binary, Some(&truffle), &git, Scanner::Both).unwrap();
        assert_ne!(first_profile, *changed.profile());
        let single =
            PinnedGitleaks::from_selection(&truffle, None, &git, Scanner::TruffleHog).unwrap();
        assert_eq!(single.selection(), Scanner::TruffleHog);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(first._directory.path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }
}
