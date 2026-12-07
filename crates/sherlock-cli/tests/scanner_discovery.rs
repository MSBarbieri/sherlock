#![cfg(unix)]
use std::{
    fs,
    os::unix::{fs::symlink, fs::PermissionsExt},
    process::Command,
};

#[test]
fn non_executable_path_entry_is_not_selected_as_a_scanner() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("gitleaks"), b"not executable").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .args(["scan", "--json"])
        .env("PATH", temp.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("No supported scanner found on PATH"));
}

#[test]
fn scanner_discovery_skips_unexecutable_entries_before_an_executable() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    let git_bin = temp.path().join("git-bin");
    for directory in [&repo, &first, &second, &git_bin] {
        fs::create_dir_all(directory).unwrap();
    }
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let git = Command::new("which").arg("git").output().unwrap();
    symlink(
        String::from_utf8(git.stdout).unwrap().trim(),
        git_bin.join("git"),
    )
    .unwrap();
    fs::write(first.join("gitleaks"), b"not executable").unwrap();
    let scanner = second.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\nprintf '[]' > \"$output\"\n").unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o700)).unwrap();
    let path = std::env::join_paths([first, second, git_bin]).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .args(["scan", "--json"])
        .current_dir(repo)
        .env("HOME", temp.path())
        .env("XDG_DATA_HOME", temp.path().join("data"))
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["scanner"], "Gitleaks");
}
