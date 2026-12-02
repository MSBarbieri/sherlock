#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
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
fn masked_scan_proposal_and_plan_survive_separate_invocations() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let home = temp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&home).unwrap();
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
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let branch = git(&repo, &["symbolic-ref", "HEAD"]);
    let secret = "synthetic-secret-for-cli-test";
    let report = temp.path().join("report.json");
    fs::write(&report, serde_json::json!([{"RuleID":"test", "File":"config.env", "Commit":commit, "StartLine":1, "Secret":secret}]).to_string()).unwrap();
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = --report-path ]; then shift; cp \"$SHERLOCK_TEST_REPORT\" \"$1\"; exit $?; fi\n  shift\ndone\nexit 1\n").unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o700)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .env("SHERLOCK_TEST_REPORT", &report)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout.contains(secret));
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap()
    };
    let scan = run(&["scan", "--scanner", "gitleaks", "--json"]);
    let id = scan["findings"][0]["id"].as_str().unwrap();
    run(&["propose", "--id", id, "--decision", "redact", "--json"]);
    let plan = run(&["plan", "create", "--ref", &branch, "--json"]);
    let plan_id = plan["plan_id"].as_str().unwrap();
    let shown = run(&["plan", "show", plan_id, "--json"]);
    assert_eq!(shown["plan_id"], plan_id);
    assert_eq!(shown["plan"]["refs"][0]["name"], branch);
}
