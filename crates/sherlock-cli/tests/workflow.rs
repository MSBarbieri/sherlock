#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

#[test]
#[ignore = "requires SHERLOCK_REAL_TRUFFLEHOG, SHERLOCK_REAL_GITLEAKS, and SHERLOCK_REAL_GIT"]
fn pinned_trufflehog_and_both_apply() {
    let truffle = std::env::var("SHERLOCK_REAL_TRUFFLEHOG").unwrap();
    let leaks = std::env::var("SHERLOCK_REAL_GITLEAKS").unwrap();
    let git_binary = std::env::var("SHERLOCK_REAL_GIT").unwrap();
    for selection in ["trufflehog", "both"] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let home = temp.path().join("home");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&home).unwrap();
        git(&repo, &["init", "-q"]);
        let secret = "ghp_tN3h8Jq1Mx9P0c7bR6wV5e4Y2uI1oA9sD8fG";
        fs::write(
            repo.join("credentials.txt"),
            format!("GITHUB_TOKEN={secret}\n"),
        )
        .unwrap();
        git(&repo, &["add", "credentials.txt"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "fixture",
            ],
        );
        let branch = git(&repo, &["symbolic-ref", "HEAD"]);
        let primary = if selection == "both" {
            &leaks
        } else {
            &truffle
        };
        let run = |args: &[&str]| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"));
            command
                .current_dir(&repo)
                .env("HOME", &home)
                .env("XDG_DATA_HOME", home.join("data"))
                .args(args)
                .args(["--scanner-binary", primary, "--git-binary", &git_binary]);
            if selection == "both" {
                command.args(["--trufflehog-binary", &truffle]);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
        };
        let scan = run(&["scan", "--scanner", selection, "--json"]);
        let findings = scan["findings"].as_array().unwrap();
        assert!(!findings.is_empty(), "{selection} detected no findings");
        for finding in findings {
            let id = finding["id"].as_str().unwrap();
            run(&["propose", "--id", id, "--decision", "redact", "--json"]);
        }
        let plan = run(&["plan", "create", "--ref", &branch, "--json"]);
        let id = plan["plan_id"].as_str().unwrap();
        let result = run(&["apply", id, "--yes", "--json"]);
        assert_eq!(result["result"]["selected_value_checks_passed"], true);
    }
}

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
    workflow(false);
}

#[test]
#[ignore = "requires SHERLOCK_REAL_GITLEAKS and SHERLOCK_REAL_GIT pointing to trusted direct executables"]
fn pinned_real_scanner_plan_preview() {
    pinned_real_scanner_workflow(false);
}

#[test]
#[ignore = "requires CLI apply enabled and trusted direct scanner and Git executables"]
fn pinned_real_scanner_plan_and_apply() {
    pinned_real_scanner_workflow(true);
}

fn pinned_real_scanner_workflow(exercise_apply: bool) {
    let scanner = std::env::var("SHERLOCK_REAL_GITLEAKS").unwrap();
    let git_binary = std::env::var("SHERLOCK_REAL_GIT").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let poison_bin = temp.path().join("poison-bin");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&poison_bin).unwrap();
    let poison_git = poison_bin.join("git");
    fs::write(&poison_git, "#!/bin/sh\nexit 42\n").unwrap();
    fs::set_permissions(&poison_git, fs::Permissions::from_mode(0o700)).unwrap();
    let poisoned_path = format!(
        "{}:{}",
        poison_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    git(&repo, &["init", "-q"]);
    let secret = "ghp_tN3h8Jq1Mx9P0c7bR6wV5e4Y2uI1oA9sD8fG";
    fs::write(
        repo.join("credentials.txt"),
        format!("GITHUB_TOKEN={secret} #gitleaks:allow\n"),
    )
    .unwrap();
    fs::write(repo.join(".gitleaks.toml"), "not = [ valid toml").unwrap();
    git(&repo, &["add", "credentials.txt", ".gitleaks.toml"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "fixture",
        ],
    );
    let branch = git(&repo, &["symbolic-ref", "HEAD"]);
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &poisoned_path)
            .env("GITLEAKS_CONFIG_TOML", "invalid = [toml")
            .args(args)
            .output()
            .unwrap()
    };
    let run = |args: &[&str]| {
        let output = invoke(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let scan = run(&[
        "scan",
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--json",
    ]);
    let id = scan["findings"][0]["id"].as_str().unwrap();
    run(&[
        "propose",
        "--id",
        id,
        "--decision",
        "redact",
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--json",
    ]);
    let plan = run(&[
        "plan",
        "create",
        "--ref",
        &branch,
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--json",
    ]);
    let id = plan["plan_id"].as_str().unwrap();
    if !exercise_apply {
        assert!(plan["plan"]["pinned_scanner"].is_object());
        return;
    }
    let denied = invoke(&[
        "apply",
        id,
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--json",
    ]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Confirmation requires a terminal"));
    let wrong_binary = invoke(&[
        "apply",
        id,
        "--scanner-binary",
        "/bin/echo",
        "--git-binary",
        &git_binary,
        "--yes",
        "--json",
    ]);
    assert!(!wrong_binary.status.success());
    assert!(
        String::from_utf8_lossy(&wrong_binary.stderr).contains("Scanner binary or profile changed")
    );
    assert!(git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/sherlock-redacted/"
        ]
    )
    .is_empty());
    let result = run(&[
        "apply",
        id,
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--yes",
        "--json",
    ]);
    assert_eq!(result["result"]["selected_value_checks_passed"], true);
    assert_eq!(result["result"]["operation_record_saved"], true);
    let record = fs::read_dir(repo.join(".git/sherlock/apply-results"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let record = fs::read_to_string(record.path()).unwrap();
    assert!(record.contains(&format!("\"plan_id\":\"{id}\"")));
    assert!(!record.contains(secret));
    let retry = invoke(&[
        "apply",
        id,
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--yes",
        "--json",
    ]);
    assert!(!retry.status.success());
    assert_eq!(
        git(
            &repo,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads/sherlock-redacted/"
            ]
        )
        .lines()
        .count(),
        1
    );
    assert_eq!(git(&repo, &["symbolic-ref", "HEAD"]), branch);
}

#[test]
#[ignore = "legacy script fixture is not a trusted native scanner; use the real scanner test"]
fn apply_revalidates_requires_approval_and_reports_progress() {
    workflow(true);
}

fn workflow(exercise_apply: bool) {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let bin = temp.path().join("bin");
    let home = temp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&home).unwrap();
    git(&repo, &["init", "-q"]);
    let secret = "synthetic-secret-for-cli-test";
    fs::write(repo.join("config.env"), secret).unwrap();
    git(&repo, &["add", "config.env"]);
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
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let branch = git(&repo, &["symbolic-ref", "HEAD"]);
    let report = temp.path().join("report.json");
    fs::write(&report, serde_json::json!([{"RuleID":"test", "File":"config.env", "Commit":commit, "StartLine":1, "Secret":secret}]).to_string()).unwrap();
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nscoped=0\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi\n  if [ \"$1\" = --log-opts ]; then scoped=1; fi\n  shift\ndone\nif [ \"$scoped\" = 1 ]; then printf '[]' > \"$output\"; else cp \"$SHERLOCK_TEST_REPORT\" \"$output\"; fi\n").unwrap();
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

    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .env("SHERLOCK_TEST_REPORT", &report)
            .args(args)
            .output()
            .unwrap()
    };
    if !exercise_apply {
        let disabled = invoke(&["apply", plan_id, "--yes", "--json"]);
        assert!(!disabled.status.success());
        assert!(String::from_utf8_lossy(&disabled.stderr).contains("preview cannot be applied"));
        assert!(git(
            &repo,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads/sherlock-redacted/"
            ]
        )
        .is_empty());
        let listed = run(&["plan", "list", "--json"]);
        assert_eq!(listed["plans"], serde_json::json!([plan_id]));
        let deleted = run(&["plan", "delete", plan_id, "--json"]);
        assert_eq!(deleted["deleted_plan_id"], plan_id);
        assert_eq!(
            run(&["plan", "list", "--json"])["plans"],
            serde_json::json!([])
        );
        return;
    }
    // A pipe is not approval; no branch is created without --yes.
    let denied = invoke(&["apply", plan_id, "--json"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("Confirmation requires a terminal"));
    assert!(git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/sherlock-redacted/"
        ]
    )
    .is_empty());

    // A different finding invalidates the plan, with no mutation.
    let original_report = fs::read(&report).unwrap();
    fs::write(&report, "[]").unwrap();
    let stale = invoke(&["apply", plan_id, "--yes", "--json"]);
    assert!(!stale.status.success());
    assert!(git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/sherlock-redacted/"
        ]
    )
    .is_empty());
    fs::write(&report, original_report).unwrap();

    let applied = invoke(&["apply", plan_id, "--yes", "--json"]);
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let stdout = String::from_utf8(applied.stdout).unwrap();
    let stderr = String::from_utf8(applied.stderr).unwrap();
    assert!(!stdout.contains(secret));
    assert!(!stderr.contains(secret));
    let result: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(result["type"], "result");
    assert_eq!(result["result"]["selected_value_checks_passed"], true);
    assert!(stderr
        .lines()
        .all(|line| serde_json::from_str::<serde_json::Value>(line).is_ok()));
    assert_eq!(git(&repo, &["symbolic-ref", "HEAD"]), branch);
    let outputs_before = git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/sherlock-redacted/",
        ],
    );
    assert!(!outputs_before.is_empty());
    // Apply saved the approved review, so the original accepted-review snapshot
    // is stale and cannot authorize a second rewrite.
    let second = invoke(&["apply", plan_id, "--yes", "--json"]);
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("stale"));
    assert_eq!(
        outputs_before,
        git(
            &repo,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads/sherlock-redacted/"
            ]
        )
    );
}
