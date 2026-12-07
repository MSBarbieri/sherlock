#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

#[test]
fn nested_help_describes_the_requested_command_without_terminal() {
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .args(["plan", "create", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("plan create --ref"));
    assert!(!help.contains("plan delete"));
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .args(["plan", "nonsense", "--help"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn nested_help_describes_the_requested_command_in_a_terminal() {
    let binary = env!("CARGO_BIN_EXE_sherlock-cli");
    let mut script = Command::new("script");
    #[cfg(target_os = "macos")]
    script.args(["-q", "/dev/null", binary, "plan", "create", "--help"]);
    #[cfg(target_os = "linux")]
    {
        let quoted = format!("'{}' plan create --help", binary.replace('\'', "'\\''"));
        script.args(["-q", "-c", &quoted, "/dev/null"]);
    }
    let output = script
        .output()
        .expect("script is required to exercise terminal help");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("plan create --ref"));
    assert!(!help.contains("plan delete"));
}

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
    // History must be durable before publishing any rewritten refs.
    fs::create_dir_all(repo.join(".git/sherlock")).unwrap();
    fs::write(repo.join(".git/sherlock/history"), b"unavailable").unwrap();
    let unavailable = invoke(&[
        "apply",
        id,
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--yes",
        "--json",
    ]);
    assert!(!unavailable.status.success());
    assert!(git(
        &repo,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/sherlock-redacted/"
        ]
    )
    .is_empty());
    fs::remove_file(repo.join(".git/sherlock/history")).unwrap();
    let result = run(&[
        "apply",
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--yes",
        "--json",
    ]);
    assert_eq!(result["result"]["selected_value_checks_passed"], true);
    assert_eq!(result["result"]["operation_record_saved"], true);
    // Read history in a separate process after the rewrite has completed.
    let history = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .args(["history", "--json"])
        .output()
        .unwrap();
    assert!(
        history.status.success(),
        "{}",
        String::from_utf8_lossy(&history.stderr)
    );
    let history_text = String::from_utf8(history.stdout).unwrap();
    assert!(!history_text.contains(secret));
    let history: serde_json::Value = serde_json::from_str(&history_text).unwrap();
    assert_eq!(history["operations"].as_array().unwrap().len(), 1);
    assert_eq!(history["operations"][0]["outcome"], "succeeded");
    assert_eq!(history["operations"][0]["plan_id"], id);
    assert_eq!(
        history["operations"][0]["mappings"][0]["source"]["name"],
        branch
    );
    assert_eq!(
        history["operations"][0]["verification"]["selected_value_checks_passed"],
        true
    );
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
    if !exercise_apply {
        // Grow the fixture until two independently identified findings share a four-character prefix.
        // The 65,537 limit guarantees a collision for hexadecimal prefixes.
        let original = fs::read(&report).unwrap();
        let mut count = 512;
        let (first, second) = loop {
            let findings: Vec<_> = (1..=count)
                .map(|line| {
                    serde_json::json!({
                        "RuleID":"test", "File":"config.env", "Commit":commit,
                        "StartLine":line, "Secret":secret
                    })
                })
                .collect();
            fs::write(&report, serde_json::to_vec(&findings).unwrap()).unwrap();
            let scan = run(&["scan", "--scanner", "gitleaks", "--json"]);
            let mut prefixes = std::collections::BTreeMap::new();
            let collision = scan["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find_map(|finding| {
                    let id = finding["id"].as_str().unwrap();
                    prefixes
                        .insert(id[..4].to_owned(), id.to_owned())
                        .filter(|other| other != id)
                        .map(|other| (other, id.to_owned()))
                });
            if let Some(pair) = collision {
                break pair;
            }
            assert!(count < 65_537, "Expected a four-character ID collision");
            count = (count * 2).min(65_537);
        };
        let ambiguous = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .env("SHERLOCK_TEST_REPORT", &report)
            .args([
                "propose",
                "--id",
                &first[..4],
                "--decision",
                "redact",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!ambiguous.status.success());
        let error = String::from_utf8(ambiguous.stderr).unwrap();
        assert!(error.contains("ambiguous"));
        assert!(error.contains(&first[..4]));
        assert!(!error.contains(&first) && !error.contains(&second));
        assert!(!error.contains(secret));
        let scan = run(&["scan", "--scanner", "gitleaks", "--json"]);
        let findings = scan["findings"].as_array().unwrap();
        assert!(findings.iter().all(|f| f["proposal"].is_null()));
        let minimum_unique = (5..=64)
            .find(|&length| {
                findings
                    .iter()
                    .filter(|f| f["id"].as_str().unwrap().starts_with(&first[..length]))
                    .count()
                    == 1
            })
            .unwrap();
        let human = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .env("SHERLOCK_TEST_REPORT", &report)
            .args(["scan", "--scanner", "gitleaks"])
            .output()
            .unwrap();
        assert!(human.status.success());
        let human = String::from_utf8(human.stdout).unwrap();
        assert!(human
            .lines()
            .any(|line| line.starts_with(&format!("{} ·", &first[..minimum_unique]))));
        assert!(!human.contains(secret));
        fs::write(&report, original).unwrap();
    }
    let scan = run(&["scan", "--scanner", "gitleaks", "--json"]);
    let id = scan["findings"][0]["id"].as_str().unwrap();
    for invalid in [&id[..3], "not-hex"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .env("SHERLOCK_TEST_REPORT", &report)
            .args(["propose", "--id", invalid, "--decision", "redact", "--json"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert!(error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("at least four"));
        assert!(!String::from_utf8(output.stderr).unwrap().contains(secret));
    }
    let human_scan = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("PATH", &path)
        .env("SHERLOCK_TEST_REPORT", &report)
        .args(["scan", "--scanner", "gitleaks"])
        .output()
        .unwrap();
    assert!(human_scan.status.success());
    let human_scan = String::from_utf8(human_scan.stdout).unwrap();
    assert!(human_scan.contains(&id[..4]));
    assert!(!human_scan.contains(id));
    assert!(!human_scan.contains(secret));
    let human_proposal = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("PATH", &path)
        .env("SHERLOCK_TEST_REPORT", &report)
        .args(["propose", "--id", id, "--decision", "redact"])
        .output()
        .unwrap();
    assert!(human_proposal.status.success());
    let human_proposal = String::from_utf8(human_proposal.stdout).unwrap();
    assert!(human_proposal.contains(&id[..4]));
    assert!(!human_proposal.contains(id));
    assert!(!human_proposal.contains(secret));
    run(&[
        "propose",
        "--id",
        &id[..4],
        "--decision",
        "redact",
        "--json",
    ]);
    let plan = run(&["plan", "create", "--ref", &branch, "--json"]);
    let plan_id = plan["plan_id"].as_str().unwrap();
    let human = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .args(["plan", "list"])
        .output()
        .unwrap();
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains(&plan_id[..4]));
    assert!(!human.contains(plan_id));
    fn find_file(dir: &Path, name: &str) -> Option<std::path::PathBuf> {
        for entry in fs::read_dir(dir).ok()? {
            let path = entry.ok()?.path();
            if path.is_dir() {
                if let Some(found) = find_file(&path, name) {
                    return Some(found);
                }
            } else if path.file_name().and_then(|s| s.to_str()) == Some(name) {
                return Some(path);
            }
        }
        None
    }
    let original_file = find_file(&home, &format!("{plan_id}.json")).unwrap();
    let next = if &plan_id[4..5] == "a" { "b" } else { "a" };
    let collision_id = format!("{}{}{}", &plan_id[..4], next, &plan_id[5..]);
    let collision_file = original_file.with_file_name(format!("{collision_id}.json"));
    fs::write(&collision_file, b"{}").unwrap();
    let ambiguous = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .args(["plan", "show", &plan_id[..4], "--json"])
        .output()
        .unwrap();
    assert!(!ambiguous.status.success());
    let error = String::from_utf8(ambiguous.stderr).unwrap();
    assert!(error.contains("ambiguous"));
    assert!(error.contains(&plan_id[..5]));
    assert!(error.contains(&collision_id[..5]));
    assert!(!error.contains(plan_id));
    assert!(!error.contains(&collision_id));
    assert!(!error.contains(secret));
    let shown = run(&["plan", "show", &plan_id[..5], "--json"]);
    fs::remove_file(collision_file).unwrap();
    assert_eq!(shown["plan_id"], plan_id);
    assert_eq!(shown["plan"]["refs"][0]["name"], branch);

    // A different repository can have the same short prefix. Its plan must
    // not lengthen or make this repository's list/delete/apply ID ambiguous.
    use sha2::{Digest, Sha256};
    let other_repo = temp.path().join("other-repo");
    fs::create_dir_all(&other_repo).unwrap();
    git(&other_repo, &["init", "-q"]);
    let other_repo = other_repo.canonicalize().unwrap();
    let mut nonce = 0_u64;
    let (foreign_id, foreign_bytes) = loop {
        let bytes =
            serde_json::to_vec(&serde_json::json!({"repository": other_repo, "nonce": nonce}))
                .unwrap();
        let id = format!("{:x}", Sha256::digest(&bytes));
        if id.starts_with(&plan_id[..4]) && id != plan_id {
            break (id, bytes);
        }
        nonce += 1;
    };
    let foreign_file = original_file.with_file_name(format!("{foreign_id}.json"));
    fs::write(&foreign_file, foreign_bytes).unwrap();
    let human = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .args(["plan", "list"])
        .output()
        .unwrap();
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout)
        .lines()
        .any(|line| line == &plan_id[..4]));
    let apply = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .args(["apply", &plan_id[..4], "--json"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&apply.stderr).contains("ambiguous"));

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
        let deleted = run(&["plan", "delete", &plan_id[..4], "--json"]);
        assert_eq!(deleted["deleted_plan_id"], plan_id);
        assert!(foreign_file.exists());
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
