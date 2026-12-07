//! Process-level compatibility checks for the CLI argument contract.
use std::process::{Command, Output};

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .args(args)
        .output()
        .expect("start CLI")
}

#[test]
fn command_help_is_available_for_every_existing_entry_point() {
    let cases: &[(&[&str], &[&str])] = &[
        (
            &["--help"],
            &["scan", "propose", "plan", "apply", "history", "skill"],
        ),
        (
            &["scan", "--help"],
            &[
                "--repo",
                "--scanner",
                "--scanner-binary",
                "--git-binary",
                "--trufflehog-binary",
                "--json",
                "--explicit",
            ],
        ),
        (
            &["propose", "--help"],
            &["--id", "--decision", "--repo", "--json"],
        ),
        (&["plan", "--help"], &["create", "show", "list", "delete"]),
        (
            &["plan", "create", "--help"],
            &[
                "--ref",
                "--repo",
                "--scanner-binary",
                "--git-binary",
                "--trufflehog-binary",
                "--json",
            ],
        ),
        (&["plan", "show", "--help"], &["PLAN_ID", "--json"]),
        (&["plan", "list", "--help"], &["--repo", "--json"]),
        (
            &["plan", "delete", "--help"],
            &["PLAN_ID", "--repo", "--json"],
        ),
        (
            &["history", "--help"],
            &["OPERATION_ID", "--repo", "--json"],
        ),
        (
            &["apply", "--help"],
            &[
                "PLAN_ID",
                "--repo",
                "--scanner-binary",
                "--git-binary",
                "--trufflehog-binary",
                "--yes",
                "--acknowledge-conflicts",
                "--json",
            ],
        ),
        (&["skill", "--help"], &["reference", "install"]),
        (
            &["skill", "reference", "--help"],
            &["investigation", "planning", "execution"],
        ),
        (&["skill", "install", "--help"], &["--project", "--global"]),
    ];
    for (args, expected) in cases {
        let out = invoke(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let help = String::from_utf8(out.stdout).unwrap();
        for token in *expected {
            assert!(help.contains(token), "{args:?} missing {token}: {help}");
        }
    }
}

#[test]
fn command_help_includes_an_example() {
    for args in [
        vec!["scan", "--help"],
        vec!["propose", "--help"],
        vec!["plan", "--help"],
        vec!["plan", "create", "--help"],
        vec!["plan", "show", "--help"],
        vec!["plan", "list", "--help"],
        vec!["plan", "delete", "--help"],
        vec!["apply", "--help"],
        vec!["history", "--help"],
        vec!["skill", "--help"],
        vec!["skill", "reference", "--help"],
        vec!["skill", "install", "--help"],
    ] {
        let out = invoke(&args);
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("Example:"),
            "{args:?}"
        );
    }
}

#[test]
fn apply_example_includes_required_trusted_binary_paths() {
    let output = invoke(&["apply", "--help"]);
    let help = String::from_utf8(output.stdout).unwrap();
    let example = help.lines().find(|line| line.contains("Example:")).unwrap();
    assert!(example.contains("--scanner-binary"));
    assert!(example.contains("--git-binary"));
}

#[test]
fn no_arguments_show_usage_and_bare_skill_keeps_its_instructions() {
    let out = invoke(&[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage:"));
    let skill = invoke(&["skill"]);
    let reference = invoke(&["skill", "reference", "investigation"]);
    assert!(skill.status.success());
    assert!(reference.status.success());
    assert!(!skill.stdout.is_empty());
    assert!(!reference.stdout.is_empty());
    assert_ne!(skill.stdout, reference.stdout);
}

#[test]
fn invalid_arguments_have_secret_safe_versioned_json_errors() {
    let marker = "sentinel-sensitive-argument-do-not-echo";
    let cases: Vec<Vec<&str>> = vec![
        vec!["scan", "--scanner", marker, "--json"],
        vec!["scan", marker, "--json"],
        vec![
            "propose",
            "--id",
            marker,
            "--decision",
            "not-a-decision",
            "--json",
        ],
        vec!["plan", "create", "--ref", marker, "--bogus", "--json"],
        vec!["plan", "show", marker, "--json"],
        vec!["plan", "list", marker, "--json"],
        vec!["plan", "delete", marker, "--json", "--bogus"],
        vec!["history", marker, "--json", "--bogus"],
        vec!["apply", marker, "--json", "--bogus"],
    ];
    for args in &cases {
        let out = invoke(args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains(marker), "{args:?} exposed input: {stderr}");
        let error: serde_json::Value = serde_json::from_str(stderr.trim()).expect("JSON error");
        assert_eq!(error["schema_version"], 1, "{args:?}");
        assert!(error["error"]["message"].is_string(), "{args:?}: {stderr}");
        if args[0] == "apply" {
            assert_eq!(error["type"], "error");
        }
    }
}

#[test]
fn scanner_and_git_paths_must_be_provided_together() {
    for command in ["scan", "propose"] {
        let mut args = vec![command];
        if command == "propose" {
            args.extend(["--id", "abcd", "--decision", "redact"]);
        }
        args.extend(["--scanner-binary", "/unavailable/scanner", "--json"]);
        let out = invoke(&args);
        assert!(!out.status.success());
        let error: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
        let message = error["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("--scanner-binary") && message.contains("--git-binary"),
            "{message}"
        );
    }
}

#[test]
fn both_top_level_help_forms_explain_masking_and_scanner_binary_selection() {
    for flag in ["--help", "-h"] {
        let out = invoke(&[flag]);
        assert!(out.status.success());
        let help = String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        for disclosure in [
            "masked by default",
            "--explicit",
            "metadata can be sensitive",
            "not persisted by scan",
            "custom rules",
            "ignore files",
            "both scanners, --scanner-binary selects gitleaks",
            "--trufflehog-binary selects trufflehog",
            "one scanner, --scanner-binary selects that scanner",
            "explicitly approved pinned plan",
        ] {
            assert!(
                help.contains(disclosure),
                "{flag} missing {disclosure:?}: {help}"
            );
        }
    }
}

#[test]
fn parser_errors_explain_invalid_scanners_and_missing_repo_values_safely() {
    let marker = "sentinel-sensitive-argument-do-not-echo";
    let cases = [
        (
            vec!["scan", "--scanner", marker, "--json"],
            vec!["--scanner", "gitleaks", "trufflehog", "both"],
        ),
        (vec!["scan", "--json", "--repo"], vec!["--repo"]),
    ];
    for (args, expected) in cases {
        let out = invoke(&args);
        assert!(!out.status.success());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains(marker), "argument leaked: {stderr}");
        let error: serde_json::Value = serde_json::from_str(stderr.trim()).expect("JSON error");
        assert_eq!(error["schema_version"], 1);
        let message = error["error"]["message"]
            .as_str()
            .expect("error message")
            .to_lowercase();
        for text in expected {
            assert!(
                message.contains(text),
                "{args:?} missing {text:?}: {message}"
            );
        }
    }
}

#[test]
fn repeated_boolean_flags_keep_their_original_idempotent_behavior() {
    let repo = tempfile::tempdir().unwrap();
    let init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo.path())
        .status()
        .unwrap();
    assert!(init.success());
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(repo.path())
        .args(["history", "--json", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let history: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(history["schema_version"], 1);
    assert_eq!(history["operations"].as_array().unwrap().len(), 0);

    // Missing/invalid scanner input must be the failure, not duplicate boolean flags.
    let output = invoke(&[
        "scan",
        "--explicit",
        "--explicit",
        "--json",
        "--json",
        "--scanner",
        "not-a-scanner",
    ]);
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let message = error["error"]["message"].as_str().unwrap();
    assert!(message.contains("--scanner"), "{message}");
}

#[test]
fn repeated_repo_uses_last_value_on_commands_that_previously_allowed_it() {
    let repo = tempfile::tempdir().unwrap();
    let init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo.path())
        .status()
        .unwrap();
    assert!(init.success());
    let repo = repo.path().to_str().unwrap();
    let output = invoke(&[
        "history",
        "--repo",
        "/path/that/does/not/exist",
        "--repo",
        repo,
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let history: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(history["operations"].as_array().unwrap().len(), 0);
}

#[test]
fn duplicate_scanner_binary_is_rejected() {
    let output = invoke(&[
        "scan",
        "--scanner-binary",
        "/missing/one",
        "--scanner-binary",
        "/missing/two",
        "--git-binary",
        "/missing/git",
        "--json",
    ]);
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let message = error["error"]["message"].as_str().unwrap().to_lowercase();
    assert!(
        message.contains("duplicate")
            || message.contains("repeated")
            || message.contains("more than once"),
        "{message}"
    );
}

#[test]
fn missing_required_ref_and_decision_have_actionable_json_errors() {
    let cases = [
        (vec!["plan", "create", "--json"], "--ref"),
        (vec!["propose", "--id", "abcd", "--json"], "--decision"),
    ];
    for (args, expected) in cases {
        let out = invoke(&args);
        assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
        let error: serde_json::Value = serde_json::from_slice(&out.stderr).expect("JSON error");
        assert_eq!(error["schema_version"], 1);
        let message = error["error"]["message"].as_str().expect("error message");
        assert!(
            message.contains(expected),
            "{args:?} missing {expected}: {message}"
        );
    }
}
