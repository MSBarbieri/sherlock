#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn finding_ids_do_not_disclose_detected_values() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&bin).unwrap();
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\ncp \"$SHERLOCK_TEST_REPORT\" \"$output\"\n").unwrap();
    fs::set_permissions(scanner, fs::Permissions::from_mode(0o700)).unwrap();
    let report = temp.path().join("report.json");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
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
    let secret = "abcd";
    let mut count = 2048;
    let (index, id) = loop {
        let findings: Vec<_> = (1..=count).map(|line| serde_json::json!({
            "RuleID":"test", "File":"config.env", "Commit":"1234567890", "StartLine":line, "Secret":secret
        })).collect();
        fs::write(&report, serde_json::to_vec(&findings).unwrap()).unwrap();
        let output = invoke(&["scan", "--scanner", "gitleaks", "--explicit", "--json"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let scan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if let Some(pair) = scan["findings"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .find_map(|(index, finding)| {
                let id = finding["id"].as_str().unwrap();
                id.contains(secret).then(|| (index, id.to_owned()))
            })
        {
            break pair;
        }
        assert!(
            count < 65_536,
            "fixture did not produce a matching identifier"
        );
        count = (count * 2).min(65_536);
    };
    let output = invoke(&["scan", "--scanner", "gitleaks", "--json"]);
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(json["findings"][index]["id"].is_null());
    assert!(!String::from_utf8(output.stdout).unwrap().contains(secret));
    let human = invoke(&["scan", "--scanner", "gitleaks"]);
    assert!(human.status.success());
    assert!(!String::from_utf8(human.stdout).unwrap().contains(secret));
    let output = invoke(&["propose", "--id", &id, "--decision", "redact", "--json"]);
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(json["id"].is_null());
    assert!(!String::from_utf8(output.stdout).unwrap().contains(secret));
}

#[test]
fn plan_creation_refuses_metadata_containing_a_detected_value() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&bin).unwrap();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    fs::write(repo.join("file"), "fixture").unwrap();
    git(&["add", "file"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-qm",
        "fixture",
    ]);
    let commit = git(&["rev-parse", "HEAD"]);
    let branch = git(&["symbolic-ref", "HEAD"]);
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\ncp \"$SHERLOCK_TEST_REPORT\" \"$output\"\n").unwrap();
    fs::set_permissions(scanner, fs::Permissions::from_mode(0o700)).unwrap();
    let report = temp.path().join("report.json");
    fs::write(&report, serde_json::json!([{"RuleID":"rule", "File":"file", "Commit":commit, "StartLine":1, "Secret":"gitleaks"}]).to_string()).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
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
    let scan = invoke(&["scan", "--scanner", "gitleaks", "--json"]);
    assert!(scan.status.success());
    assert!(!String::from_utf8_lossy(&scan.stdout).contains("gitleaks"));
    let scan: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let id = scan["findings"][0]["id"].as_str().unwrap();
    assert!(
        invoke(&["propose", "--id", id, "--decision", "redact", "--json"])
            .status
            .success()
    );
    let plan = invoke(&["plan", "create", "--ref", &branch, "--json"]);
    assert!(!plan.status.success());
    assert!(!String::from_utf8_lossy(&plan.stderr).contains("gitleaks"));
    assert!(
        String::from_utf8_lossy(&plan.stderr).contains("metadata"),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    for secret in ["Gitleaks", "Not reviewed"] {
        fs::write(&report, serde_json::json!([{"RuleID":"rule", "File":"file", "Commit":commit, "StartLine":1, "Secret":secret}]).to_string()).unwrap();
        for args in [
            &["scan", "--scanner", "gitleaks", "--json"][..],
            &["scan", "--scanner", "gitleaks"][..],
        ] {
            let output = invoke(args);
            assert!(output.status.success());
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        }
    }
}
