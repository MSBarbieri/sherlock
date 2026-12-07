#![cfg(unix)]
use std::{fs, process::Command};

#[test]
fn empty_history_is_readable_and_versioned_after_restart() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    for _ in 0..2 {
        let result = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .args(["history", "--json"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let data: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(data["schema_version"], 1);
        assert_eq!(data["operations"], serde_json::json!([]));
    }
}

#[test]
fn apply_without_id_reports_missing_latest_plan() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    let result = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .env("HOME", temp.path())
        .env("XDG_DATA_HOME", temp.path().join("data"))
        .arg("apply")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("No saved plans"));
}

#[test]
fn history_disambiguates_ids_and_keeps_json_identifiers_full() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    let dir = repo.join(".git/sherlock/history");
    fs::create_dir_all(&dir).unwrap();
    let ids = [
        format!("abcda0{}", "0".repeat(58)),
        format!("abcda1{}", "0".repeat(58)),
        format!("abcdb{}", "1".repeat(59)),
    ];
    for (index, id) in ids.iter().enumerate() {
        let record = serde_json::json!({"schema_version":1,"id":id,"type":"apply","outcome":"failed","started_ns":format!("{}", index + 1),"progress":{"stage":"rewriting"}});
        fs::write(
            dir.join(format!("{id}.json")),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
    }
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap()
    };
    let list = run(&["history"]);
    let text = String::from_utf8(list.stdout).unwrap();
    assert!(text.contains("abcda0 ·") && text.contains("abcda1 ·") && text.contains("abcdb ·"));
    assert!(text.contains("rewriting"));
    let ambiguous = run(&["history", "abcd"]);
    assert!(!ambiguous.status.success());
    let error = String::from_utf8_lossy(&ambiguous.stderr);
    assert!(error.contains("Ambiguous"));
    assert!(error.contains("abcda0") && error.contains("abcda1") && error.contains("abcdb"));
    assert!(ids.iter().all(|id| !error.contains(id)));
    let details = run(&["history", "abcda0", "--json"]);
    let json: serde_json::Value = serde_json::from_slice(&details.stdout).unwrap();
    assert_eq!(json["operations"][0]["id"], ids[0]);
}

#[test]
fn unfinished_operation_stays_incomplete_after_restart() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    let dir = repo.join(".git/sherlock/history");
    fs::create_dir_all(&dir).unwrap();
    let id = "c".repeat(64);
    let operation = serde_json::json!({"schema_version":1,"id":id,"type":"apply","outcome":"incomplete","started_ns":"42","progress":{"stage":"rewriting"},"mappings":[]});
    fs::write(
        dir.join(format!("{id}.json")),
        serde_json::to_vec(&operation).unwrap(),
    )
    .unwrap();
    for _ in 0..2 {
        let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .args(["history", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["operations"][0]["outcome"], "incomplete");
        assert_eq!(json["operations"][0]["progress"]["stage"], "rewriting");
    }
}

#[test]
fn history_orders_recorded_operations_by_sequence_not_wall_clock() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    let dir = repo.join(".git/sherlock/history");
    fs::create_dir_all(&dir).unwrap();
    for (id, sequence, timestamp) in [("a".repeat(64), 1, "999"), ("b".repeat(64), 2, "1")] {
        let operation = serde_json::json!({"schema_version":1,"id":id,"type":"apply","outcome":"failed","sequence":sequence,"started_ns":timestamp,"progress":"starting"});
        fs::write(
            dir.join(format!("{id}.json")),
            serde_json::to_vec(&operation).unwrap(),
        )
        .unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .args(["history", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["operations"][0]["sequence"], 2);
    assert_eq!(json["operations"][1]["sequence"], 1);
}

#[test]
fn history_rejects_duplicate_operation_sequences() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    let dir = repo.join(".git/sherlock/history");
    fs::create_dir_all(&dir).unwrap();
    for id in ["a".repeat(64), "b".repeat(64)] {
        let operation = serde_json::json!({"schema_version":1,"id":id,"type":"apply","outcome":"failed","sequence":1,"started_ns":"2","progress":"starting"});
        fs::write(
            dir.join(format!("{id}.json")),
            serde_json::to_vec(&operation).unwrap(),
        )
        .unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
        .current_dir(&repo)
        .args(["history", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("sequence"));
}
