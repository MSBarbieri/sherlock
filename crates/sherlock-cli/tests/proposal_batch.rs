#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn batch_proposals_are_atomic_and_legacy_id_remains_supported() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    for dir in [&repo, &home, &bin] {
        fs::create_dir_all(dir).unwrap();
    }
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\ncp \"$SHERLOCK_TEST_REPORT\" \"$output\"\n").unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o700)).unwrap();
    let report = temp.path().join("report.json");
    let secret = "synthetic-batch-secret";
    fs::write(&report, serde_json::json!((1..=2).map(|line| serde_json::json!({"RuleID":"test", "File":"config\u{001b}[31m.env", "Commit":"1234567890", "StartLine":line, "Secret":secret})).collect::<Vec<_>>()).to_string()).unwrap();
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
    let scan = || {
        let output = invoke(&["scan", "--scanner", "gitleaks", "--json"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let initial = scan();
    let human_scan = invoke(&["scan", "--scanner", "gitleaks"]);
    assert!(human_scan.status.success());
    assert!(
        !String::from_utf8_lossy(&human_scan.stdout).contains("config\x1b[31m.env"),
        "human scan must escape control characters in finding metadata"
    );
    let ids: Vec<_> = initial["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_owned())
        .collect();
    // A terminal cancellation never persists the selection. A completed flow
    // saves it only after Finish, then the explicit batch can update both.
    let script = r#"import os, pty, select, subprocess, sys, time
pid, fd = pty.fork()
if pid == 0: os.execv(sys.argv[2], sys.argv[2:])
data = bytearray(); stage = 0; deadline = time.monotonic() + 8
while time.monotonic() < deadline:
    ready, _, _ = select.select([fd], [], [], .1)
    if ready:
        try: chunk = os.read(fd, 65536)
        except OSError: chunk = b''
        data.extend(chunk)
        if stage == 0 and b'Choose an action' in data:
            os.write(fd, b'\r'); stage = 1
        elif stage == 1 and b'Select findings for a decision' in data:
            os.write(fd, b'\x03' if sys.argv[1] == 'cancel' else (b'/zzzz \x03' if sys.argv[1] == 'filter' else b' \r')); stage = 2
        elif stage == 2 and sys.argv[1] != 'cancel' and b'Decision for selected findings' in data:
            os.write(fd, b'\r'); stage = 3
        elif stage == 3 and data.count(b'Choose an action') >= 2:
            if sys.argv[1] == 'repeat':
                os.write(fd, b'\r'); stage = 4; continue
            if sys.argv[1] == 'changed':
                open(os.environ['SHERLOCK_TEST_REPORT'], 'w').write('[]')
            if sys.argv[1] == 'conflict':
                result = subprocess.run([sys.argv[2], 'propose', '--id', os.environ['TEST_FINDING_ID'], '--decision', 'accepted-risk', '--json'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if result.returncode: os.kill(pid, 9); sys.exit(92)
            os.write(fd, b'\x1b[B\r'); stage = 7
        elif stage == 4 and data.count(b'Select findings for a decision') >= 2:
            os.write(fd, b' \r'); stage = 5
        elif stage == 5 and data.count(b'Decision for selected findings') >= 2:
            os.write(fd, b'\x1b[B\r'); stage = 6
        elif stage == 6 and data.count(b'Choose an action') >= 3:
            os.write(fd, b'\x1b[B\r'); stage = 7
    done, status = os.waitpid(pid, os.WNOHANG)
    if done:
        sys.stdout.buffer.write(data); sys.exit(os.waitstatus_to_exitcode(status))
os.kill(pid, 9); os.waitpid(pid, 0); sys.exit(91)
"#;
    for (mode, success) in [
        ("cancel", false),
        ("changed", false),
        ("conflict", false),
        ("repeat", true),
        ("finish", true),
    ] {
        let output = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(mode)
            .arg(env!("CARGO_BIN_EXE_sherlock-cli"))
            .arg("propose")
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .env("SHERLOCK_TEST_REPORT", &report)
            .env("TEST_FINDING_ID", &ids[1])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&output.stdout).contains("panicked at"));
        assert_ne!(
            output.status.code(),
            Some(91),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("config\x1b[31m.env"),
            "unsafe terminal control in finding location"
        );
        if mode == "changed" {
            fs::write(&report, serde_json::json!((1..=2).map(|line| serde_json::json!({"RuleID":"test", "File":"config\u{001b}[31m.env", "Commit":"1234567890", "StartLine":line, "Secret":secret})).collect::<Vec<_>>()).to_string()).unwrap();
        }
        let after = scan();
        let proposals = after["findings"].as_array().unwrap();
        if mode == "repeat" {
            assert_eq!(
                proposals
                    .iter()
                    .filter(|f| f["proposal"] == "False positive")
                    .count(),
                1
            );
            assert!(invoke(&[
                "propose",
                &ids[0],
                &ids[1],
                "--decision",
                "unreviewed",
                "--json"
            ])
            .status
            .success());
        } else if success {
            assert_eq!(
                proposals
                    .iter()
                    .filter(|f| f["proposal"] == "Redact")
                    .count(),
                1
            );
        } else if mode == "conflict" {
            assert_eq!(
                proposals
                    .iter()
                    .filter(|f| f["proposal"] == "Accepted risk")
                    .count(),
                1
            );
            assert_eq!(
                proposals
                    .iter()
                    .filter(|f| f["proposal"] == "Redact")
                    .count(),
                0
            );
            assert!(
                invoke(&["propose", &ids[1], "--decision", "unreviewed", "--json"])
                    .status
                    .success()
            );
        } else {
            assert!(proposals.iter().all(|f| f["proposal"].is_null()));
        }
    }
    // Clear the interactive selection before checking atomic failure.
    assert!(invoke(&[
        "propose",
        &ids[0],
        &ids[1],
        "--decision",
        "unreviewed",
        "--json"
    ])
    .status
    .success());
    for args in [
        &["propose", "--json"][..],
        &["propose", &ids[0], "--json"][..],
        &["propose", "--decision", "redact", "--json"][..],
    ] {
        assert!(!invoke(args).status.success());
    }
    let invalid = invoke(&[
        "propose",
        &ids[0],
        "ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000",
        "--decision",
        "redact",
        "--json",
    ]);
    assert!(!invalid.status.success());
    assert!(scan()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["proposal"].is_null()));
    let output = invoke(&[
        "propose",
        &ids[0],
        &ids[1],
        "--decision",
        "redact",
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
    assert!(scan()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["proposal"] == "Redact"));
    let output = invoke(&[
        "propose",
        "--id",
        &ids[0],
        "--decision",
        "false-positive",
        "--json",
    ]);
    assert!(output.status.success());
    let findings = scan();
    assert_eq!(findings["findings"][0]["proposal"], "False positive");
    assert_eq!(findings["findings"][1]["proposal"], "Redact");
    let before = scan();
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\ncp \"$SHERLOCK_TEST_REPORT\" \"$output\"\nprintf '[]' > \"$SHERLOCK_TEST_REPORT\"\n").unwrap();
    let stale = invoke(&[
        "propose",
        &ids[0],
        &ids[1],
        "--decision",
        "accepted-risk",
        "--json",
    ]);
    assert!(!stale.status.success(), "stale batch was accepted");
    fs::write(&report, serde_json::json!((1..=2).map(|line| serde_json::json!({"RuleID":"test", "File":"config\u{001b}[31m.env", "Commit":"1234567890", "StartLine":line, "Secret":secret})).collect::<Vec<_>>()).to_string()).unwrap();
    let after = scan();
    assert_eq!(
        before["findings"], after["findings"],
        "stale batch changed proposals"
    );
    // A later scan can discover a value that occurs inside an already selected
    // ID. The success output must mask against both scans' findings.
    let new_secret = &ids[0][..8];
    let next_report = temp.path().join("next-report.json");
    fs::write(&report, serde_json::json!((1..=2).map(|line| serde_json::json!({"RuleID":"test", "File":"config\u{001b}[31m.env", "Commit":"1234567890", "StartLine":line, "Secret":secret})).collect::<Vec<_>>()).to_string()).unwrap();
    fs::write(&next_report, serde_json::json!([
        {"RuleID":"test", "File":"config\u{001b}[31m.env", "Commit":"1234567890", "StartLine":1, "Secret":secret},
        {"RuleID":"test", "File":"config\u{001b}[31m.env", "Commit":"1234567890", "StartLine":2, "Secret":secret},
        {"RuleID":"new", "File":"other", "Commit":"1234567890", "StartLine":3, "Secret":new_secret}
    ]).to_string()).unwrap();
    fs::write(&scanner, format!("#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\ncp \"$SHERLOCK_TEST_REPORT\" \"$output\"\ncp '{}' \"$SHERLOCK_TEST_REPORT\"\n", next_report.display())).unwrap();
    let result = invoke(&["propose", &ids[0], "--decision", "redact", "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&result.stdout).contains(new_secret),
        "a value discovered during recheck appeared in output"
    );
}

#[test]
fn valid_and_ambiguous_id_batch_saves_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    for dir in [&repo, &home, &bin] {
        fs::create_dir_all(dir).unwrap();
    }
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; output=\"$1\"; fi; shift; done\ncp \"$SHERLOCK_TEST_REPORT\" \"$output\"\n").unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o700)).unwrap();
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
    let mut count = 512;
    let (valid, ambiguous) = loop {
        let records: Vec<_> = (1..=count).map(|line| serde_json::json!({"RuleID":"test", "File":"config.env", "Commit":"1234567890", "StartLine":line, "Secret":"synthetic-batch-secret"})).collect();
        fs::write(&report, serde_json::to_vec(&records).unwrap()).unwrap();
        let scan = invoke(&["scan", "--scanner", "gitleaks", "--json"]);
        assert!(scan.status.success());
        let scan: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
        let findings = scan["findings"].as_array().unwrap();
        let mut prefixes = std::collections::HashMap::new();
        let collision = findings.iter().find_map(|f| {
            let id = f["id"].as_str().unwrap();
            prefixes
                .insert(id[..4].to_string(), id.to_string())
                .filter(|previous| previous != id)
                .map(|_| id[..4].to_string())
        });
        if let Some(prefix) = collision {
            let valid = findings
                .iter()
                .map(|f| f["id"].as_str().unwrap())
                .find(|id| !id.starts_with(&prefix))
                .unwrap()
                .to_owned();
            break (valid, prefix);
        }
        assert!(count < 65_537);
        count = (count * 2).min(65_537);
    };
    let rejected = invoke(&[
        "propose",
        &valid,
        &ambiguous,
        "--decision",
        "redact",
        "--json",
    ]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("ambiguous"));
    let scan = invoke(&["scan", "--scanner", "gitleaks", "--json"]);
    let scan: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert!(scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["proposal"].is_null()));
}
