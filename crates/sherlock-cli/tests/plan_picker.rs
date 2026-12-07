#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};

#[test]
fn plan_picker_requires_terminal_and_cancels_without_saving() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let bin = tmp.path().join("bin");
    for p in [&repo, &home, &bin] {
        fs::create_dir_all(p).unwrap();
    }
    let git = |args: &[&str]| {
        assert!(Command::new("git")
            .current_dir(&repo)
            .args(args)
            .status()
            .unwrap()
            .success())
    };
    git(&["init", "-q"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "--allow-empty",
        "-qm",
        "fixture",
    ]);
    git(&["branch", "another"]);
    git(&["branch", "gitbutler/workspace"]);
    git(&["branch", "gitbutler/integration"]);
    git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "--allow-empty",
        "-qm",
        "second fixture",
    ]);
    let scanner = bin.join("gitleaks");
    fs::write(&scanner, "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do if [ \"$1\" = --report-path ]; then shift; printf '%s' '[{\"RuleID\":\"test\",\"File\":\"test.txt\",\"Commit\":\"1234567890\",\"StartLine\":1,\"Secret\":\"synthetic-test-secret\"}]' > \"$1\"; fi; shift; done\n").unwrap();
    fs::set_permissions(&scanner, fs::Permissions::from_mode(0o700)).unwrap();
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
            .args(args)
            .output()
            .unwrap()
    };
    let scan = invoke(&["scan", "--scanner", "gitleaks", "--json"]);
    assert!(scan.status.success());
    let scan: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let id = scan["findings"][0]["id"].as_str().unwrap();
    assert!(invoke(&["propose", id, "--decision", "redact", "--json"])
        .status
        .success());
    for branch in [
        "refs/heads/gitbutler/workspace",
        "refs/heads/gitbutler/integration",
    ] {
        let refused = invoke(&["plan", "create", "--ref", branch, "--json"]);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("GitButler"));
    }
    let nonterminal = invoke(&["plan", "create", "--json"]);
    assert!(!nonterminal.status.success());
    assert!(String::from_utf8_lossy(&nonterminal.stderr).contains("--ref"));
    let script = r#"import os, pty, select, subprocess, sys, time
pid, fd = pty.fork()
if pid == 0: os.execv(sys.argv[2], sys.argv[2:])
out = bytearray(); sent = False; deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    ready, _, _ = select.select([fd], [], [], .1)
    if ready:
        try: out.extend(os.read(fd, 65536))
        except OSError: pass
        if not sent and b'Select local branches' in out:
            if sys.argv[1] == 'change':
                branch = subprocess.check_output(['git', 'symbolic-ref', 'HEAD']).decode().strip()
                subprocess.check_call(['git', 'update-ref', branch, 'refs/heads/another'])
            keys = b'\x03' if sys.argv[1] == 'cancel' else (b'\r\x03' if sys.argv[1] == 'workspace' else b'\r')
            os.write(fd, keys); sent = True
    done, status = os.waitpid(pid, os.WNOHANG)
    if done:
        sys.stdout.buffer.write(out); sys.exit(os.waitstatus_to_exitcode(status))
os.kill(pid, 9); os.waitpid(pid, 0); sys.exit(91)
"#;
    let run_picker = |mode| {
        Command::new("python3")
            .args([
                "-c",
                script,
                mode,
                env!("CARGO_BIN_EXE_sherlock-cli"),
                "plan",
                "create",
            ])
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("PATH", &path)
            .output()
            .unwrap()
    };
    let output = run_picker("cancel");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!output.status.success());
    assert_ne!(output.status.code(), Some(91), "{text}");
    assert!(text.contains("Select local branches"), "{text}");
    assert!(text.contains("another"), "{text}");
    assert!(!text.contains("gitbutler/workspace"), "{text}");
    assert!(!text.contains("gitbutler/integration"), "{text}");
    let plans = invoke(&["plan", "list", "--json"]);
    assert!(plans.status.success());
    let result: serde_json::Value = serde_json::from_slice(&plans.stdout).unwrap();
    assert_eq!(result["plans"].as_array().unwrap().len(), 0);
    let branch = Command::new("git")
        .current_dir(&repo)
        .args(["symbolic-ref", "HEAD"])
        .output()
        .unwrap();
    let branch = String::from_utf8(branch.stdout).unwrap();
    git(&["symbolic-ref", "HEAD", "refs/heads/gitbutler/workspace"]);
    let workspace = run_picker("workspace");
    assert!(
        !workspace.status.success(),
        "{}",
        String::from_utf8_lossy(&workspace.stdout)
    );
    assert_ne!(workspace.status.code(), Some(91));
    git(&["symbolic-ref", "HEAD", branch.trim()]);
    let original = Command::new("git")
        .current_dir(&repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let original = String::from_utf8(original.stdout).unwrap();
    let changed = run_picker("change");
    assert!(!changed.status.success());
    assert_ne!(changed.status.code(), Some(91));
    let plans = invoke(&["plan", "list", "--json"]);
    let result: serde_json::Value = serde_json::from_slice(&plans.stdout).unwrap();
    assert_eq!(result["plans"].as_array().unwrap().len(), 0);
    git(&["update-ref", "HEAD", original.trim()]);
    let output = run_picker("select");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let plans = invoke(&["plan", "list", "--json"]);
    let result: serde_json::Value = serde_json::from_slice(&plans.stdout).unwrap();
    assert_eq!(result["plans"].as_array().unwrap().len(), 1);
    let named = invoke(&["plan", "create", "another", "--json"]);
    assert!(
        named.status.success(),
        "{}",
        String::from_utf8_lossy(&named.stderr)
    );
    let plans = invoke(&["plan", "list", "--json"]);
    let result: serde_json::Value = serde_json::from_slice(&plans.stdout).unwrap();
    assert_eq!(result["plans"].as_array().unwrap().len(), 2);
    git(&["branch", "origin/collision"]);
    let head = Command::new("git")
        .current_dir(&repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let head = String::from_utf8(head.stdout).unwrap();
    git(&["update-ref", "refs/remotes/origin/collision", head.trim()]);
    let ambiguous = invoke(&["plan", "create", "origin/collision", "--json"]);
    assert!(!ambiguous.status.success());
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("ambiguous"));
    let duplicate = invoke(&[
        "plan",
        "create",
        "another",
        "--ref",
        "refs/heads/another",
        "--json",
    ]);
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("more than once"));
    let plans = invoke(&["plan", "list", "--json"]);
    let result: serde_json::Value = serde_json::from_slice(&plans.stdout).unwrap();
    assert_eq!(result["plans"].as_array().unwrap().len(), 2);
}
