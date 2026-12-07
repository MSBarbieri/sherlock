//! End-to-end confirmation behavior with a real scanner and pseudo-terminal.
#![cfg(unix)]
use std::{fs, path::Path, process::Command};

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().into()
}

#[test]
#[ignore = "requires SHERLOCK_REAL_GITLEAKS and SHERLOCK_REAL_GIT pointing to trusted native executables"]
fn apply_terminal_confirmation_requires_an_explicit_yes() {
    let scanner = std::env::var("SHERLOCK_REAL_GITLEAKS").unwrap();
    let git_binary = std::env::var("SHERLOCK_REAL_GIT").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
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
    let invoke = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let scan = invoke(&[
        "scan",
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--json",
    ]);
    let finding = scan["findings"][0]["id"].as_str().unwrap();
    invoke(&[
        "propose",
        "--id",
        finding,
        "--decision",
        "redact",
        "--scanner-binary",
        &scanner,
        "--git-binary",
        &git_binary,
        "--json",
    ]);
    let plan = invoke(&[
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
    // Wait for the prompt before delivering one key, so confirmation cannot read
    // an answer that was buffered before the person reviewed the plan.
    let script = r#"import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[2], sys.argv[2:])
data = bytearray()
deadline = time.monotonic() + 10
sent = False
while time.monotonic() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.1)
    if ready:
        try: chunk = os.read(fd, 65536)
        except OSError: chunk = b''
        data.extend(chunk)
        if not sent and b'Apply this plan and acknowledge' in data:
            os.write(fd, bytes.fromhex(sys.argv[1])); sent = True
    done, status = os.waitpid(pid, os.WNOHANG)
    if done:
        sys.stdout.buffer.write(data)
        sys.exit(os.waitstatus_to_exitcode(status) if sent else 90)
os.kill(pid, 9)
os.waitpid(pid, 0)
sys.stdout.buffer.write(data)
sys.exit(91)
"#;
    for (input, expected) in [("0a", false), ("03", false), ("79", true)] {
        let out = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(input)
            .arg(env!("CARGO_BIN_EXE_sherlock-cli"))
            .args([
                "apply",
                id,
                "--scanner-binary",
                &scanner,
                "--git-binary",
                &git_binary,
            ])
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(90), "prompt was not displayed");
        assert_ne!(
            out.status.code(),
            Some(91),
            "prompt did not accept key {input}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(
            out.status.success(),
            expected,
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
        let refs = git(
            &repo,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/heads/sherlock-redacted/",
            ],
        );
        assert_eq!(!refs.is_empty(), expected);
    }
}
