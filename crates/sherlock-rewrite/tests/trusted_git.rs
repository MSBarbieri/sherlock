#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn run(git: &Path, repo: &Path, args: &[&str]) -> String {
    let result = Command::new(git)
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success());
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

#[test]
fn rewrite_uses_explicit_git_and_ignores_inherited_path() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let repo = root.join("repo");
    let fake_bin = root.join("fake-bin");
    let home = root.join("home");
    for path in [&repo, &fake_bin, &home] {
        fs::create_dir(path).unwrap();
    }
    let git = if Path::new("/opt/homebrew/bin/git").exists() {
        Path::new("/opt/homebrew/bin/git")
    } else {
        Path::new("/usr/bin/git")
    };
    run(git, &repo, &["init", "-q"]);
    fs::write(repo.join("fixture"), "synthetic-secret\n").unwrap();
    run(git, &repo, &["add", "fixture"]);
    run(
        git,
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
    let tip = run(git, &repo, &["rev-parse", "HEAD"]);
    let fake = fake_bin.join("git");
    fs::write(&fake, "#!/bin/sh\nexit 97\n").unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    std::env::set_var("PATH", &fake_bin);
    std::env::set_var("GIT_CONFIG_COUNT", "not-a-number");
    let context = sherlock_rewrite::GitContext::new(git, &home).unwrap();
    let result = sherlock_rewrite::redact_many_with_mapping_using(
        &repo,
        &[tip],
        &[b"synthetic-secret"],
        b"[REDACTED]",
        &context,
    )
    .unwrap();
    std::env::remove_var("GIT_CONFIG_COUNT");
    assert_eq!(
        run(
            git,
            &repo,
            &["show", &format!("{}:fixture", result.tips[0])]
        ),
        "[REDACTED]"
    );
}
