use std::{fs, path::Path, process::Command};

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
fn preview_replaces_repeated_multiline_values() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.name", "Test"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    fs::write(
        repo.join("config"),
        "before first\nsecond after\nfirst\nsecond\n",
    )
    .unwrap();
    git(repo, &["add", "config"]);
    git(repo, &["commit", "-qm", "original"]);
    let commit = git(repo, &["rev-parse", "HEAD"]);
    let preview = sherlock_git::preview_file(repo, &commit, "config", "first\nsecond").unwrap();
    assert_eq!(preview.replacements, 2);
    assert_eq!(preview.rewritten, "before [REDACTED] after\n[REDACTED]\n");
}

#[test]
fn compares_actual_file_contents_from_the_corresponding_commits() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.name", "Test"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    fs::write(repo.join("config"), "token=secret\n").unwrap();
    git(repo, &["add", "config"]);
    git(repo, &["commit", "-qm", "original"]);
    let original = git(repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("config"), "token=actual-result\n").unwrap();
    git(repo, &["commit", "-qam", "rewritten"]);
    let rewritten = git(repo, &["rev-parse", "HEAD"]);

    let comparison = sherlock_git::compare_files(repo, &original, &rewritten, "config").unwrap();
    assert_eq!(comparison.original, "token=secret\n");
    assert_eq!(comparison.rewritten, "token=actual-result\n");
}

#[test]
fn recorded_comparison_checks_mapping_paths_and_output_refs() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.name", "Test"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    fs::write(repo.join("config"), "secret\n").unwrap();
    git(repo, &["add", "config"]);
    git(repo, &["commit", "-qm", "original"]);
    let original = git(repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("config"), "[REDACTED]\n").unwrap();
    git(repo, &["commit", "-qam", "rewritten"]);
    let rewritten = git(repo, &["rev-parse", "HEAD"]);
    git(repo, &["update-ref", "refs/heads/output", &rewritten]);
    let refs = sherlock_git::snapshot_refs(repo, &["refs/heads/output".into()]).unwrap();
    let commits = [
        (original.clone(), rewritten.clone()),
        (rewritten.clone(), rewritten.clone()),
    ]
    .into_iter()
    .collect();
    let compare = |id: &str, path: &str| {
        sherlock_git::compare_recorded_files(repo, &refs, &commits, id, path)
    };
    let actual = compare(&original[..12], "config").unwrap();
    assert_eq!(actual.original, "secret\n");
    assert_eq!(actual.rewritten, "[REDACTED]\n");
    let unchanged = compare(&rewritten, "config").unwrap();
    assert_eq!(unchanged.original, unchanged.rewritten);
    assert!(compare("deadbeef", "config")
        .err()
        .unwrap()
        .contains("No correspondence"));
    assert!(compare(&original, "missing")
        .err()
        .unwrap()
        .contains("unavailable"));
    git(repo, &["update-ref", "refs/heads/output", &original]);
    assert!(compare(&original, "config")
        .err()
        .unwrap()
        .contains("changed"));
    git(repo, &["update-ref", "-d", "refs/heads/output"]);
    assert!(compare(&original, "config")
        .err()
        .unwrap()
        .contains("unavailable"));
}

#[test]
fn compares_correspondence_through_shared_ancestry_and_merge() {
    use sherlock_domain::{Finding, Review};
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("source");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    fs::write(repo.join("config"), "safe\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["branch", "unselected"]);
    fs::write(repo.join("config"), "secret\n").unwrap();
    git(&repo, &["commit", "-qam", "shared"]);
    let shared = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "-qb", "feature"]);
    fs::write(repo.join("feature"), "feature").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "feature"]);
    let feature = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "-q", "main"]);
    fs::write(repo.join("main"), "main").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "main"]);
    git(&repo, &["merge", "--no-ff", "-qm", "merge", "feature"]);
    let merge = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "-q", "unselected"]);
    fs::write(repo.join("unselected"), "unselected").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "unselected"]);
    let unselected = git(&repo, &["rev-parse", "HEAD"]);
    let finding = Finding {
        scanner: "test",
        rule: String::new(),
        file: "config".into(),
        commit: shared.clone(),
        line: "1".into(),
        secret: "secret".into(),
        evidence: vec![],
        review: Review::Unreviewed,
    };
    let refs = sherlock_git::snapshot_refs(
        &repo,
        &["refs/heads/main".into(), "refs/heads/feature".into()],
    )
    .unwrap();
    let dest = tmp.path().join("mirror.git");
    let result =
        sherlock_git::rewrite_related_with_mapping(&repo, &dest, &[finding], &refs).unwrap();
    assert_eq!(result.commits[&base], base);
    for commit in [&shared, &feature, &merge] {
        let comparison = sherlock_git::compare_recorded_files(
            &dest,
            &result.refs,
            &result.commits,
            commit,
            "config",
        )
        .unwrap();
        assert_eq!(comparison.original, "secret\n");
        assert_eq!(comparison.rewritten, "[REDACTED]\n");
    }
    let unchanged =
        sherlock_git::compare_recorded_files(&dest, &result.refs, &result.commits, &base, "config")
            .unwrap();
    assert_eq!(unchanged.original, unchanged.rewritten);
    assert!(sherlock_git::compare_recorded_files(
        &dest,
        &result.refs,
        &result.commits,
        &unselected,
        "config"
    )
    .err()
    .unwrap()
    .contains("No correspondence"));
}
