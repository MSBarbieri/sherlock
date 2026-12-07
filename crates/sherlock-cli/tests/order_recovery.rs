use std::process::Command;

#[test]
fn resetting_plan_order_requires_explicit_acknowledgement() {
    let temp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sherlock-cli"))
            .env("HOME", temp.path())
            .env("XDG_DATA_HOME", temp.path().join("data"))
            .args(args)
            .output()
            .unwrap()
    };
    let help = run(&["plan", "reset-order", "--help"]);
    assert!(String::from_utf8_lossy(&help.stdout).contains("every repository"));
    let refused = run(&["plan", "reset-order"]);
    assert!(!refused.status.success());
    let result = run(&["plan", "reset-order", "--acknowledge-order-loss", "--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["ordering"], "unknown");
    assert_eq!(value["scope"], "all_repositories");
}
