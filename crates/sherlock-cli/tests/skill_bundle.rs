use std::process::Command;

#[test]
fn reference_command_prints_bundled_document_and_rejects_unknown_names() {
    let cli = env!("CARGO_BIN_EXE_sherlock-cli");
    for (name, expected) in [
        (
            "investigation",
            include_str!("../../../assets/skills/sherlock/references/investigation.md"),
        ),
        (
            "planning",
            include_str!("../../../assets/skills/sherlock/references/planning.md"),
        ),
        (
            "execution",
            include_str!("../../../assets/skills/sherlock/references/execution.md"),
        ),
    ] {
        let output = Command::new(cli)
            .args(["skill", "reference", name])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8(output.stdout)
                .unwrap()
                .trim_end_matches('\n'),
            expected.trim_end_matches('\n')
        );
    }
    let output = Command::new(cli)
        .args(["skill", "reference", "../SKILL"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
