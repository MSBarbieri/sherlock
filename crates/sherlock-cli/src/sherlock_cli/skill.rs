//! Bundled agent skill and installation helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const SKILL: &str = include_str!("../../../../assets/skills/sherlock/SKILL.md");
const INVESTIGATION: &str =
    include_str!("../../../../assets/skills/sherlock/references/investigation.md");
const PLANNING: &str = include_str!("../../../../assets/skills/sherlock/references/planning.md");
const EXECUTION: &str = include_str!("../../../../assets/skills/sherlock/references/execution.md");
const REFERENCES: &[(&str, &str)] = &[
    ("investigation", INVESTIGATION),
    ("planning", PLANNING),
    ("execution", EXECUTION),
];

/// Return the same core skill text that will be installed.
pub fn text() -> &'static str {
    SKILL
}

/// Read one explicitly named reference. Names are not interpreted as paths.
pub fn reference(name: &str) -> Option<&'static str> {
    REFERENCES
        .iter()
        .find_map(|(key, content)| (*key == name).then_some(*content))
}

/// Install under the caller-selected skills directory without overwriting a skill.
/// An existing `sherlock` directory is never modified, even if it is empty.
pub fn install(skills_dir: &Path) -> io::Result<PathBuf> {
    install_bundle(skills_dir, REFERENCES)
}

fn install_bundle(skills_dir: &Path, references: &[(&str, &str)]) -> io::Result<PathBuf> {
    fs::create_dir_all(skills_dir)?;
    let skill_dir = skills_dir.join("sherlock");
    // Atomic creation establishes ownership; never change an existing bundle.
    fs::create_dir(&skill_dir)?;
    let refs_dir = skill_dir.join("references");
    let mut created = Vec::new();
    let result = (|| {
        fs::create_dir(&refs_dir)?;
        write_new(&skill_dir.join("SKILL.md"), SKILL, &mut created)?;
        for (name, contents) in references {
            write_new(&refs_dir.join(format!("{name}.md")), contents, &mut created)?;
        }
        Ok(skill_dir.join("SKILL.md"))
    })();
    if result.is_err() {
        // Remove only files this invocation created. remove_dir is deliberately
        // non-recursive so concurrent additions are never discarded.
        for path in created.iter().rev() {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&refs_dir);
        let _ = fs::remove_dir(&skill_dir);
    }
    result
}

fn write_new(path: &Path, contents: &str, created: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    created.push(path.to_owned());
    file.write_all(contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_complete_bundle_and_never_overwrites_existing_content() {
        let root = tempfile::tempdir().unwrap();
        let path = install(root.path()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text());
        for (name, content) in REFERENCES {
            assert_eq!(
                fs::read_to_string(
                    root.path()
                        .join("sherlock/references")
                        .join(format!("{name}.md"))
                )
                .unwrap(),
                *content
            );
            assert_eq!(reference(name), Some(*content));
        }
        let personal = root.path().join("sherlock/references/personal.md");
        fs::write(&personal, "local changes").unwrap();
        assert_eq!(
            install(root.path()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_to_string(personal).unwrap(), "local changes");
        assert!(reference("../SKILL").is_none());
    }

    #[test]
    fn removes_only_its_incomplete_bundle_after_a_write_fails() {
        let root = tempfile::tempdir().unwrap();
        let duplicate = [("same", "first"), ("same", "second")];
        assert_eq!(
            install_bundle(root.path(), &duplicate).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(!root.path().join("sherlock").exists());
    }
}
