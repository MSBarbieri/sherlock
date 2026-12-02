//! Bundled agent skill and installation helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const SKILL: &str = include_str!("../../../../assets/skills/sherlock/SKILL.md");

/// Return the same skill text that will be installed.
pub fn text() -> &'static str {
    SKILL
}

/// Install under the caller-selected skills directory without overwriting a skill.
///
/// Pass `<project>/.agents/skills` or `<home>/.agents/skills` explicitly.
pub fn install(skills_dir: &Path) -> io::Result<PathBuf> {
    let skill_dir = skills_dir.join("sherlock");
    fs::create_dir_all(&skill_dir)?;
    let path = skill_dir.join("SKILL.md");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    if let Err(error) = file.write_all(SKILL.as_bytes()) {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn installs_bundled_text_without_overwriting_existing_skill() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("sherlock-skill-{}-{unique}", std::process::id()));
        let path = install(&root).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), text());
        fs::write(&path, "local changes").unwrap();
        assert_eq!(
            install(&root).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "local changes");
        fs::remove_dir_all(root).unwrap();
    }
}
