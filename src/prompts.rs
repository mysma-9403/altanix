//! Review prompts are compiled into the binary so the CLI works from any
//! directory and the GitHub Action does not need a checkout of this repository.
//!
//! A directory passed with `--prompts-dir` (or `ALTANIX_PROMPTS_DIR`) overrides
//! individual files, which lets teams tune a stage without forking Altanix.

use anyhow::{Result, anyhow};
use std::path::Path;

pub const TRIAGE: &str = "01_triage_prompt.md";
pub const DEEP_REVIEW: &str = "02_deep_review_prompt.md";
pub const SECURITY_AUDIT: &str = "03_security_audit_prompt.md";
pub const DOCS_GENERATOR: &str = "04_docs_generator_prompt.md";
pub const TEST_GENERATOR: &str = "05_test_generator_prompt.md";
pub const VERIFIER: &str = "06_verifier_prompt.md";
pub const ASK: &str = "07_ask_prompt.md";

const EMBEDDED: &[(&str, &str)] = &[
    (TRIAGE, include_str!("../prompts/01_triage_prompt.md")),
    (
        DEEP_REVIEW,
        include_str!("../prompts/02_deep_review_prompt.md"),
    ),
    (
        SECURITY_AUDIT,
        include_str!("../prompts/03_security_audit_prompt.md"),
    ),
    (
        DOCS_GENERATOR,
        include_str!("../prompts/04_docs_generator_prompt.md"),
    ),
    (
        TEST_GENERATOR,
        include_str!("../prompts/05_test_generator_prompt.md"),
    ),
    (VERIFIER, include_str!("../prompts/06_verifier_prompt.md")),
    (ASK, include_str!("../prompts/07_ask_prompt.md")),
];

/// Returns the embedded text of a prompt by file name.
pub fn embedded(name: &str) -> Option<&'static str> {
    EMBEDDED
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

/// Names of all known prompt files.
#[allow(dead_code)]
pub fn names() -> impl Iterator<Item = &'static str> {
    EMBEDDED.iter().map(|(n, _)| *n)
}

/// Loads a prompt: a file of the same name inside `override_dir` wins,
/// otherwise the embedded copy is used.
pub fn load(name: &str, override_dir: Option<&Path>) -> Result<String> {
    if let Some(dir) = override_dir {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return std::fs::read_to_string(&candidate)
                .map_err(|e| anyhow!("cannot read prompt override {}: {e}", candidate.display()));
        }
    }
    embedded(name)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("unknown prompt '{name}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_prompts_are_embedded_and_ask_for_json() {
        for name in names() {
            let text = embedded(name).expect("prompt must be embedded");
            assert!(!text.trim().is_empty(), "{name} is empty");
            assert!(text.contains("JSON"), "{name} must request JSON output");
        }
    }

    #[test]
    fn override_directory_takes_precedence() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(TRIAGE), "custom triage").unwrap();
        assert_eq!(load(TRIAGE, Some(dir.path())).unwrap(), "custom triage");
        // Files that are not overridden fall back to the embedded copy.
        assert_eq!(
            load(DEEP_REVIEW, Some(dir.path())).unwrap(),
            embedded(DEEP_REVIEW).unwrap()
        );
        assert!(load("missing.md", None).is_err());
    }
}
