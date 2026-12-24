//! Repository-level configuration (`.altanix.yml`).
//!
//! Precedence everywhere in the CLI is: explicit flag > environment variable >
//! `.altanix.yml` > built-in default. Only keys that are present in the file
//! are applied, so a two-line config is perfectly fine.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE_CANDIDATES: &[&str] = &[
    ".altanix.yml",
    ".altanix.yaml",
    "altanix.yml",
    ".github/altanix.yml",
];

/// Example written by `altanix init`.
pub const EXAMPLE_CONFIG: &str = r#"# Altanix configuration. Every key is optional.
# Flags on the command line and environment variables override these values.

# Language of review comments: en, pl, de, es, fr or auto.
language: en

# Findings below this confidence (0.0-1.0) are never published.
min_confidence: 0.80

# Exit with code 1 (fail the CI job) when a finding of at least this severity exists:
# none | low | medium | high | critical
fail_on: critical

# Submit the GitHub review as "Request changes" when a finding of at least this
# severity exists. "none" keeps every review as a neutral comment.
request_changes_on: none

# Paths that should never reach the reviewer (gitignore-style globs).
ignore:
  - "**/*.snap"
  - "fixtures/"

# Repository invariants the reviewer must respect. "never suggest X" rules also
# suppress matching comments and reject matching code suggestions.
rules:
  # - "never suggest Box<dyn Read>; the codec is zero-copy by design"

# Free-form guidance injected into every prompt (architecture notes, conventions).
# guidelines: |
#   Handlers live in src/api, business rules in src/domain. Domain code must not import sqlx.

llm:
  # auto | gemini | openai-compatible | none ("none" = deterministic analyzers only)
  provider: auto
  # model: gemini-flash-latest
  # base_url: http://localhost:11434/v1   # Ollama, vLLM, LM Studio, LiteLLM, OpenAI
  # api_key_env: LLM_API_KEY             # name of the env var that holds the key
  # timeout_secs: 90

stages:
  triage: true
  review: true
  security: true
  docs: true
  tests: true

# Upper bound on the decorated diff sent to the model; larger diffs are trimmed
# by priority and the omitted files are listed in the summary.
# max_diff_chars: 160000
"#;

/// Workflow written by `altanix init --workflow`.
pub const EXAMPLE_WORKFLOW: &str = r#"name: Altanix code review

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]

permissions:
  contents: read
  pull-requests: write
  security-events: write   # only needed for upload_sarif

concurrency:
  group: altanix-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: mysma-9403/altanix@v0
        with:
          # Optional: without a key Altanix runs its deterministic analyzers only.
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          language: en
          fail_on: critical
          upload_sarif: true
"#;

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct FileConfig {
    pub language: Option<String>,
    pub min_confidence: Option<f64>,
    pub fail_on: Option<String>,
    pub request_changes_on: Option<String>,
    pub ignore: Vec<String>,
    pub rules: Vec<String>,
    pub guidelines: Option<String>,
    pub llm: LlmConfig,
    pub stages: StagesConfig,
    pub max_diff_chars: Option<usize>,
    pub max_comments: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct LlmConfig {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct StagesConfig {
    pub triage: bool,
    pub review: bool,
    pub security: bool,
    pub docs: bool,
    pub tests: bool,
}

impl Default for StagesConfig {
    fn default() -> Self {
        Self {
            triage: true,
            review: true,
            security: true,
            docs: true,
            tests: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: FileConfig,
    pub path: PathBuf,
}

/// Parses configuration text.
pub fn parse(text: &str) -> Result<FileConfig> {
    if text.trim().is_empty() {
        return Ok(FileConfig::default());
    }
    let config: FileConfig = serde_yaml_ng::from_str(text).context("invalid .altanix.yml")?;
    if let Some(c) = config.min_confidence {
        anyhow::ensure!(
            (0.0..=1.0).contains(&c),
            "min_confidence must be between 0.0 and 1.0"
        );
    }
    for key in [&config.fail_on, &config.request_changes_on]
        .into_iter()
        .flatten()
    {
        anyhow::ensure!(
            key.eq_ignore_ascii_case("none") || crate::models::Severity::parse_loose(key).is_some(),
            "'{key}' is not a severity (none, low, medium, high, critical)"
        );
    }
    Ok(config)
}

/// Finds and parses the first configuration file in `dir`.
pub fn load_from_dir(dir: &Path) -> Result<Option<LoadedConfig>> {
    for candidate in CONFIG_FILE_CANDIDATES {
        let path = dir.join(candidate);
        if path.is_file() {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            let config = parse(&text).with_context(|| format!("in {}", path.display()))?;
            return Ok(Some(LoadedConfig { config, path }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_config() {
        let cfg = parse(
            "language: pl\nignore:\n  - '*.snap'\nllm:\n  base_url: http://localhost:11434/v1\n",
        )
        .unwrap();
        assert_eq!(cfg.language.as_deref(), Some("pl"));
        assert_eq!(cfg.ignore, vec!["*.snap".to_string()]);
        assert_eq!(
            cfg.llm.base_url.as_deref(),
            Some("http://localhost:11434/v1")
        );
        assert!(cfg.stages.tests, "unspecified stages default to enabled");
        assert_eq!(cfg.min_confidence, None);
    }

    #[test]
    fn example_config_is_valid() {
        let cfg = parse(EXAMPLE_CONFIG).unwrap();
        assert_eq!(cfg.fail_on.as_deref(), Some("critical"));
        assert_eq!(cfg.min_confidence, Some(0.80));
        assert_eq!(cfg.llm.provider.as_deref(), Some("auto"));
    }

    #[test]
    fn rejects_invalid_values() {
        assert!(parse("min_confidence: 3").is_err());
        assert!(parse("fail_on: sometimes").is_err());
        assert!(parse("language: [").is_err());
        assert!(parse("").unwrap().ignore.is_empty());
    }

    #[test]
    fn loads_first_candidate_from_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_from_dir(dir.path()).unwrap().is_none());
        std::fs::write(dir.path().join(".altanix.yml"), "language: de").unwrap();
        let loaded = load_from_dir(dir.path()).unwrap().unwrap();
        assert_eq!(loaded.config.language.as_deref(), Some("de"));
        assert!(loaded.path.ends_with(".altanix.yml"));
    }
}
