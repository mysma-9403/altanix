//! Repository-level configuration (`.altanix.yml`).
//!
//! Precedence everywhere in the CLI is: explicit flag > environment variable >
//! `.altanix.yml` > built-in default. Only keys that are present in the file
//! are applied, so a two-line config is perfectly fine.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use tracing::warn;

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
  # A cheaper model for triage/docs and a stronger one for the security audit:
  # stage_models:
  #   triage: gemini-flash-lite-latest
  #   security: gemini-pro-latest
  # Prices (USD per million tokens) turn the token report into a cost estimate:
  # price_per_million_input_tokens: 0.30
  # price_per_million_output_tokens: 2.50
  # base_url: http://localhost:11434/v1   # Ollama, vLLM, LM Studio, LiteLLM, OpenAI
  # api_key_env: LLM_API_KEY             # name of the env var that holds the key
  # timeout_secs: 90

# Known findings accepted when Altanix was adopted; write it with `altanix scan --update-baseline`.
# baseline: .altanix-baseline.json

# Review profile: strict (confidence 0.70), balanced (0.80, default) or relaxed (0.90, at most 10 comments).
# profile: balanced

# Reviewer instructions that apply only to matching files.
# path_instructions:
#   - path: "src/api/**"
#     instructions: "Every endpoint must check authentication and validate its input."
#   - path: "migrations/**"
#     instructions: "Migrations must be reversible and must not lock large tables."

# Pull request integration (GitHub): labels, approval, description, drafts.
# Pull request hygiene checks (all optional; shown as notices, size labels need `labels: true`).
# pr_checks:
#   max_changed_lines: 800
#   title_pattern: "^(feat|fix|docs|chore|refactor|test|perf|ci|build)(\\(.+\\))?!?: .+"
#   description_min_chars: 40
#   require_changelog: true
# labels: true                 # size/* labels and a label per finding category
# approve_on_clean: false      # submit APPROVE when there is nothing MEDIUM or worse
# update_pr_description: false # keep an Altanix summary section in the PR description
# skip_drafts: false           # do not review draft pull requests

stages:
  triage: true
  review: true
  security: true
  docs: true
  tests: true
  verify: true   # second model pass that withdraws findings the diff does not support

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
    /// Baseline file with known findings, relative to the repository root.
    pub baseline: Option<String>,
    /// `strict`, `balanced` (default) or `relaxed`: presets for confidence and comment volume.
    pub profile: Option<String>,
    /// Extra reviewer instructions that apply only to files matching a glob.
    pub path_instructions: Vec<PathInstruction>,
    /// Apply labels (size, categories) to the pull request.
    pub labels: bool,
    /// Submit the review as APPROVE when no MEDIUM-or-worse finding exists and the security audit passed.
    pub approve_on_clean: bool,
    /// Keep an Altanix-maintained summary section in the pull request description.
    pub update_pr_description: bool,
    /// Skip draft pull requests entirely.
    pub skip_drafts: bool,
    /// Deterministic pull request hygiene checks.
    pub pr_checks: crate::pr_checks::PrChecksConfig,
}

/// Reviewer instructions scoped to a path glob (CodeRabbit-style `path_instructions`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct PathInstruction {
    pub path: String,
    pub instructions: String,
}

/// Presets behind `profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Strict,
    Balanced,
    Relaxed,
}

impl Profile {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "strict" | "assertive" | "thorough" => Some(Self::Strict),
            "balanced" | "default" | "" => Some(Self::Balanced),
            "relaxed" | "chill" | "lenient" => Some(Self::Relaxed),
            _ => None,
        }
    }

    /// Default minimum confidence for findings.
    pub fn min_confidence(self) -> f64 {
        match self {
            Self::Strict => 0.70,
            Self::Balanced => 0.80,
            Self::Relaxed => 0.90,
        }
    }

    /// Default cap on inline comments (`None` = unlimited).
    pub fn max_comments(self) -> Option<usize> {
        match self {
            Self::Strict => None,
            Self::Balanced => None,
            Self::Relaxed => Some(10),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct LlmConfig {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub timeout_secs: Option<u64>,
    /// Model per stage: `triage`, `review`, `security`, `docs`, `tests`, `verify`.
    pub stage_models: std::collections::HashMap<String, String>,
    /// USD per million tokens, used only for the cost estimate in the summary.
    pub price_per_million_input_tokens: Option<f64>,
    pub price_per_million_output_tokens: Option<f64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct StagesConfig {
    pub triage: bool,
    pub review: bool,
    pub security: bool,
    pub docs: bool,
    pub tests: bool,
    pub verify: bool,
}

impl Default for StagesConfig {
    fn default() -> Self {
        Self {
            triage: true,
            review: true,
            security: true,
            docs: true,
            tests: true,
            verify: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: FileConfig,
    pub path: PathBuf,
}

const KNOWN_KEYS: &[(&str, &[&str])] = &[
    ("language", &[]),
    ("min_confidence", &[]),
    ("fail_on", &[]),
    ("request_changes_on", &[]),
    ("ignore", &[]),
    ("rules", &[]),
    ("guidelines", &[]),
    (
        "llm",
        &[
            "provider",
            "model",
            "base_url",
            "api_key_env",
            "timeout_secs",
            "stage_models",
            "price_per_million_input_tokens",
            "price_per_million_output_tokens",
        ],
    ),
    (
        "stages",
        &["triage", "review", "security", "docs", "tests", "verify"],
    ),
    ("max_diff_chars", &[]),
    ("max_comments", &[]),
    ("baseline", &[]),
    ("profile", &[]),
    ("path_instructions", &[]),
    ("labels", &[]),
    ("approve_on_clean", &[]),
    ("update_pr_description", &[]),
    ("skip_drafts", &[]),
    (
        "pr_checks",
        &[
            "size_labels",
            "max_changed_lines",
            "title_pattern",
            "description_min_chars",
            "require_changelog",
            "max_file_bytes_added",
            "flag_binary_files",
        ],
    ),
];

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Keys in the configuration text that Altanix does not know, each with a
/// "did you mean" hint when a known key is close. Unknown keys are ignored by
/// the parser, so a typo would otherwise silently disable a setting.
pub fn unknown_keys(text: &str) -> Vec<String> {
    let Ok(serde_yaml_ng::Value::Mapping(root)) =
        serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text)
    else {
        return Vec::new();
    };
    let mut unknown = Vec::new();
    let mut check = |path: &str, key: &str, known: &[&str]| {
        if known.contains(&key) {
            return;
        }
        let full = if path.is_empty() {
            key.to_string()
        } else {
            format!("{path}.{key}")
        };
        let hint = known
            .iter()
            .filter(|k| edit_distance(k, key) <= 2)
            .min_by_key(|k| edit_distance(k, key))
            .map(|k| format!(" (did you mean `{k}`?)"))
            .unwrap_or_default();
        unknown.push(format!("`{full}`{hint}"));
    };
    let top: Vec<&str> = KNOWN_KEYS.iter().map(|(k, _)| *k).collect();
    for (key, value) in &root {
        let Some(key) = key.as_str() else { continue };
        check("", key, &top);
        if let Some((_, nested)) = KNOWN_KEYS.iter().find(|(k, n)| *k == key && !n.is_empty())
            && let serde_yaml_ng::Value::Mapping(map) = value
        {
            for sub in map.keys().filter_map(|k| k.as_str()) {
                check(key, sub, nested);
            }
        }
    }
    unknown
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
    if let Some(profile) = &config.profile {
        anyhow::ensure!(
            Profile::parse(profile).is_some(),
            "profile must be strict, balanced or relaxed (got `{profile}`)"
        );
    }
    for (i, pi) in config.path_instructions.iter().enumerate() {
        anyhow::ensure!(
            !pi.path.trim().is_empty() && !pi.instructions.trim().is_empty(),
            "path_instructions[{i}] needs both `path` and `instructions`"
        );
        globset::Glob::new(pi.path.trim()).map_err(|e| {
            anyhow::anyhow!("path_instructions[{i}]: invalid glob `{}`: {e}", pi.path)
        })?;
    }
    for stage in config.llm.stage_models.keys() {
        anyhow::ensure!(
            crate::orchestrator::STAGE_IDS.contains(&stage.as_str()),
            "llm.stage_models: unknown stage `{stage}` (expected one of {})",
            crate::orchestrator::STAGE_IDS.join(", ")
        );
    }
    for (name, price) in [
        (
            "price_per_million_input_tokens",
            config.llm.price_per_million_input_tokens,
        ),
        (
            "price_per_million_output_tokens",
            config.llm.price_per_million_output_tokens,
        ),
    ] {
        if let Some(p) = price {
            anyhow::ensure!(
                p >= 0.0 && p.is_finite(),
                "llm.{name} must be a non-negative number"
            );
        }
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
            for key in unknown_keys(&text) {
                warn!("{}: unknown setting {key} is ignored", path.display());
            }
            return Ok(Some(LoadedConfig { config, path }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_and_path_instructions_are_validated() {
        let cfg = parse("profile: strict\npath_instructions:\n  - path: \"src/api/**\"\n    instructions: check auth\nlabels: true\n").unwrap();
        assert_eq!(cfg.profile.as_deref(), Some("strict"));
        assert_eq!(cfg.path_instructions.len(), 1);
        assert!(cfg.labels && !cfg.approve_on_clean && !cfg.skip_drafts);
        assert_eq!(Profile::parse("chill"), Some(Profile::Relaxed));
        assert_eq!(Profile::Relaxed.max_comments(), Some(10));
        assert!(parse("profile: yolo\n").is_err());
        assert!(parse("path_instructions:\n  - path: \"[\"\n    instructions: x\n").is_err());
        assert!(
            parse("path_instructions:\n  - path: \"src/**\"\n").is_err(),
            "instructions required"
        );
        assert!(unknown_keys("profile: relaxed\nskip_drafts: true\n").is_empty());
    }

    #[test]
    fn stage_models_and_prices_are_validated() {
        let cfg = parse("llm:\n  stage_models:\n    security: big\n    triage: small\n  price_per_million_input_tokens: 0.3\n").unwrap();
        assert_eq!(cfg.llm.stage_models["security"], "big");
        assert_eq!(cfg.llm.price_per_million_input_tokens, Some(0.3));
        assert!(parse("llm:\n  stage_models:\n    deploy: x\n").is_err());
        assert!(parse("llm:\n  price_per_million_output_tokens: -1\n").is_err());
        assert!(unknown_keys("llm:\n  stage_models:\n    review: m\n").is_empty());
    }

    #[test]
    fn unknown_keys_are_reported_with_hints() {
        let text = "min_confidance: 0.9\nllm:\n  modle: x\n  base_url: http://h\nstages:\n  tests: false\nextra: 1\n";
        let keys = unknown_keys(text);
        assert_eq!(
            keys,
            vec![
                "`min_confidance` (did you mean `min_confidence`?)".to_string(),
                "`llm.modle` (did you mean `model`?)".to_string(),
                "`extra`".to_string(),
            ]
        );
        assert!(
            unknown_keys(EXAMPLE_CONFIG).is_empty(),
            "the template must only use known keys"
        );
        assert!(unknown_keys("").is_empty());
        assert!(unknown_keys("- a list").is_empty());
    }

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
