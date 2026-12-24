//! Data model shared by every stage of the review pipeline and by every
//! output format (JSON report, HTML report, GitHub review, SARIF).

use serde::{Deserialize, Serialize};

/// Complete result of reviewing one diff or pull request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullRequestReviewOutput {
    pub pr_summary: PrSummary,
    pub security_audit_passed: bool,
    pub inline_comments: Vec<InlineComment>,
    pub docstrings_to_add: Vec<DocstringToAdd>,
    #[serde(default)]
    pub generated_tests: Vec<GeneratedTest>,
}

impl PullRequestReviewOutput {
    /// Number of inline findings with at least the given severity.
    pub fn count_at_least(&self, min: &Severity) -> usize {
        self.inline_comments
            .iter()
            .filter(|c| c.severity.at_least(min))
            .count()
    }

    /// Highest severity among inline findings, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.inline_comments
            .iter()
            .map(|c| c.severity.clone())
            .max_by_key(|s| s.rank())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrSummary {
    pub walkthrough: String,
    #[serde(default)]
    pub key_changes: Vec<String>,
    #[serde(default)]
    pub modifications: Vec<String>,
    pub changes_table: Vec<FileChangeSummary>,
    /// 1 (clean) to 10 (critical findings present).
    pub risk_score: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mermaid_blast_radius: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_path_alerts: Vec<String>,
    #[serde(default)]
    pub learned_rules_applied: usize,
    /// Non-fatal notices about the run (for example an LLM stage that was
    /// skipped). Always surfaced to the reader so a degraded run is never silent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
    /// Files excluded from the AI review (generated, vendored, binary, lock files, ignore patterns).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<String>,
    /// Findings whose line could not be mapped onto the diff. They are reported
    /// at file level instead of being dropped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unanchored_findings: Vec<UnanchoredFinding>,
    /// Engines that contributed to this review (model names, "static-analysis", ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChangeSummary {
    pub file_path: String,
    pub summary: String,
}

/// A finding that could not be anchored to a diff line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnanchoredFinding {
    pub file_path: String,
    pub category: CommentCategory,
    pub severity: Severity,
    pub summary: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommentCategory {
    Security,
    Bug,
    Performance,
    Concurrency,
    LogicError,
    DataScaleRisk,
    #[serde(alias = "I18N_MISSING", alias = "TRANSLATION")]
    I18n,
    #[serde(alias = "REUSABILITY", alias = "DRY")]
    ComponentReuse,
    #[serde(alias = "ARCHITECTURE", alias = "PATTERN")]
    ArchitecturePattern,
}

impl CommentCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            CommentCategory::Security => "SECURITY",
            CommentCategory::Bug => "BUG",
            CommentCategory::Performance => "PERFORMANCE",
            CommentCategory::Concurrency => "CONCURRENCY",
            CommentCategory::LogicError => "LOGIC_ERROR",
            CommentCategory::DataScaleRisk => "DATA_SCALE_RISK",
            CommentCategory::I18n => "I18N",
            CommentCategory::ComponentReuse => "COMPONENT_REUSE",
            CommentCategory::ArchitecturePattern => "ARCHITECTURE_PATTERN",
        }
    }
}

impl std::fmt::Display for CommentCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    /// Higher means more severe.
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn at_least(&self, min: &Severity) -> bool {
        self.rank() >= min.rank()
    }

    /// Lenient parser for configuration values (`critical`, `HIGH`, `med`, ...).
    pub fn parse_loose(value: &str) -> Option<Severity> {
        match value.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" | "blocker" => Some(Severity::Critical),
            "high" | "error" => Some(Severity::High),
            "medium" | "med" | "moderate" | "warning" => Some(Severity::Medium),
            "low" | "minor" | "info" | "note" => Some(Severity::Low),
            _ => None,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which engine produced a finding. Readers can weigh an LLM hypothesis
/// differently from a deterministic analyzer result.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    #[default]
    Llm,
    Static,
    Contract,
    Convention,
    Dependency,
}

impl FindingSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingSource::Llm => "llm",
            FindingSource::Static => "static",
            FindingSource::Contract => "contract",
            FindingSource::Convention => "convention",
            FindingSource::Dependency => "dependency",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineComment {
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub category: CommentCategory,
    pub severity: Severity,
    pub confidence_score: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_or_ghsa_id: Option<String>,
    #[serde(default, alias = "reasoning")]
    pub reasoning_chain: String,
    #[serde(alias = "comment_markdown", alias = "comment")]
    pub comment_body: String,
    #[serde(default, alias = "suggestion", skip_serializing_if = "Option::is_none")]
    pub suggested_code_replacement: Option<String>,
    #[serde(default)]
    pub source: FindingSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocstringToAdd {
    pub file_path: String,
    pub target_symbol: String,
    pub insertion_line: usize,
    pub docstring_content: String,
}

/// Stage 1 (triage) result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageResult {
    pub walkthrough: String,
    #[serde(default)]
    pub key_changes: Vec<String>,
    #[serde(default)]
    pub modifications: Vec<String>,
    #[serde(default)]
    pub files_to_review: Vec<FileToReview>,
    #[serde(default)]
    pub skipped_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileToReview {
    pub file_path: String,
    #[serde(default)]
    pub priority: TriagePriority,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriagePriority {
    Critical,
    #[default]
    Standard,
}

/// Stage 3 (security audit) result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditResult {
    pub security_audit_passed: bool,
    #[serde(default)]
    pub vulnerabilities: Vec<SecurityVulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityVulnerability {
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_or_ghsa_id: Option<String>,
    #[serde(default)]
    pub owasp_category: String,
    pub severity: Severity,
    pub confidence_score: f64,
    #[serde(default = "default_true")]
    pub is_reachable: bool,
    #[serde(default)]
    pub exploit_scenario: String,
    #[serde(default)]
    pub remediation_markdown: String,
    #[serde(default)]
    pub secure_code_suggestion: String,
}

fn default_true() -> bool {
    true
}

/// Stage 4 (documentation) result.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DocsResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture_diagram_mermaid: Option<String>,
    #[serde(default)]
    pub docstrings: Vec<DocstringItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readme_updates_markdown: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocstringItem {
    pub file_path: String,
    pub symbol_name: String,
    pub insert_before_line: usize,
    pub docstring_code: String,
}

/// Stage 5 (test generator) result.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TestGeneratorResult {
    #[serde(default)]
    pub tests: Vec<GeneratedTest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedTest {
    pub target_file: String,
    pub target_symbol: String,
    pub test_framework: String,
    pub test_file_path: String,
    pub test_code: String,
    /// HAPPY_PATH | EDGE_CASE | ERROR_HANDLING | SECURITY_REGRESSION
    #[serde(default)]
    pub coverage_focus: String,
    #[serde(default)]
    pub description: String,
}

/// OSV.dev query for one package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub package: OsvPackage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvBatchQuery {
    pub queries: Vec<OsvQuery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvBatchResponse {
    #[serde(default)]
    pub results: Vec<OsvResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvPackage {
    pub name: String,
    /// "crates.io", "npm", "PyPI", "Go", "Maven", ...
    pub ecosystem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvResponse {
    #[serde(default)]
    pub vulns: Vec<OsvVulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvVulnerability {
    /// e.g. "GHSA-xxxx" or "RUSTSEC-xxxx"
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    pub details: Option<String>,
    #[serde(default)]
    pub published: Option<String>,
    #[serde(default)]
    pub modified: Option<String>,
}

/// One-shot GitHub review submission (summary plus all inline comments).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubReviewRequest {
    pub body: String,
    /// "COMMENT", "APPROVE" or "REQUEST_CHANGES"
    pub event: String,
    pub comments: Vec<GitHubBatchComment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubBatchComment {
    pub path: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    /// Always "RIGHT": comments are anchored to the new version of the file.
    pub side: String,
    pub body: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ranking_and_parsing() {
        assert!(Severity::Critical.at_least(&Severity::High));
        assert!(!Severity::Low.at_least(&Severity::Medium));
        assert_eq!(Severity::parse_loose("HIGH"), Some(Severity::High));
        assert_eq!(Severity::parse_loose("warning"), Some(Severity::Medium));
        assert_eq!(Severity::parse_loose("nope"), None);
    }

    #[test]
    fn inline_comment_accepts_llm_aliases_and_defaults_source() {
        let raw = r#"{"file_path":"a.rs","start_line":1,"end_line":2,"category":"BUG","severity":"HIGH",
            "confidence_score":0.9,"reasoning":"why","comment_markdown":"what","suggestion":"fix"}"#;
        let c: InlineComment = serde_json::from_str(raw).unwrap();
        assert_eq!(c.reasoning_chain, "why");
        assert_eq!(c.comment_body, "what");
        assert_eq!(c.suggested_code_replacement.as_deref(), Some("fix"));
        assert_eq!(c.source, FindingSource::Llm);
    }

    #[test]
    fn summary_tolerates_missing_optional_fields() {
        let raw = r#"{"walkthrough":"w","changes_table":[],"risk_score":3}"#;
        let s: PrSummary = serde_json::from_str(raw).unwrap();
        assert!(s.notices.is_empty());
        assert!(s.skipped_files.is_empty());
    }
}
