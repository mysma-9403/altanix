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
    /// Tokens consumed by the model stages and, when prices are configured, the estimated cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<UsageReport>,
    /// Model findings the verification pass could not confirm against the diff.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withdrawn_findings: Vec<WithdrawnFinding>,
}

/// A model finding withdrawn by the verification pass, kept for transparency.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WithdrawnFinding {
    pub file_path: String,
    pub line: usize,
    pub category: CommentCategory,
    pub severity: Severity,
    pub summary: String,
    pub reason: String,
}

/// One verdict of the verification pass.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerificationVerdict {
    #[serde(deserialize_with = "lenient_usize")]
    pub id: usize,
    pub confirmed: bool,
    #[serde(default)]
    pub evidence_line: Option<u64>,
    #[serde(default)]
    pub reason: String,
}

/// Token usage of one model stage.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StageUsage {
    pub stage: String,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub requests: u32,
}

/// Token usage of the whole review, with an optional cost estimate.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UsageReport {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub requests: u32,
    /// `input_tokens / 1e6 * price_in + output_tokens / 1e6 * price_out`, when prices are known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageUsage>,
}

impl UsageReport {
    /// Sums the stages; prices are USD per million tokens.
    pub fn from_stages(
        stages: Vec<StageUsage>,
        price_per_million_input: Option<f64>,
        price_per_million_output: Option<f64>,
    ) -> Self {
        let input_tokens = stages.iter().map(|s| s.input_tokens).sum();
        let output_tokens = stages.iter().map(|s| s.output_tokens).sum();
        let requests = stages.iter().map(|s| s.requests).sum();
        let estimated_cost_usd = match (price_per_million_input, price_per_million_output) {
            (None, None) => None,
            (pi, po) => Some(
                input_tokens as f64 / 1_000_000.0 * pi.unwrap_or(0.0)
                    + output_tokens as f64 / 1_000_000.0 * po.unwrap_or(0.0),
            ),
        };
        Self {
            input_tokens,
            output_tokens,
            requests,
            estimated_cost_usd,
            stages,
        }
    }

    /// Short human-readable form: `12.3k in / 1.2k out tokens, 5 requests (~$0.0123)`.
    pub fn summary_line(&self) -> String {
        fn compact(n: u64) -> String {
            if n >= 1_000_000 {
                format!("{:.1}M", n as f64 / 1_000_000.0)
            } else if n >= 1_000 {
                format!("{:.1}k", n as f64 / 1_000.0)
            } else {
                n.to_string()
            }
        }
        let mut line = format!(
            "{} in / {} out tokens, {} request(s)",
            compact(self.input_tokens),
            compact(self.output_tokens),
            self.requests
        );
        if let Some(cost) = self.estimated_cost_usd {
            line.push_str(&format!(" (~${cost:.4})"));
        }
        line
    }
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommentCategory {
    Security,
    Bug,
    Performance,
    Concurrency,
    LogicError,
    DataScaleRisk,
    I18n,
    ComponentReuse,
    ArchitecturePattern,
}

impl<'de> Deserialize<'de> for CommentCategory {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_loose(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown finding category '{raw}'")))
    }
}

impl CommentCategory {
    /// Lenient parser for model output: case-insensitive and tolerant of synonyms
    /// (`bug`, `Logic error`, `VULNERABILITY`, `race-condition`, ...).
    pub fn parse_loose(value: &str) -> Option<Self> {
        let v = value.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        let v = v.as_str();
        if v.is_empty() {
            return None;
        }
        let has = |needles: &[&str]| needles.iter().any(|n| v.contains(n));
        if has(&[
            "secur", "vuln", "inject", "owasp", "cwe", "xss", "ssrf", "auth",
        ]) {
            Some(CommentCategory::Security)
        } else if has(&["concurr", "race", "deadlock", "thread", "async", "lock"]) {
            Some(CommentCategory::Concurrency)
        } else if has(&["scale", "n+1", "n_plus", "paginat", "unbounded"]) {
            Some(CommentCategory::DataScaleRisk)
        } else if has(&["i18n", "transl", "locali"]) {
            Some(CommentCategory::I18n)
        } else if v == "dry" || has(&["reus", "component", "duplic"]) {
            Some(CommentCategory::ComponentReuse)
        } else if has(&["arch", "layer", "pattern", "design", "structur"]) {
            Some(CommentCategory::ArchitecturePattern)
        } else if has(&["perf", "alloc", "latenc", "memory", "slow", "complexity"]) {
            Some(CommentCategory::Performance)
        } else if has(&["logic"]) {
            Some(CommentCategory::LogicError)
        } else if has(&[
            "bug", "error", "defect", "correct", "crash", "panic", "reliab", "edge", "null",
            "leak", "resource",
        ]) {
            Some(CommentCategory::Bug)
        } else {
            None
        }
    }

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

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl<'de> Deserialize<'de> for Severity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_loose(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown severity '{raw}'")))
    }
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
        let v = value.trim().to_ascii_lowercase();
        match v.as_str() {
            "critical" | "crit" | "blocker" | "p0" | "s0" => Some(Severity::Critical),
            "high" | "error" | "major" | "severe" | "p1" | "s1" => Some(Severity::High),
            "medium" | "med" | "moderate" | "warning" | "warn" | "p2" | "s2" => {
                Some(Severity::Medium)
            }
            "low" | "minor" | "info" | "note" | "nit" | "p3" | "s3" => Some(Severity::Low),
            _ if v.starts_with("crit") => Some(Severity::Critical),
            _ if v.starts_with("high") => Some(Severity::High),
            _ if v.starts_with("med") => Some(Severity::Medium),
            _ if v.starts_with("low") => Some(Severity::Low),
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
    #[serde(deserialize_with = "lenient_usize")]
    pub start_line: usize,
    #[serde(deserialize_with = "lenient_usize")]
    pub end_line: usize,
    pub category: CommentCategory,
    pub severity: Severity,
    #[serde(deserialize_with = "lenient_confidence")]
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriagePriority {
    Critical,
    #[default]
    Standard,
}

impl<'de> Deserialize<'de> for TriagePriority {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(if raw.trim().to_ascii_lowercase().starts_with("crit") {
            TriagePriority::Critical
        } else {
            TriagePriority::Standard
        })
    }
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
    #[serde(deserialize_with = "lenient_usize")]
    pub start_line: usize,
    #[serde(deserialize_with = "lenient_usize")]
    pub end_line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_or_ghsa_id: Option<String>,
    #[serde(default)]
    pub owasp_category: String,
    pub severity: Severity,
    #[serde(deserialize_with = "lenient_confidence")]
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
    #[serde(deserialize_with = "lenient_usize")]
    pub insert_before_line: usize,
    pub docstring_code: String,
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
    /// Outcome of running the test on the runner (`--run-generated-tests`):
    /// `passed`, `failed: …` or `not run: …`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
}

/// Accepts numbers or numeric strings; models occasionally quote numbers.
fn lenient_usize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Int(i64),
        Float(f64),
        Str(String),
        Null,
    }
    match Raw::deserialize(deserializer)? {
        Raw::Int(n) => Ok(n.max(0) as usize),
        Raw::Float(f) => Ok(f.max(0.0) as usize),
        Raw::Str(s) => s
            .trim()
            .trim_start_matches('L')
            .parse::<f64>()
            .map(|f| f.max(0.0) as usize)
            .map_err(|_| serde::de::Error::custom(format!("'{s}' is not a line number"))),
        Raw::Null => Ok(0),
    }
}

/// Accepts 0.0-1.0, percentages (85 or "85%") and numeric strings.
fn lenient_confidence<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Num(f64),
        Str(String),
        Null,
    }
    let value = match Raw::deserialize(deserializer)? {
        Raw::Num(f) => f,
        Raw::Str(s) => {
            let t = s.trim().trim_end_matches('%');
            t.trim()
                .parse::<f64>()
                .map_err(|_| serde::de::Error::custom(format!("'{s}' is not a confidence score")))?
        }
        Raw::Null => 0.0,
    };
    Ok(if value > 1.0 {
        (value / 100.0).clamp(0.0, 1.0)
    } else {
        value.clamp(0.0, 1.0)
    })
}

/// A list where invalid elements are counted and skipped instead of failing
/// the whole stage. One malformed model finding must not hide the others.
#[derive(Debug, Clone)]
pub struct LenientVec<T> {
    pub items: Vec<T>,
    pub skipped: usize,
}

impl<T> Default for LenientVec<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            skipped: 0,
        }
    }
}

impl<T: Serialize> Serialize for LenientVec<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.items.serialize(serializer)
    }
}

impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for LenientVec<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: Option<Vec<serde_json::Value>> = Option::deserialize(deserializer)?;
        let mut out = LenientVec::default();
        for value in raw.unwrap_or_default() {
            match serde_json::from_value::<T>(value) {
                Ok(item) => out.items.push(item),
                Err(_) => out.skipped += 1,
            }
        }
        Ok(out)
    }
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
    fn model_output_is_parsed_leniently() {
        let raw = r#"{"file_path":"a.rs","start_line":"12","end_line":12.0,"category":"logic error","severity":"Major",
            "confidence_score":"85%","reasoning":"r","comment_markdown":"c"}"#;
        let c: InlineComment = serde_json::from_str(raw).unwrap();
        assert_eq!((c.start_line, c.end_line), (12, 12));
        assert_eq!(c.category, CommentCategory::LogicError);
        assert_eq!(c.severity, Severity::High);
        assert!((c.confidence_score - 0.85).abs() < 1e-9);
        assert_eq!(
            CommentCategory::parse_loose("race-condition"),
            Some(CommentCategory::Concurrency)
        );
        assert_eq!(
            CommentCategory::parse_loose("VULNERABILITY"),
            Some(CommentCategory::Security)
        );
        assert_eq!(CommentCategory::parse_loose("style"), None);
        assert_eq!(
            serde_json::to_string(&CommentCategory::DataScaleRisk).unwrap(),
            "\"DATA_SCALE_RISK\""
        );

        let list: LenientVec<InlineComment> =
            serde_json::from_str(&format!("[{raw}, {{\"file_path\":\"b.rs\"}}]")).unwrap();
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.skipped, 1);
        let p: TriagePriority = serde_json::from_str("\"critical\"").unwrap();
        assert_eq!(p, TriagePriority::Critical);
    }

    #[test]
    fn summary_tolerates_missing_optional_fields() {
        let raw = r#"{"walkthrough":"w","changes_table":[],"risk_score":3}"#;
        let s: PrSummary = serde_json::from_str(raw).unwrap();
        assert!(s.notices.is_empty());
        assert!(s.skipped_files.is_empty());
    }
}
