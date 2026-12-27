//! GitLab Code Quality report export of a review.
//!
//! GitLab renders the "Code Quality" widget on a merge request from a JSON
//! artifact declared as `artifacts: reports: codequality:`. The file is an
//! array of issues in the Code Climate format: a description, a check name, a
//! fingerprint that identifies the issue between pipelines, a severity
//! (`info`, `minor`, `major`, `critical` or `blocker`) and a file location.
//!
//! Inline findings become line-level issues. Findings the pipeline could not
//! anchor to a diff line are reported at line 1 of their file so they are
//! never dropped silently.

use crate::models::{CommentCategory, PullRequestReviewOutput, Severity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// The widget shows one line per issue; longer descriptions end in an ellipsis.
const MAX_DESCRIPTION_CHARS: usize = 200;

/// Code Climate severity of an Altanix severity.
fn code_quality_severity(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "blocker",
        Severity::High => "critical",
        Severity::Medium => "major",
        Severity::Low => "minor",
    }
}

/// Code Climate issue category closest to an Altanix finding category.
fn code_climate_category(category: &CommentCategory) -> &'static str {
    match category {
        CommentCategory::Security => "Security",
        CommentCategory::Bug | CommentCategory::LogicError | CommentCategory::Concurrency => {
            "Bug Risk"
        }
        CommentCategory::Performance | CommentCategory::DataScaleRisk => "Performance",
        CommentCategory::I18n => "Compatibility",
        CommentCategory::ComponentReuse => "Duplication",
        CommentCategory::ArchitecturePattern => "Style",
    }
}

/// `SECURITY/CWE-89` when a CWE is known, otherwise the bare category name.
fn check_name(category: &CommentCategory, cwe: Option<&str>) -> String {
    match cwe {
        Some(cwe) => format!("{}/{cwe}", category.as_str()),
        None => category.as_str().to_string(),
    }
}

/// Repository-relative path the way GitLab expects it: forward slashes, no
/// `./` prefix and no leading slash.
fn report_path(path: &str) -> String {
    let mut normalized = path.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized.trim_start_matches('/').to_string()
}

/// Emoji, pictographs and variation selectors that findings often start with
/// (`### ☣️ SQL injection`); letters and digits of any script are kept.
fn is_decoration(c: char) -> bool {
    !c.is_ascii() && !c.is_alphanumeric()
}

/// Cuts a text to `max_chars` characters, ending it with an ellipsis when
/// something was dropped.
fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let kept: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", kept.trim_end())
}

/// First non-empty line of a Markdown text without heading markers and leading
/// emoji, at most [`MAX_DESCRIPTION_CHARS`] characters. Empty when the text
/// has no words at all.
fn description(markdown: &str) -> String {
    let line = markdown
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let cleaned = line
        .trim_start_matches(|c: char| c == '#' || c.is_whitespace() || is_decoration(c))
        .trim();
    truncate(cleaned, MAX_DESCRIPTION_CHARS)
}

/// The first candidate text that still has words after cleaning, or a generic
/// label naming the category so the report never carries an empty description.
fn first_description(candidates: &[&str], category: &CommentCategory) -> String {
    candidates
        .iter()
        .copied()
        .map(description)
        .find(|text| !text.is_empty())
        .unwrap_or_else(|| format!("{} finding", category.as_str()))
}

/// One report row before serialisation.
struct Issue<'a> {
    path: String,
    line: usize,
    category: &'a CommentCategory,
    severity: &'a Severity,
    cwe: Option<&'a str>,
    description: String,
}

impl Issue<'_> {
    /// Identity of the issue: everything except the line number, so the
    /// fingerprint survives code moving within the file.
    fn identity(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.path,
            self.category.as_str(),
            self.cwe.unwrap_or(""),
            self.description
        )
    }
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// Serialises the issues. Repeated identical findings in one file get distinct
/// fingerprints (an ordinal is mixed in) because GitLab treats equal
/// fingerprints as one issue.
fn render(issues: Vec<Issue<'_>>) -> Value {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let rows = issues
        .into_iter()
        .map(|issue| {
            let identity = issue.identity();
            let count = seen.entry(identity.clone()).or_default();
            let fingerprint = match *count {
                0 => sha256_hex(&identity),
                n => sha256_hex(&format!("{identity}|{n}")),
            };
            *count += 1;
            json!({
                "type": "issue",
                "check_name": check_name(issue.category, issue.cwe),
                "description": issue.description,
                "categories": [code_climate_category(issue.category)],
                "fingerprint": fingerprint,
                "severity": code_quality_severity(issue.severity),
                "location": {
                    "path": issue.path,
                    "lines": { "begin": issue.line.max(1) }
                }
            })
        })
        .collect();
    Value::Array(rows)
}

/// Converts a review into the GitLab Code Quality report format (array of issues).
pub fn review_to_code_quality(review: &PullRequestReviewOutput) -> Value {
    let mut issues = Vec::with_capacity(
        review.inline_comments.len() + review.pr_summary.unanchored_findings.len(),
    );
    for comment in &review.inline_comments {
        let cwe = comment
            .cwe_id
            .as_deref()
            .map(str::trim)
            .filter(|cwe| !cwe.is_empty());
        issues.push(Issue {
            path: report_path(&comment.file_path),
            line: comment.end_line,
            category: &comment.category,
            severity: &comment.severity,
            cwe,
            description: first_description(
                &[&comment.comment_body, &comment.reasoning_chain],
                &comment.category,
            ),
        });
    }
    for finding in &review.pr_summary.unanchored_findings {
        issues.push(Issue {
            path: report_path(&finding.file_path),
            line: 1,
            category: &finding.category,
            severity: &finding.severity,
            cwe: None,
            description: first_description(&[&finding.summary, &finding.reason], &finding.category),
        });
    }
    render(issues)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{FindingSource, InlineComment, PrSummary, UnanchoredFinding};

    fn comment(
        path: &str,
        end_line: usize,
        category: CommentCategory,
        severity: Severity,
        cwe: Option<&str>,
        body: &str,
    ) -> InlineComment {
        InlineComment {
            file_path: path.into(),
            start_line: end_line.saturating_sub(1),
            end_line,
            category,
            severity,
            confidence_score: 0.9,
            cwe_id: cwe.map(Into::into),
            cve_or_ghsa_id: None,
            reasoning_chain: "The reasoning chain.".into(),
            comment_body: body.into(),
            suggested_code_replacement: None,
            source: FindingSource::Static,
        }
    }

    fn review(
        inline_comments: Vec<InlineComment>,
        unanchored_findings: Vec<UnanchoredFinding>,
    ) -> PullRequestReviewOutput {
        PullRequestReviewOutput {
            pr_summary: PrSummary {
                walkthrough: "w".into(),
                key_changes: vec![],
                modifications: vec![],
                changes_table: vec![],
                risk_score: 5,
                mermaid_blast_radius: None,
                hot_path_alerts: vec![],
                learned_rules_applied: 0,
                notices: vec![],
                skipped_files: vec![],
                unanchored_findings,
                engines: vec![],
                usage: None,
                withdrawn_findings: vec![],
            },
            security_audit_passed: true,
            inline_comments,
            docstrings_to_add: vec![],
            generated_tests: vec![],
        }
    }

    fn fingerprint_of(comment: InlineComment) -> String {
        review_to_code_quality(&review(vec![comment], vec![]))[0]["fingerprint"]
            .as_str()
            .expect("fingerprint is a string")
            .to_string()
    }

    #[test]
    fn exports_inline_comments_and_unanchored_findings() {
        let review = review(
            vec![
                comment(
                    "./src/api.rs",
                    12,
                    CommentCategory::Security,
                    Severity::Critical,
                    Some("CWE-89"),
                    "### ☣️ SQL injection in `load_user` (CWE-89)\nThe id is interpolated.\n",
                ),
                comment(
                    "src/worker.rs",
                    0,
                    CommentCategory::Concurrency,
                    Severity::Medium,
                    None,
                    "Lock held across an await point",
                ),
            ],
            vec![UnanchoredFinding {
                file_path: "src/lib.rs".into(),
                category: CommentCategory::Bug,
                severity: Severity::High,
                summary: "Unchecked unwrap on the parsed config".into(),
                reason: "line is not part of the diff".into(),
            }],
        );

        let report = review_to_code_quality(&review);
        let issues = report.as_array().expect("report is an array");
        assert_eq!(issues.len(), 3);

        assert_eq!(issues[0]["type"], "issue");
        assert_eq!(issues[0]["check_name"], "SECURITY/CWE-89");
        assert_eq!(
            issues[0]["description"],
            "SQL injection in `load_user` (CWE-89)"
        );
        assert_eq!(issues[0]["severity"], "blocker");
        assert_eq!(issues[0]["categories"][0], "Security");
        assert_eq!(issues[0]["location"]["path"], "src/api.rs");
        assert_eq!(issues[0]["location"]["lines"]["begin"], 12);

        assert_eq!(issues[1]["check_name"], "CONCURRENCY");
        assert_eq!(issues[1]["description"], "Lock held across an await point");
        assert_eq!(issues[1]["severity"], "major");
        assert_eq!(
            issues[1]["location"]["lines"]["begin"], 1,
            "line 0 is clamped to 1"
        );

        assert_eq!(issues[2]["check_name"], "BUG");
        assert_eq!(
            issues[2]["description"],
            "Unchecked unwrap on the parsed config"
        );
        assert_eq!(issues[2]["severity"], "critical");
        assert_eq!(issues[2]["location"]["path"], "src/lib.rs");
        assert_eq!(issues[2]["location"]["lines"]["begin"], 1);

        for issue in issues {
            assert_eq!(issue["fingerprint"].as_str().map(str::len), Some(64));
        }
    }

    #[test]
    fn fingerprints_are_deterministic_and_ignore_line_moves() {
        let original = comment(
            "src/a.rs",
            10,
            CommentCategory::Security,
            Severity::High,
            Some("CWE-79"),
            "Reflected XSS",
        );
        let moved = comment(
            "src/a.rs",
            42,
            CommentCategory::Security,
            Severity::High,
            Some("CWE-79"),
            "Reflected XSS",
        );
        assert_eq!(
            fingerprint_of(original.clone()),
            fingerprint_of(original.clone())
        );
        assert_eq!(fingerprint_of(original), fingerprint_of(moved));
    }

    #[test]
    fn fingerprints_differ_between_files_and_repeated_findings() {
        let in_a = comment(
            "src/a.rs",
            10,
            CommentCategory::Bug,
            Severity::Low,
            None,
            "Unchecked unwrap",
        );
        let in_b = comment(
            "src/b.rs",
            10,
            CommentCategory::Bug,
            Severity::Low,
            None,
            "Unchecked unwrap",
        );
        assert_ne!(fingerprint_of(in_a.clone()), fingerprint_of(in_b));

        let twice = review(vec![in_a.clone(), in_a], vec![]);
        let first = review_to_code_quality(&twice);
        let second = review_to_code_quality(&twice);
        assert_ne!(
            first[0]["fingerprint"], first[1]["fingerprint"],
            "identical findings in one file stay distinct issues"
        );
        assert_eq!(first, second, "and the ordinals are deterministic");
    }

    #[test]
    fn severities_map_onto_code_climate_levels() {
        let levels = [
            (Severity::Critical, "blocker"),
            (Severity::High, "critical"),
            (Severity::Medium, "major"),
            (Severity::Low, "minor"),
        ];
        for (severity, expected) in levels {
            let review = review(
                vec![comment(
                    "src/a.rs",
                    1,
                    CommentCategory::Performance,
                    severity,
                    None,
                    "Allocation in a loop",
                )],
                vec![],
            );
            assert_eq!(review_to_code_quality(&review)[0]["severity"], expected);
        }
    }

    #[test]
    fn descriptions_are_cleaned_capped_and_never_empty() {
        assert_eq!(
            description("\n\n  ## ⚠️ Hard-coded credential (CWE-798)\nmore text"),
            "Hard-coded credential (CWE-798)"
        );
        assert_eq!(description("**Bold** start"), "**Bold** start");
        assert_eq!(
            description("Übergabe ohne Prüfung"),
            "Übergabe ohne Prüfung"
        );

        let long = "x".repeat(300);
        let capped = description(&long);
        assert_eq!(capped.chars().count(), MAX_DESCRIPTION_CHARS);
        assert!(capped.ends_with('…'));

        let only_emoji = review(
            vec![comment(
                "src/a.rs",
                3,
                CommentCategory::Security,
                Severity::Low,
                None,
                "🔒 ⚠️",
            )],
            vec![],
        );
        assert_eq!(
            review_to_code_quality(&only_emoji)[0]["description"],
            "The reasoning chain.",
            "falls back to the reasoning when the body has no words"
        );

        let mut bare = comment(
            "src/a.rs",
            3,
            CommentCategory::Security,
            Severity::Low,
            None,
            "",
        );
        bare.reasoning_chain.clear();
        assert_eq!(
            review_to_code_quality(&review(vec![bare], vec![]))[0]["description"],
            "SECURITY finding"
        );
    }

    #[test]
    fn report_is_a_json_array_even_when_empty() {
        let empty = review_to_code_quality(&review(vec![], vec![]));
        assert_eq!(serde_json::to_string(&empty).unwrap(), "[]");

        let review = review(
            vec![comment(
                "src/a.rs",
                7,
                CommentCategory::Bug,
                Severity::Medium,
                None,
                "Off-by-one in the pager",
            )],
            vec![UnanchoredFinding {
                file_path: "src/b.rs".into(),
                category: CommentCategory::Performance,
                severity: Severity::Low,
                summary: "Quadratic scan".into(),
                reason: "unknown line".into(),
            }],
        );
        let text = serde_json::to_string(&review_to_code_quality(&review)).unwrap();
        let parsed: Vec<Value> = serde_json::from_str(&text).expect("valid JSON array");
        assert_eq!(parsed.len(), 2);
        for issue in &parsed {
            for key in ["description", "check_name", "fingerprint", "severity"] {
                assert!(issue[key].is_string(), "{key} missing in {issue}");
            }
            assert!(issue["location"]["path"].is_string());
            assert!(issue["location"]["lines"]["begin"].is_u64());
        }
    }
}
