//! SARIF 2.1.0 export of a review, ready for GitHub Code Scanning
//! (`github/codeql-action/upload-sarif`) or any other SARIF consumer.

use crate::models::{CommentCategory, PullRequestReviewOutput, Severity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SARIF_SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

fn level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// GitHub maps this CVSS-like score onto its severity badges for security rules.
fn security_severity(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
    }
}

fn rule_id(category: &CommentCategory, severity: &Severity) -> String {
    format!(
        "altanix/{}.{}",
        category.as_str().to_ascii_lowercase(),
        severity.as_str().to_ascii_lowercase()
    )
}

fn rule_description(category: &CommentCategory) -> &'static str {
    match category {
        CommentCategory::Security => "Security vulnerability or insecure data flow",
        CommentCategory::Bug => "Defect that produces wrong behaviour on realistic input",
        CommentCategory::Performance => "Performance problem on a hot path",
        CommentCategory::Concurrency => "Race condition, deadlock or lock held across I/O",
        CommentCategory::LogicError => "Logic error or architectural contract violation",
        CommentCategory::DataScaleRisk => "Unbounded query, N+1 access or unbounded memory growth",
        CommentCategory::I18n => "Missing translation or hard-coded user-facing text",
        CommentCategory::ComponentReuse => "Reusable component or design token bypassed",
        CommentCategory::ArchitecturePattern => "Layering or architecture pattern violation",
    }
}

fn fingerprint(path: &str, line: usize, category: &CommentCategory, body: &str) -> String {
    let prefix: String = body.chars().take(80).collect();
    let digest = Sha256::digest(format!("{path}:{line}:{}:{prefix}", category.as_str()).as_bytes());
    hex::encode(digest)
}

fn sarif_uri(path: &str) -> String {
    let mut uri = path.replace('\\', "/");
    while let Some(rest) = uri.strip_prefix("./") {
        uri = rest.to_string();
    }
    uri.trim_start_matches('/').to_string()
}

/// Converts a review into a SARIF 2.1.0 document.
pub fn review_to_sarif(
    review: &PullRequestReviewOutput,
    tool_version: &str,
    information_uri: &str,
) -> Value {
    let mut rules: BTreeMap<String, (usize, Value)> = BTreeMap::new();
    let mut results = Vec::new();

    for comment in &review.inline_comments {
        let id = rule_id(&comment.category, &comment.severity);
        let next_index = rules.len();
        let (index, _) = rules.entry(id.clone()).or_insert_with(|| {
            let mut properties = json!({
                "tags": [comment.category.as_str().to_ascii_lowercase(), comment.severity.as_str().to_ascii_lowercase()],
                "precision": "high",
            });
            if comment.category == CommentCategory::Security {
                if let Some(t) = properties["tags"]
                    .as_array_mut() { t.push(json!("security")) }
                properties["security-severity"] = json!(security_severity(&comment.severity));
            }
            (
                next_index,
                json!({
                    "id": id,
                    "name": format!("{}{}", comment.category.as_str(), comment.severity.as_str()),
                    "shortDescription": { "text": rule_description(&comment.category) },
                    "fullDescription": { "text": format!("{} ({} severity).", rule_description(&comment.category), comment.severity.as_str()) },
                    "helpUri": information_uri,
                    "defaultConfiguration": { "level": level(&comment.severity) },
                    "properties": properties,
                }),
            )
        });

        let mut message = comment.comment_body.trim().to_string();
        if message.is_empty() {
            message = comment.reasoning_chain.trim().to_string();
        }
        if let Some(suggestion) = &comment.suggested_code_replacement
            && !suggestion.trim().is_empty()
        {
            message.push_str("\n\nSuggested fix:\n");
            message.push_str(suggestion.trim());
        }

        let mut properties = json!({
            "confidence": comment.confidence_score,
            "category": comment.category.as_str(),
            "severity": comment.severity.as_str(),
            "source": comment.source.as_str(),
        });
        if let Some(cwe) = &comment.cwe_id {
            properties["cwe"] = json!(cwe);
        }
        if let Some(cve) = &comment.cve_or_ghsa_id {
            properties["advisory"] = json!(cve);
        }

        results.push(json!({
            "ruleId": id,
            "ruleIndex": index,
            "level": level(&comment.severity),
            "message": { "text": message, "markdown": comment.comment_body },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": sarif_uri(&comment.file_path), "uriBaseId": "%SRCROOT%" },
                    "region": {
                        "startLine": comment.start_line.max(1),
                        "endLine": comment.end_line.max(comment.start_line.max(1)),
                    }
                }
            }],
            "partialFingerprints": {
                "altanix/v1": fingerprint(&comment.file_path, comment.end_line, &comment.category, &comment.comment_body)
            },
            "properties": properties,
        }));
    }

    let mut rule_list: Vec<(usize, Value)> = rules.into_values().collect();
    rule_list.sort_by_key(|(index, _)| *index);
    let rule_values: Vec<Value> = rule_list.into_iter().map(|(_, v)| v).collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Altanix",
                    "semanticVersion": tool_version,
                    "informationUri": information_uri,
                    "rules": rule_values,
                }
            },
            "columnKind": "utf16CodeUnits",
            "invocations": [{ "executionSuccessful": true }],
            "properties": {
                "riskScore": review.pr_summary.risk_score,
                "securityAuditPassed": review.security_audit_passed,
                "notices": review.pr_summary.notices,
            },
            "results": results,
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{FindingSource, InlineComment, PrSummary};

    #[test]
    fn exports_rules_results_and_fingerprints() {
        let review = PullRequestReviewOutput {
            pr_summary: PrSummary {
                walkthrough: "w".into(),
                key_changes: vec![],
                modifications: vec![],
                changes_table: vec![],
                risk_score: 7,
                mermaid_blast_radius: None,
                hot_path_alerts: vec![],
                learned_rules_applied: 0,
                notices: vec!["LLM skipped".into()],
                skipped_files: vec![],
                unanchored_findings: vec![],
                engines: vec![],
                usage: None,
                withdrawn_findings: Vec::new(),
            },
            security_audit_passed: false,
            inline_comments: vec![
                InlineComment {
                    file_path: "./src/api.rs".into(),
                    start_line: 10,
                    end_line: 12,
                    category: CommentCategory::Security,
                    severity: Severity::Critical,
                    confidence_score: 0.9,
                    cwe_id: Some("CWE-89".into()),
                    cve_or_ghsa_id: None,
                    reasoning_chain: "r".into(),
                    comment_body: "SQL injection".into(),
                    suggested_code_replacement: Some("query(\"...\", &[id])".into()),
                    source: FindingSource::Static,
                },
                InlineComment {
                    file_path: "src/api.rs".into(),
                    start_line: 0,
                    end_line: 0,
                    category: CommentCategory::Security,
                    severity: Severity::Critical,
                    confidence_score: 0.9,
                    cwe_id: None,
                    cve_or_ghsa_id: None,
                    reasoning_chain: "r".into(),
                    comment_body: "second".into(),
                    suggested_code_replacement: None,
                    source: FindingSource::Llm,
                },
            ],
            docstrings_to_add: vec![],
            generated_tests: vec![],
        };

        let sarif = review_to_sarif(&review, "0.1.0", "https://example.com");
        assert_eq!(sarif["version"], "2.1.0");
        let run = &sarif["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "same category+severity share a rule");
        assert_eq!(rules[0]["id"], "altanix/security.critical");
        assert_eq!(rules[0]["properties"]["security-severity"], "9.5");

        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/api.rs"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            10
        );
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert!(
            results[0]["message"]["text"]
                .as_str()
                .unwrap()
                .contains("Suggested fix")
        );
        assert_eq!(results[0]["properties"]["cwe"], "CWE-89");
        assert_ne!(
            results[0]["partialFingerprints"]["altanix/v1"],
            results[1]["partialFingerprints"]["altanix/v1"]
        );
    }
}
