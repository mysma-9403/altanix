//! Integration with CI runners, GitHub Actions in particular: workflow
//! annotations, the job summary panel and step outputs.

use crate::models::{PullRequestReviewOutput, Severity};
use std::io::Write;

pub fn in_github_actions() -> bool {
    std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| v == "true")
}

/// Escapes a value for the data part of a workflow command.
fn escape_data(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Escapes a value used as a workflow command property.
fn escape_property(value: &str) -> String {
    escape_data(value).replace(':', "%3A").replace(',', "%2C")
}

fn first_meaningful_line(body: &str) -> String {
    body.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .trim_start_matches('#')
        .trim()
        .to_string()
}

/// Returns the workflow command lines for a review.
pub fn annotation_lines(review: &PullRequestReviewOutput) -> Vec<String> {
    let mut lines = Vec::new();
    for c in &review.inline_comments {
        let level = match c.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "notice",
        };
        let title = format!("Altanix {} ({})", c.severity.as_str(), c.category.as_str());
        let message = format!(
            "{}\n\n{}",
            first_meaningful_line(&c.comment_body),
            c.reasoning_chain.trim()
        );
        lines.push(format!(
            "::{level} file={},line={},endLine={},title={}::{}",
            escape_property(&c.file_path),
            c.start_line.max(1),
            c.end_line.max(c.start_line.max(1)),
            escape_property(&title),
            escape_data(message.trim())
        ));
    }
    for u in &review.pr_summary.unanchored_findings {
        lines.push(format!(
            "::warning file={},title={}::{}",
            escape_property(&u.file_path),
            escape_property(&format!(
                "Altanix {} ({}) - unanchored",
                u.severity.as_str(),
                u.category.as_str()
            )),
            escape_data(&format!("{} ({})", u.summary.trim(), u.reason))
        ));
    }
    for n in &review.pr_summary.notices {
        lines.push(format!("::notice title=Altanix::{}", escape_data(n)));
    }
    lines
}

/// Prints workflow annotations. The runner reads commands from both streams,
/// so `to_stderr` keeps stdout clean when it carries the JSON review.
pub fn emit_annotations(review: &PullRequestReviewOutput, to_stderr: bool) {
    for line in annotation_lines(review) {
        if to_stderr {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
}

/// Appends Markdown to the job summary panel when running in GitHub Actions.
pub fn append_step_summary(markdown: &str) -> std::io::Result<bool> {
    let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY").filter(|p| !p.is_empty()) else {
        return Ok(false);
    };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(markdown.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(true)
}

/// Sets a step output (`steps.<id>.outputs.<key>`) when running in GitHub Actions.
pub fn set_output(key: &str, value: &str) -> std::io::Result<bool> {
    let Some(path) = std::env::var_os("GITHUB_OUTPUT").filter(|p| !p.is_empty()) else {
        return Ok(false);
    };
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    if value.contains('\n') {
        let delimiter = format!("ALTANIX_EOF_{}", uuid::Uuid::new_v4().simple());
        writeln!(file, "{key}<<{delimiter}")?;
        writeln!(file, "{value}")?;
        writeln!(file, "{delimiter}")?;
    } else {
        writeln!(file, "{key}={value}")?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CommentCategory, FindingSource, InlineComment, PrSummary};

    #[test]
    fn annotations_are_escaped_and_levelled() {
        let review = PullRequestReviewOutput {
            pr_summary: PrSummary {
                walkthrough: String::new(),
                key_changes: vec![],
                modifications: vec![],
                changes_table: vec![],
                risk_score: 1,
                mermaid_blast_radius: None,
                hot_path_alerts: vec![],
                learned_rules_applied: 0,
                notices: vec!["50% done".into()],
                skipped_files: vec![],
                unanchored_findings: vec![],
                engines: vec![],
                usage: None,
                withdrawn_findings: Vec::new(),
            },
            security_audit_passed: true,
            inline_comments: vec![InlineComment {
                file_path: "src/a,b.rs".into(),
                start_line: 4,
                end_line: 6,
                category: CommentCategory::Bug,
                severity: Severity::Medium,
                confidence_score: 0.9,
                cwe_id: None,
                cve_or_ghsa_id: None,
                reasoning_chain: "because".into(),
                comment_body: "### Title\nline1\nline2".into(),
                suggested_code_replacement: None,
                source: FindingSource::Llm,
            }],
            docstrings_to_add: vec![],
            generated_tests: vec![],
        };
        let lines = annotation_lines(&review);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("::warning file=src/a%2Cb.rs,line=4,endLine=6,title=Altanix MEDIUM (BUG)::Title%0A%0Abecause"));
        assert_eq!(lines[1], "::notice title=Altanix::50%25 done");
    }

    #[test]
    fn outputs_and_summary_are_written_when_env_is_set() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let sum = dir.path().join("summary.md");
        // SAFETY: test-local environment manipulation.
        unsafe {
            std::env::set_var("GITHUB_OUTPUT", &out);
            std::env::set_var("GITHUB_STEP_SUMMARY", &sum);
        }
        assert!(set_output("count", "3").unwrap());
        assert!(set_output("body", "a\nb").unwrap());
        assert!(append_step_summary("# hi").unwrap());
        unsafe {
            std::env::remove_var("GITHUB_OUTPUT");
            std::env::remove_var("GITHUB_STEP_SUMMARY");
        }
        let text = std::fs::read_to_string(out).unwrap();
        assert!(text.contains("count=3"));
        assert!(text.contains("body<<ALTANIX_EOF_"));
        assert!(std::fs::read_to_string(sum).unwrap().contains("# hi"));
        assert!(!set_output("x", "y").unwrap());
    }
}
