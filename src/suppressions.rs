//! Deliberate silencing of findings, the way other SAST tools allow it:
//! an inline `altanix-ignore` marker in the code and a baseline file of
//! findings accepted when Altanix was adopted in an existing repository.
//!
//! Marker grammar (any comment syntax, matched as a substring):
//!
//! ```text
//! // altanix-ignore                          suppress every finding on this line
//! // altanix-ignore: CWE-89, SECURITY        only the listed CWE ids or categories
//! // altanix-ignore-next-line: BUG -- why    same for the following line, with a justification
//! ```

use crate::diff_parser::FileDiff;
use crate::models::{CommentCategory, InlineComment};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const MARKER: &str = "altanix-ignore";
pub const DEFAULT_BASELINE_FILE: &str = ".altanix-baseline.json";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Marker {
    next_line: bool,
    /// Upper-cased CWE ids or category names; empty means "everything".
    filters: Vec<String>,
    justification: Option<String>,
}

fn parse_marker(line: &str) -> Option<Marker> {
    let idx = line.find(MARKER)?;
    let rest = &line[idx + MARKER.len()..];
    let (next_line, rest) = match rest.strip_prefix("-next-line") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    // Stop at a closing comment token so `/* altanix-ignore */ code` works.
    let rest = rest.split("*/").next().unwrap_or("");
    let rest = rest.split("-->").next().unwrap_or("");
    let (spec, justification) = match rest.split_once("--") {
        Some((a, b)) => (a, Some(b.trim().to_string()).filter(|j| !j.is_empty())),
        None => (rest, None),
    };
    let spec = spec.trim().trim_start_matches(':').trim();
    let filters = spec
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_uppercase())
        .collect();
    Some(Marker {
        next_line,
        filters,
        justification,
    })
}

fn marker_applies(marker: &Marker, comment: &InlineComment) -> bool {
    if marker.filters.is_empty() {
        return true;
    }
    let category = comment.category.as_str().to_ascii_uppercase();
    let cwe = comment.cwe_id.as_deref().map(|c| c.to_ascii_uppercase());
    marker.filters.iter().any(|f| {
        if f.starts_with("CWE-") {
            // A CWE token matches only that exact weakness.
            cwe.as_deref() == Some(f.as_str())
        } else {
            f == &category || CommentCategory::parse_loose(f).is_some_and(|c| c == comment.category)
        }
    })
}

/// The new-side text of every line in the diff, for marker lookups.
pub struct DiffText {
    lines: HashMap<(String, usize), String>,
}

impl DiffText {
    pub fn build(files: &[FileDiff]) -> Self {
        let mut lines = HashMap::new();
        for file in files {
            if file.is_deleted {
                continue;
            }
            for hunk in &file.hunks {
                for line in &hunk.lines {
                    if let Some(n) = line.new_lineno
                        && line.origin != '-'
                    {
                        lines.insert((file.new_path.clone(), n), line.content.clone());
                    }
                }
            }
        }
        Self { lines }
    }

    /// Why the finding is suppressed by an inline marker, if it is.
    pub fn suppression(&self, comment: &InlineComment) -> Option<String> {
        let mut candidates = vec![comment.end_line];
        if comment.start_line != comment.end_line {
            candidates.push(comment.start_line);
        }
        for line in candidates {
            // A marker on the line itself.
            if let Some(text) = self.lines.get(&(comment.file_path.clone(), line))
                && let Some(marker) = parse_marker(text)
                && !marker.next_line
                && marker_applies(&marker, comment)
            {
                return Some(describe(&marker, line));
            }
            // A `-next-line` marker on the previous line.
            if line > 1
                && let Some(text) = self.lines.get(&(comment.file_path.clone(), line - 1))
                && let Some(marker) = parse_marker(text)
                && marker.next_line
                && marker_applies(&marker, comment)
            {
                return Some(describe(&marker, line - 1));
            }
        }
        None
    }
}

fn describe(marker: &Marker, line: usize) -> String {
    match &marker.justification {
        Some(j) => format!("{MARKER} on line {line}: {j}"),
        None => format!("{MARKER} on line {line}"),
    }
}

/// Stable identity of a finding across runs: path, category, CWE and the
/// headline with digits removed, so a finding keeps matching when lines move.
pub fn signature(comment: &InlineComment) -> String {
    let headline = comment
        .comment_body
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim_start_matches('#')
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_ascii_digit())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{}|{}|{}|{}",
        comment.file_path,
        comment.category.as_str(),
        comment.cwe_id.as_deref().unwrap_or("-"),
        headline
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub signature: String,
    pub file_path: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaselineFile {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated_at: Option<String>,
    #[serde(default)]
    findings: Vec<BaselineEntry>,
}

/// Findings accepted as known; they are not reported again.
#[derive(Debug, Default)]
pub struct Baseline {
    signatures: HashSet<String>,
    pub path: Option<PathBuf>,
}

#[allow(clippy::len_without_is_empty)]
impl Baseline {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read baseline {}: {e}", path.display()))?;
        let file: BaselineFile = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("invalid baseline {}: {e}", path.display()))?;
        anyhow::ensure!(
            file.version == 1,
            "unsupported baseline version {} in {}",
            file.version,
            path.display()
        );
        Ok(Self {
            signatures: file.findings.into_iter().map(|f| f.signature).collect(),
            path: Some(path.to_path_buf()),
        })
    }

    /// Writes the findings as the new baseline; returns how many were written.
    pub fn save(path: &Path, comments: &[InlineComment]) -> anyhow::Result<usize> {
        let mut seen = HashSet::new();
        let mut findings: Vec<BaselineEntry> = comments
            .iter()
            .filter_map(|c| {
                let signature = signature(c);
                seen.insert(signature.clone()).then(|| BaselineEntry {
                    signature,
                    file_path: c.file_path.clone(),
                    category: c.category.as_str().to_string(),
                    cwe_id: c.cwe_id.clone(),
                    title: c
                        .comment_body
                        .lines()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("")
                        .trim_start_matches('#')
                        .trim()
                        .chars()
                        .take(160)
                        .collect(),
                })
            })
            .collect();
        findings.sort_by(|a, b| a.signature.cmp(&b.signature));
        let file = BaselineFile {
            version: 1,
            generated_at: Some(chrono::Utc::now().to_rfc3339()),
            findings,
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, format!("{}\n", serde_json::to_string_pretty(&file)?))?;
        Ok(file.findings.len())
    }

    pub fn contains(&self, comment: &InlineComment) -> bool {
        self.signatures.contains(&signature(comment))
    }

    /// Number of known findings.
    pub fn len(&self) -> usize {
        self.signatures.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;
    use crate::models::{FindingSource, Severity};

    fn comment(
        file: &str,
        line: usize,
        category: CommentCategory,
        cwe: Option<&str>,
        body: &str,
    ) -> InlineComment {
        InlineComment {
            file_path: file.to_string(),
            start_line: line,
            end_line: line,
            category,
            severity: Severity::High,
            confidence_score: 0.9,
            cwe_id: cwe.map(str::to_string),
            cve_or_ghsa_id: None,
            reasoning_chain: String::new(),
            comment_body: body.to_string(),
            suggested_code_replacement: None,
            source: FindingSource::Static,
        }
    }

    #[test]
    fn markers_are_parsed_with_filters_and_justifications() {
        let m =
            parse_marker("    db.query(q); // altanix-ignore: CWE-89, bug -- validated upstream")
                .unwrap();
        assert!(!m.next_line);
        assert_eq!(m.filters, vec!["CWE-89", "BUG"]);
        assert_eq!(m.justification.as_deref(), Some("validated upstream"));
        let m = parse_marker("# altanix-ignore-next-line").unwrap();
        assert!(m.next_line && m.filters.is_empty() && m.justification.is_none());
        let m = parse_marker("/* altanix-ignore: security */ let x = 1;").unwrap();
        assert_eq!(m.filters, vec!["SECURITY"]);
        assert!(parse_marker("let altanix = ignore;").is_none());
    }

    #[test]
    fn inline_markers_suppress_matching_findings_only() {
        let diff = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,4 +1,5 @@\n+let a = 1; // altanix-ignore: CWE-89\n+// altanix-ignore-next-line -- legacy\n+let b = 2;\n+let c = 3;\n+let d = 4; // altanix-ignore\n";
        let text = DiffText::build(&DiffParser::parse(diff));
        let sqli = comment(
            "src/a.rs",
            1,
            CommentCategory::Security,
            Some("CWE-89"),
            "### SQL injection",
        );
        assert!(text.suppression(&sqli).is_some());
        let other_cwe = comment(
            "src/a.rs",
            1,
            CommentCategory::Security,
            Some("CWE-78"),
            "### Command injection",
        );
        assert!(
            text.suppression(&other_cwe).is_none(),
            "the filter names a different CWE"
        );
        let next = comment("src/a.rs", 3, CommentCategory::Bug, None, "### Off by one");
        assert_eq!(
            text.suppression(&next).as_deref(),
            Some("altanix-ignore on line 2: legacy")
        );
        let unmarked = comment("src/a.rs", 4, CommentCategory::Bug, None, "### Something");
        assert!(text.suppression(&unmarked).is_none());
        let everything = comment(
            "src/a.rs",
            5,
            CommentCategory::Performance,
            None,
            "### Alloc in loop",
        );
        assert!(text.suppression(&everything).is_some());
        let other_file = comment(
            "src/b.rs",
            5,
            CommentCategory::Performance,
            None,
            "### Alloc in loop",
        );
        assert!(text.suppression(&other_file).is_none());
    }

    #[test]
    fn signatures_ignore_line_numbers_in_titles_and_baseline_round_trips() {
        let a = comment(
            "src/a.rs",
            10,
            CommentCategory::Security,
            Some("CWE-89"),
            "### ☣️ Untrusted data reaches a sink (line 10)",
        );
        let b = comment(
            "src/a.rs",
            42,
            CommentCategory::Security,
            Some("CWE-89"),
            "### ☣️ Untrusted data reaches a sink (line 42)",
        );
        assert_eq!(signature(&a), signature(&b));
        let c = comment(
            "src/a.rs",
            42,
            CommentCategory::Bug,
            None,
            "### ☣️ Untrusted data reaches a sink (line 42)",
        );
        assert_ne!(signature(&a), signature(&c));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join(".altanix-baseline.json");
        assert_eq!(
            Baseline::save(&path, &[a.clone(), b.clone(), c.clone()]).unwrap(),
            2
        );
        let loaded = Baseline::load(&path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&b) && loaded.contains(&c));
        let d = comment("src/other.rs", 1, CommentCategory::Bug, None, "### New");
        assert!(!loaded.contains(&d));
        assert!(Baseline::load(&dir.path().join("missing.json")).is_err());
    }
}
