//! Analyzer corpus.
//!
//! Every `tests/fixtures/analyzers/<name>.diff` is pushed through the full
//! pipeline without a model and compared with `<name>.expected.json`:
//!
//! ```json
//! {
//!   "must":     [{ "category": "SECURITY", "file": "src/api.rs", "line": 6, "cwe": "CWE-89", "source": "static" }],
//!   "must_not": ["CONCURRENCY"],
//!   "skipped_files": ["Cargo.lock"]
//! }
//! ```
//!
//! True positives and avoided false positives live side by side, so a change to
//! an analyzer shows exactly which real-world shape it gained or lost. Adding a
//! case is the preferred way to report a wrong finding.

use crate::orchestrator::{LlmSettings, ReviewOrchestrator};
use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct Expected {
    must: Vec<ExpectedFinding>,
    must_not: Vec<String>,
    skipped_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedFinding {
    category: String,
    file: String,
    #[serde(default)]
    line: Option<usize>,
    #[serde(default)]
    cwe: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

fn fixtures_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/analyzers")
}

#[tokio::test]
async fn analyzer_corpus_matches_expectations() {
    let orchestrator =
        ReviewOrchestrator::with_settings(None, LlmSettings::none()).with_graph_storage(None);
    let mut entries: Vec<_> = std::fs::read_dir(fixtures_dir())
        .expect("fixtures directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "diff"))
        .collect();
    entries.sort();
    assert!(
        entries.len() >= 10,
        "the corpus lost fixtures: {}",
        entries.len()
    );

    let mut failures = Vec::new();
    for diff_path in &entries {
        let name = diff_path.file_stem().unwrap().to_string_lossy().to_string();
        let diff = std::fs::read_to_string(diff_path).unwrap();
        let expected_path = diff_path.with_file_name(format!("{name}.expected.json"));
        let expected: Expected = serde_json::from_str(
            &std::fs::read_to_string(&expected_path)
                .unwrap_or_else(|_| panic!("missing {}", expected_path.display())),
        )
        .unwrap_or_else(|e| panic!("invalid {}: {e}", expected_path.display()));

        let review = orchestrator
            .run_pipeline_with_options(&diff, "en", 0.80)
            .await
            .unwrap_or_else(|e| panic!("{name}: pipeline failed: {e}"));

        let actual: Vec<String> = review
            .inline_comments
            .iter()
            .map(|c| {
                format!(
                    "{}:{} {} {} {} {}",
                    c.file_path,
                    c.start_line,
                    c.category.as_str(),
                    c.severity.as_str(),
                    c.source.as_str(),
                    c.cwe_id.as_deref().unwrap_or("-")
                )
            })
            .collect();

        for want in &expected.must {
            let hit = review.inline_comments.iter().any(|c| {
                c.category.as_str() == want.category
                    && c.file_path == want.file
                    && want.line.is_none_or(|l| c.start_line == l)
                    && want
                        .cwe
                        .as_deref()
                        .is_none_or(|w| c.cwe_id.as_deref() == Some(w))
                    && want
                        .source
                        .as_deref()
                        .is_none_or(|s| c.source.as_str() == s)
            });
            if !hit {
                failures.push(format!(
                    "{name}: expected {} in {}{}{}{} but got: [{}]",
                    want.category,
                    want.file,
                    want.line.map(|l| format!(":{l}")).unwrap_or_default(),
                    want.cwe
                        .as_deref()
                        .map(|c| format!(" {c}"))
                        .unwrap_or_default(),
                    want.source
                        .as_deref()
                        .map(|s| format!(" ({s})"))
                        .unwrap_or_default(),
                    actual.join(" | ")
                ));
            }
        }
        for forbidden in &expected.must_not {
            if let Some(c) = review
                .inline_comments
                .iter()
                .find(|c| c.category.as_str() == forbidden)
            {
                failures.push(format!(
                    "{name}: unexpected {} finding at {}:{} ({})",
                    forbidden,
                    c.file_path,
                    c.start_line,
                    c.comment_body.lines().next().unwrap_or("")
                ));
            }
        }
        for skipped in &expected.skipped_files {
            if !review.pr_summary.skipped_files.iter().any(|s| s == skipped) {
                failures.push(format!(
                    "{name}: expected {skipped} to be skipped, skipped list: {:?}",
                    review.pr_summary.skipped_files
                ));
            }
        }
        assert!(
            review
                .inline_comments
                .iter()
                .all(|c| c.source.as_str() != "llm"),
            "{name}: no LLM findings may appear without a model"
        );
    }

    assert!(
        failures.is_empty(),
        "{} corpus case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
