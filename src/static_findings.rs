//! Turns the results of the deterministic analyzers (taint flows, concurrency
//! hazards, AI-slop guard) into regular inline findings, so they travel through
//! the same noise filter, line anchoring, GitHub review, JSON, HTML and SARIF
//! outputs as the model's findings. Every finding carries
//! [`FindingSource::Static`] so readers can tell it apart.

use crate::ai_guard::{AiCodeGuard, AiGuardFinding, AiGuardKind};
use crate::deadlock_detector::{ConcurrencyHazard, ConcurrencyHazardKind, DeadlockDetector};
use crate::diff_parser::FileDiff;
use crate::language::pick;
use crate::models::{CommentCategory, FindingSource, InlineComment, Severity};
use crate::taint_analysis::{TaintAnalyzer, TaintVulnerability};

fn severity_from_str(value: &str) -> Severity {
    Severity::parse_loose(value).unwrap_or(Severity::Medium)
}

pub fn taint_to_comment(v: &TaintVulnerability, language: &str) -> InlineComment {
    let trace = v
        .propagation_trace
        .iter()
        .map(|step| format!("- {step}"))
        .collect::<Vec<_>>()
        .join("\n");
    let heading = pick(
        language,
        "Niezaufane dane docierają do niebezpiecznego ujścia",
        "Nicht vertrauenswürdige Daten erreichen eine gefährliche Senke",
        "Untrusted data reaches a dangerous sink",
    );
    let trace_label = pick(
        language,
        "Ścieżka propagacji",
        "Ausbreitungspfad",
        "Propagation trace",
    );
    let fix_label = pick(language, "Zalecenie", "Empfehlung", "Recommendation");
    let verify = pick(
        language,
        "Wynik deterministycznej analizy przepływu danych (bez LLM). Sprawdź, czy wartość jest walidowana poza pokazanym fragmentem.",
        "Ergebnis der deterministischen Datenflussanalyse (ohne LLM). Prüfen Sie, ob der Wert außerhalb des gezeigten Ausschnitts validiert wird.",
        "Result of the deterministic data-flow analyzer (no LLM involved). Check whether the value is validated outside the shown snippet.",
    );
    InlineComment {
        file_path: v.file_path.clone(),
        start_line: v.line_number,
        end_line: v.line_number,
        category: CommentCategory::Security,
        severity: severity_from_str(&v.severity),
        confidence_score: if v.severity == "HIGH" { 0.86 } else { 0.80 },
        cwe_id: Some(v.cwe_id.clone()),
        cve_or_ghsa_id: None,
        reasoning_chain: v.description.clone(),
        comment_body: format!(
            "### ☣️ {heading} ({})\n{}\n\n**{trace_label}:**\n{trace}\n\n**{fix_label}:** {}\n\n<sub>{verify}</sub>",
            v.cwe_id, v.description, v.suggested_sanitizer
        ),
        suggested_code_replacement: None,
        source: FindingSource::Static,
    }
}

pub fn hazard_to_comment(h: &ConcurrencyHazard, language: &str) -> InlineComment {
    let heading = match h.hazard_kind {
        ConcurrencyHazardKind::LockOrderInversion => pick(
            language,
            "Inwersja kolejności blokad",
            "Invertierte Sperrreihenfolge",
            "Lock order inversion",
        ),
        ConcurrencyHazardKind::SyncMutexAcrossAwait => pick(
            language,
            "Synchroniczna blokada trzymana przez `.await`",
            "Synchrone Sperre über `.await` gehalten",
            "Synchronous lock held across `.await`",
        ),
        ConcurrencyHazardKind::AsyncMutexHeldAcrossAwait => pick(
            language,
            "Blokada async trzymana podczas operacji I/O",
            "Async-Sperre während I/O gehalten",
            "Async lock held across an I/O await",
        ),
        ConcurrencyHazardKind::DoubleLockingSelf => pick(
            language,
            "Ponowne zajęcie tej samej blokady",
            "Erneutes Sperren derselben Sperre",
            "Lock re-acquired while still held",
        ),
    };
    let fix_label = pick(language, "Naprawa", "Behebung", "Fix");
    let verify = pick(
        language,
        "Wynik deterministycznego detektora współbieżności (bez LLM).",
        "Ergebnis des deterministischen Nebenläufigkeitsdetektors (ohne LLM).",
        "Result of the deterministic concurrency analyzer (no LLM involved).",
    );
    InlineComment {
        file_path: h.file_path.clone(),
        start_line: h.line_number,
        end_line: h.line_number,
        category: CommentCategory::Concurrency,
        severity: severity_from_str(&h.severity),
        confidence_score: match h.hazard_kind {
            ConcurrencyHazardKind::DoubleLockingSelf
            | ConcurrencyHazardKind::SyncMutexAcrossAwait => 0.88,
            ConcurrencyHazardKind::LockOrderInversion => 0.84,
            ConcurrencyHazardKind::AsyncMutexHeldAcrossAwait => 0.80,
        },
        cwe_id: Some("CWE-833".to_string()),
        cve_or_ghsa_id: None,
        reasoning_chain: h.description.clone(),
        comment_body: format!(
            "### 🔒 {heading}\n{}\n\n**{fix_label}:** {}\n\n<sub>{verify}</sub>",
            h.description, h.remediation
        ),
        suggested_code_replacement: None,
        source: FindingSource::Static,
    }
}

pub fn ai_guard_to_comment(f: &AiGuardFinding, language: &str) -> InlineComment {
    let (category, severity, confidence, cwe) = match f.kind {
        AiGuardKind::HardcodedSecret => (
            CommentCategory::Security,
            Severity::Critical,
            0.90,
            Some("CWE-798"),
        ),
        AiGuardKind::SlopsquattingTyposquat => (
            CommentCategory::Security,
            Severity::High,
            0.82,
            Some("CWE-1357"),
        ),
        AiGuardKind::SlopsquattingPhantomPackage => (
            CommentCategory::Security,
            Severity::High,
            0.90,
            Some("CWE-1357"),
        ),
        AiGuardKind::VacuousTest => (CommentCategory::Bug, Severity::Medium, 0.90, None),
        AiGuardKind::SwallowedError => (
            CommentCategory::Bug,
            Severity::Medium,
            0.85,
            Some("CWE-390"),
        ),
        AiGuardKind::PlaceholderStub => (CommentCategory::Bug, Severity::Medium, 0.90, None),
    };
    let fix_label = pick(language, "Naprawa", "Behebung", "Fix");
    let verify = pick(
        language,
        "Wynik deterministycznego skanera AI-Code Guard (bez LLM).",
        "Ergebnis des deterministischen AI-Code-Guard-Scanners (ohne LLM).",
        "Result of the deterministic AI-code guard (no LLM involved).",
    );
    InlineComment {
        file_path: f.file_path.clone(),
        start_line: f.line,
        end_line: f.line,
        category,
        severity,
        confidence_score: confidence,
        cwe_id: cwe.map(str::to_string),
        cve_or_ghsa_id: None,
        reasoning_chain: f.details.clone(),
        comment_body: format!(
            "### 🤖 {}\n{}\n\n**{fix_label}:** {}\n\n<sub>{verify}</sub>",
            f.title, f.details, f.remediation
        ),
        suggested_code_replacement: None,
        source: FindingSource::Static,
    }
}

/// Runs every deterministic analyzer over the reviewable files.
pub fn collect(files: &[FileDiff], language: &str) -> Vec<InlineComment> {
    let mut out = Vec::new();
    for v in TaintAnalyzer::analyze_diff(files) {
        out.push(taint_to_comment(&v, language));
    }
    for h in DeadlockDetector::analyze_diff(files) {
        out.push(hazard_to_comment(&h, language));
    }
    for f in AiCodeGuard::analyze_diff(files).findings {
        out.push(ai_guard_to_comment(&f, language));
    }
    out
}

/// Drops candidates that duplicate an existing finding (same file, same
/// category, within two lines). Model findings win because they usually carry
/// a richer explanation; the static result still raises confidence implicitly.
pub fn dedup_against(
    existing: &[InlineComment],
    candidates: Vec<InlineComment>,
) -> Vec<InlineComment> {
    candidates
        .into_iter()
        .filter(|c| {
            !existing.iter().any(|e| {
                // Two weaknesses with different CWE ids on the same line are both worth
                // reporting (a hardcoded credential next to an injection, for example).
                let same_weakness = match (&e.cwe_id, &c.cwe_id) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => true,
                };
                e.file_path == c.file_path
                    && e.category == c.category
                    && same_weakness
                    && e.end_line.abs_diff(c.end_line) <= 2
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    #[test]
    fn collects_static_findings_with_static_source() {
        let diff = "diff --git a/src/api.rs b/src/api.rs\n--- a/src/api.rs\n+++ b/src/api.rs\n@@ -1,2 +1,6 @@ pub async fn handle(req: Request) {\n+    let user = req.query(\"u\");\n+    db.query(&format!(\"SELECT {}\", user)).await;\n+    let token = \"ghp_1234567890abcdefghijklmnopqrstuvwxyz\";\n+    assert!(true);\n }\n";
        let files = DiffParser::parse(diff);
        let findings = collect(&files, "en");
        assert!(findings.len() >= 3, "{findings:?}");
        assert!(findings.iter().all(|f| f.source == FindingSource::Static));
        assert!(
            findings
                .iter()
                .any(|f| f.category == CommentCategory::Security
                    && f.cwe_id.as_deref() == Some("CWE-89"))
        );
        assert!(findings.iter().any(|f| f.severity == Severity::Critical && f.cwe_id.as_deref() == Some("CWE-798")));
        let pl = collect(&files, "pl");
        assert!(
            pl.iter()
                .any(|f| f.comment_body.contains("Ścieżka propagacji"))
        );
    }

    #[test]
    fn dedup_drops_nearby_same_category_findings() {
        let diff = "diff --git a/src/api.rs b/src/api.rs\n--- a/src/api.rs\n+++ b/src/api.rs\n@@ -1,2 +1,4 @@\n+    let user = req.query(\"u\");\n+    db.query(&format!(\"SELECT {}\", user)).await;\n";
        let files = DiffParser::parse(diff);
        let statics = collect(&files, "en");
        assert_eq!(statics.len(), 1);
        let mut existing = statics[0].clone();
        existing.source = FindingSource::Llm;
        existing.end_line += 1;
        assert!(dedup_against(&[existing], statics.clone()).is_empty());
        let mut other = statics[0].clone();
        other.category = CommentCategory::Bug;
        assert_eq!(dedup_against(&[other], statics.clone()).len(), 1);
        // Same category and line, but a different weakness: both are reported.
        let mut different_cwe = statics[0].clone();
        different_cwe.source = FindingSource::Llm;
        different_cwe.cwe_id = Some("CWE-798".to_string());
        assert_eq!(dedup_against(&[different_cwe], statics.clone()).len(), 1);
        // A model finding without a CWE on the same line still counts as the same issue.
        let mut no_cwe = statics[0].clone();
        no_cwe.source = FindingSource::Llm;
        no_cwe.cwe_id = None;
        assert!(dedup_against(&[no_cwe], statics).is_empty());
    }
}
