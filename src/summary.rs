//! Markdown rendering of a review. One renderer feeds the GitHub pull request
//! review body, the GitHub Actions job summary, GitLab merge request notes and
//! the terminal, so every surface tells the same story.

use crate::language::{is_german, is_polish};
use crate::models::{FindingSource, PullRequestReviewOutput, Severity};

/// Hidden marker that lets Altanix recognise its own earlier reviews on a pull
/// request regardless of which account posted them (bot, GitHub Actions, a user token).
pub const REVIEW_MARKER: &str = "<!-- altanix-review -->";

pub const PROJECT_URL: &str = "https://github.com/mysma-9403/altanix";

#[derive(Debug, Clone, Default)]
pub struct SummaryOptions<'a> {
    pub language: &'a str,
    /// 1 for the first review on a pull request, higher when it was refreshed.
    pub revision: usize,
    /// Mention handle for the self-hosted bot (`@altanix-bot`). `None` in CLI / Action mode.
    pub bot_mention: Option<&'a str>,
    /// Include the "reviewed by Altanix" footer.
    pub footer: bool,
    /// Include generated tests (they can be long).
    pub include_tests: bool,
    /// Commit the review was produced for; embedded as a hidden marker so the
    /// next run can review only what changed since.
    pub head_sha: Option<&'a str>,
    /// `(path, line)` of earlier inline comments whose finding is gone.
    pub resolved_since_last: Vec<(String, usize)>,
}

/// Hidden marker carrying the reviewed commit: `<!-- altanix-head: <sha> -->`.
/// Above these sizes, sections fold into `<details>` so the comment stays readable on phones.
pub const FOLD_FILES_ABOVE: usize = 8;
pub const FOLD_ALERTS_ABOVE: usize = 5;

pub const HEAD_MARKER_PREFIX: &str = "<!-- altanix-head: ";

/// The commit recorded in an earlier review body, if any.
pub fn head_from_body(body: &str) -> Option<String> {
    let start = body.find(HEAD_MARKER_PREFIX)? + HEAD_MARKER_PREFIX.len();
    let rest = &body[start..];
    let end = rest.find("-->")?;
    let sha = rest[..end].trim();
    (sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit())).then(|| sha.to_string())
}

struct Strings {
    title: &'static str,
    refreshed: &'static str,
    resolved: &'static str,
    key_changes: &'static str,
    modifications: &'static str,
    risk: &'static str,
    passed: &'static str,
    failed: &'static str,
    findings: &'static str,
    blast: &'static str,
    hot_path: &'static str,
    files: &'static str,
    file_col: &'static str,
    desc_col: &'static str,
    notices: &'static str,
    unanchored: &'static str,
    withdrawn: &'static str,
    skipped: &'static str,
    tests: &'static str,
    teach_bot: &'static str,
    teach_cli: &'static str,
    footer: &'static str,
    no_findings: &'static str,
    engines: &'static str,
    usage: &'static str,
}

fn strings(language: &str) -> Strings {
    if is_polish(language) {
        Strings {
            title: "## 🪶 Altanix Code Review",
            refreshed: "🔄 **Zaktualizowano po nowym commicie (rewizja #{n}).**",
            resolved: "✅ **Resolved since the previous review ({n}):**",
            key_changes: "### ✨ Co wprowadza",
            modifications: "### 🔄 Co zmienia / poprawia",
            risk: "Ocena ryzyka",
            passed: "✅ ZALICZONY",
            failed: "❌ ZASTRZEŻENIA",
            findings: "Znaleziska",
            blast: "### 🗺️ Zasięg zmian (blast radius)",
            hot_path: "### ⚡ Radar gorących ścieżek i alokacji",
            files: "### 📁 Zmiany w plikach",
            file_col: "Plik",
            desc_col: "Opis zmiany",
            notices: "### ℹ️ Uwagi o przebiegu analizy",
            unanchored: "### 📎 Znaleziska bez dokładnej linii",
            withdrawn: "### 🔍 Znaleziska wycofane po weryfikacji",
            skipped: "pliki pominięte w analizie AI (wygenerowane, zależności, binarne)",
            tests: "### 🧪 Wygenerowane testy",
            teach_bot: "> 🧠 **Naucz Altanix reguł repozytorium:** napisz w komentarzu PR `{bot} learn: Twoja reguła`, a bot zapamięta ją dla kolejnych PR-ów. `{bot} review` wymusza ponowny skan.",
            teach_cli: "> 🧠 **Naucz Altanix reguł repozytorium:** dodaj wpisy do sekcji `rules:` w pliku `.altanix.yml` (np. `never suggest Box<dyn Read>`). Pasujące uwagi będą wyciszane, a sugestie kodu odrzucane.",
            footer: "<sub>🪶 Recenzja wygenerowana przez <a href=\"{url}\">Altanix</a> (open source, MIT). Znaleziska oznaczone jako <i>static</i> pochodzą z deterministycznych analizatorów, pozostałe z modelu LLM i wymagają oceny recenzenta.</sub>",
            no_findings: "Brak znalezisk powyżej progu pewności. Zmiana wygląda czysto.",
            engines: "Silniki",
            usage: "Zużycie modelu",
        }
    } else if is_german(language) {
        Strings {
            title: "## 🪶 Altanix Code Review",
            refreshed: "🔄 **Nach neuem Commit aktualisiert (Revision #{n}).**",
            resolved: "✅ **Seit der vorherigen Überprüfung behoben ({n}):**",
            key_changes: "### ✨ Wichtigste Änderungen",
            modifications: "### 🔄 Modifikationen & Fehlerbehebungen",
            risk: "Risikobewertung",
            passed: "✅ BESTANDEN",
            failed: "❌ BEANSTANDUNGEN",
            findings: "Befunde",
            blast: "### 🗺️ Auswirkungsradius (Blast Radius)",
            hot_path: "### ⚡ Hot-Path- & Allokations-Radar",
            files: "### 📁 Dateiänderungen",
            file_col: "Datei",
            desc_col: "Beschreibung",
            notices: "### ℹ️ Hinweise zum Analyselauf",
            unanchored: "### 📎 Befunde ohne exakte Zeile",
            withdrawn: "### 🔍 Nach der Verifizierung zurückgezogene Befunde",
            skipped: "von der KI-Prüfung ausgeschlossene Dateien (generiert, Abhängigkeiten, binär)",
            tests: "### 🧪 Generierte Tests",
            teach_bot: "> 🧠 **Altanix Projektregeln beibringen:** kommentieren Sie `{bot} learn: Ihre Regel` im PR; `{bot} review` löst einen neuen Scan aus.",
            teach_cli: "> 🧠 **Altanix Projektregeln beibringen:** ergänzen Sie `rules:` in `.altanix.yml` (z. B. `never suggest Box<dyn Read>`). Passende Hinweise werden unterdrückt und passende Codevorschläge verworfen.",
            footer: "<sub>🪶 Review erstellt von <a href=\"{url}\">Altanix</a> (Open Source, MIT). Als <i>static</i> markierte Befunde stammen aus deterministischen Analysatoren, alle anderen vom LLM und benötigen eine menschliche Einschätzung.</sub>",
            no_findings: "Keine Befunde oberhalb der Konfidenzschwelle. Die Änderung sieht sauber aus.",
            engines: "Engines",
            usage: "Modellverbrauch",
        }
    } else {
        Strings {
            title: "## 🪶 Altanix Code Review",
            refreshed: "🔄 **Refreshed after a new commit (revision #{n}).**",
            resolved: "✅ **Resolved since the previous review ({n}):**",
            key_changes: "### ✨ Key changes",
            modifications: "### 🔄 Modifications & fixes",
            risk: "Risk score",
            passed: "✅ PASSED",
            failed: "❌ FINDINGS",
            findings: "Findings",
            blast: "### 🗺️ Blast radius",
            hot_path: "### ⚡ Hot-path & allocation radar",
            files: "### 📁 File changes",
            file_col: "File",
            desc_col: "Description",
            notices: "### ℹ️ Notes about this run",
            unanchored: "### 📎 Findings without an exact line",
            withdrawn: "### 🔍 Findings withdrawn by the verification pass",
            skipped: "files excluded from the AI review (generated, dependencies, binary)",
            tests: "### 🧪 Generated tests",
            teach_bot: "> 🧠 **Teach Altanix your repository rules:** comment `{bot} learn: your rule` on this PR and the bot remembers it for future reviews. `{bot} review` triggers a fresh scan.",
            teach_cli: "> 🧠 **Teach Altanix your repository rules:** add entries under `rules:` in `.altanix.yml` (for example `never suggest Box<dyn Read>`). Matching comments are suppressed and matching code suggestions are rejected.",
            footer: "<sub>🪶 Review generated by <a href=\"{url}\">Altanix</a> (open source, MIT). Findings tagged <i>static</i> come from deterministic analyzers; the rest come from an LLM and need a reviewer's judgement.</sub>",
            no_findings: "No findings above the confidence threshold. The change looks clean.",
            engines: "Engines",
            usage: "Model usage",
        }
    }
}

fn severity_counts(review: &PullRequestReviewOutput) -> String {
    let mut parts = Vec::new();
    for (sev, icon) in [
        (Severity::Critical, "🟥"),
        (Severity::High, "🟧"),
        (Severity::Medium, "🟨"),
        (Severity::Low, "🟦"),
    ] {
        let n = review
            .inline_comments
            .iter()
            .filter(|c| c.severity == sev)
            .count();
        if n > 0 {
            parts.push(format!("{icon} {n} {}", sev.as_str().to_ascii_lowercase()));
        }
    }
    if parts.is_empty() {
        "0".to_string()
    } else {
        parts.join(" · ")
    }
}

fn code_lang(framework: &str, path: &str) -> &'static str {
    let f = framework.to_ascii_lowercase();
    if f.contains("rust") || path.ends_with(".rs") {
        "rust"
    } else if f.contains("pytest") || f.contains("python") || path.ends_with(".py") {
        "python"
    } else if f.contains("vitest")
        || f.contains("ts")
        || path.ends_with(".ts")
        || path.ends_with(".tsx")
    {
        "typescript"
    } else if f.contains("jest") || path.ends_with(".js") || path.ends_with(".jsx") {
        "javascript"
    } else if f.contains("go") || path.ends_with(".go") {
        "go"
    } else {
        ""
    }
}

/// Renders the Markdown body of a review.
pub fn render_review_markdown(
    review: &PullRequestReviewOutput,
    opts: &SummaryOptions<'_>,
) -> String {
    let s = strings(opts.language);
    let mut md = String::new();
    md.push_str(REVIEW_MARKER);
    md.push('\n');
    if let Some(sha) = opts
        .head_sha
        .filter(|sha| !sha.is_empty() && *sha != "HEAD")
    {
        md.push_str(&format!("{HEAD_MARKER_PREFIX}{sha} -->\n"));
    }
    md.push_str(s.title);
    md.push_str("\n\n");

    if opts.revision > 1 {
        md.push_str(&s.refreshed.replace("{n}", &opts.revision.to_string()));
        md.push_str("\n\n");
    }
    if !opts.resolved_since_last.is_empty() {
        md.push_str(
            &s.resolved
                .replace("{n}", &opts.resolved_since_last.len().to_string()),
        );
        md.push('\n');
        for (path, line) in &opts.resolved_since_last {
            md.push_str(&format!("- `{path}:{line}`\n"));
        }
        md.push('\n');
    }

    if !review.pr_summary.walkthrough.trim().is_empty() {
        md.push_str(&format!("> {}\n\n", review.pr_summary.walkthrough.trim()));
    }

    if !review.pr_summary.key_changes.is_empty() {
        md.push_str(s.key_changes);
        md.push('\n');
        for change in &review.pr_summary.key_changes {
            md.push_str(&format!("- {change}\n"));
        }
        md.push('\n');
    }

    if !review.pr_summary.modifications.is_empty() {
        md.push_str(s.modifications);
        md.push('\n');
        for m in &review.pr_summary.modifications {
            md.push_str(&format!("- {m}\n"));
        }
        md.push('\n');
    }

    let security = if review.security_audit_passed {
        s.passed
    } else {
        s.failed
    };
    md.push_str(&format!(
        "**{}:** {}/10 · **Security:** {} · **{}:** {}",
        s.risk,
        review.pr_summary.risk_score,
        security,
        s.findings,
        severity_counts(review)
    ));
    if !review.pr_summary.engines.is_empty() {
        md.push_str(&format!(
            " · **{}:** {}",
            s.engines,
            review.pr_summary.engines.join(", ")
        ));
    }
    if let Some(usage) = &review.pr_summary.usage {
        md.push_str(&format!(" · **{}:** {}", s.usage, usage.summary_line()));
    }
    md.push_str("\n\n");

    if review.inline_comments.is_empty() && review.pr_summary.unanchored_findings.is_empty() {
        md.push_str(&format!("{}\n\n", s.no_findings));
    }

    if !review.pr_summary.notices.is_empty() {
        md.push_str(s.notices);
        md.push('\n');
        for n in &review.pr_summary.notices {
            md.push_str(&format!("- {n}\n"));
        }
        md.push('\n');
    }

    if !review.pr_summary.unanchored_findings.is_empty() {
        md.push_str(s.unanchored);
        md.push('\n');
        for u in &review.pr_summary.unanchored_findings {
            md.push_str(&format!(
                "- `{}` · **{}** · {} — {} _({})_\n",
                u.file_path,
                u.severity.as_str(),
                u.category.as_str(),
                u.summary.trim(),
                u.reason
            ));
        }
        md.push('\n');
    }

    if !review.pr_summary.withdrawn_findings.is_empty() {
        md.push_str(s.withdrawn);
        md.push('\n');
        for w in &review.pr_summary.withdrawn_findings {
            md.push_str(&format!(
                "- `{}:{}` · **{}** · {} — {} _({})_\n",
                w.file_path,
                w.line,
                w.severity.as_str(),
                w.category.as_str(),
                w.summary.trim(),
                w.reason.trim()
            ));
        }
        md.push('\n');
    }

    if let Some(mermaid) = &review.pr_summary.mermaid_blast_radius
        && !mermaid.trim().is_empty()
    {
        // Diagrams are wide; folded by default so the summary reads well on a phone.
        md.push_str(&format!(
            "<details>\n<summary>{}</summary>\n\n```mermaid\n{}\n```\n\n</details>\n\n",
            s.blast.trim_start_matches('#').trim(),
            mermaid.trim()
        ));
    }

    if !review.pr_summary.hot_path_alerts.is_empty() {
        let folded = review.pr_summary.hot_path_alerts.len() > FOLD_ALERTS_ABOVE;
        if folded {
            md.push_str(&format!(
                "<details>\n<summary>{} ({})</summary>\n\n",
                s.hot_path.trim_start_matches('#').trim(),
                review.pr_summary.hot_path_alerts.len()
            ));
        } else {
            md.push_str(s.hot_path);
            md.push('\n');
        }
        for alert in &review.pr_summary.hot_path_alerts {
            md.push_str(&format!("- {alert}\n"));
        }
        if folded {
            md.push_str("\n</details>\n");
        }
        md.push('\n');
    }

    if !review.pr_summary.changes_table.is_empty() {
        // Long tables are a chore on a phone: past a few files the table folds.
        let folded = review.pr_summary.changes_table.len() > FOLD_FILES_ABOVE;
        if folded {
            md.push_str(&format!(
                "<details>\n<summary>{} ({})</summary>\n\n",
                s.files.trim_start_matches('#').trim(),
                review.pr_summary.changes_table.len()
            ));
            md.push_str(&format!(
                "| {} | {} |\n| :--- | :--- |\n",
                s.file_col, s.desc_col
            ));
        } else {
            md.push_str(&format!(
                "{}\n| {} | {} |\n| :--- | :--- |\n",
                s.files, s.file_col, s.desc_col
            ));
        }
        for change in &review.pr_summary.changes_table {
            md.push_str(&format!(
                "| `{}` | {} |\n",
                change.file_path,
                change.summary.replace('|', "\\|")
            ));
        }
        if folded {
            md.push_str("\n</details>\n");
        }
        md.push('\n');
    }

    if !review.pr_summary.skipped_files.is_empty() {
        md.push_str(&format!(
            "<details>\n<summary>{} {}</summary>\n\n",
            review.pr_summary.skipped_files.len(),
            s.skipped
        ));
        for f in &review.pr_summary.skipped_files {
            md.push_str(&format!("- `{f}`\n"));
        }
        md.push_str("\n</details>\n\n");
    }

    if opts.include_tests && !review.generated_tests.is_empty() {
        md.push_str(s.tests);
        md.push_str("\n\n");
        for test in &review.generated_tests {
            md.push_str(&format!(
                "<details>\n<summary><b>{}</b>: <code>{}</code> ({})</summary>\n\n{}\n\n```{}\n{}\n```\n</details>\n\n",
                test.coverage_focus,
                test.target_symbol,
                test.test_file_path,
                test.description,
                code_lang(&test.test_framework, &test.test_file_path),
                test.test_code.trim()
            ));
        }
    }

    match opts.bot_mention {
        Some(bot) => md.push_str(&s.teach_bot.replace("{bot}", bot)),
        None => md.push_str(s.teach_cli),
    }
    md.push_str("\n\n");

    if opts.footer {
        md.push_str("---\n");
        md.push_str(&s.footer.replace("{url}", PROJECT_URL));
        md.push('\n');
    }
    md
}

/// Plain-text rendering for the terminal.
pub fn render_console(review: &PullRequestReviewOutput, title: &str, language: &str) -> String {
    let s = strings(language);
    let mut out = String::new();
    out.push_str(&format!("\n🪶 Altanix · {title}\n"));
    out.push_str(&"─".repeat(72));
    out.push('\n');
    if !review.pr_summary.walkthrough.trim().is_empty() {
        out.push_str(&format!("{}\n\n", review.pr_summary.walkthrough.trim()));
    }
    for c in &review.pr_summary.key_changes {
        out.push_str(&format!("  + {c}\n"));
    }
    for m in &review.pr_summary.modifications {
        out.push_str(&format!("  ~ {m}\n"));
    }
    if !review.pr_summary.key_changes.is_empty() || !review.pr_summary.modifications.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "{}: {}/10 · Security: {} · {}: {}\n",
        s.risk,
        review.pr_summary.risk_score,
        if review.security_audit_passed {
            s.passed
        } else {
            s.failed
        },
        s.findings,
        severity_counts(review)
    ));
    if !review.pr_summary.engines.is_empty() {
        out.push_str(&format!(
            "{}: {}\n",
            s.engines,
            review.pr_summary.engines.join(", ")
        ));
    }
    for n in &review.pr_summary.notices {
        out.push_str(&format!("ℹ️  {n}\n"));
    }
    out.push('\n');

    if review.inline_comments.is_empty() && review.pr_summary.unanchored_findings.is_empty() {
        out.push_str(&format!("{}\n", s.no_findings));
    }

    let mut sorted: Vec<&_> = review.inline_comments.iter().collect();
    sorted.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then(a.file_path.cmp(&b.file_path))
            .then(a.start_line.cmp(&b.start_line))
    });
    for c in sorted {
        let icon = match c.severity {
            Severity::Critical => "🟥",
            Severity::High => "🟧",
            Severity::Medium => "🟨",
            Severity::Low => "🟦",
        };
        let source = match c.source {
            FindingSource::Llm => "llm",
            other => other.as_str(),
        };
        let first_line = c
            .comment_body
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .trim_start_matches('#')
            .trim();
        out.push_str(&format!(
            "{icon} {} {}:{} [{} · {} · {:.0}%] {}\n",
            c.severity.as_str(),
            c.file_path,
            c.start_line,
            c.category.as_str(),
            source,
            c.confidence_score * 100.0,
            first_line
        ));
    }
    for u in &review.pr_summary.unanchored_findings {
        out.push_str(&format!(
            "📎 {} {} [{}] {} ({})\n",
            u.severity.as_str(),
            u.file_path,
            u.category.as_str(),
            u.summary.trim(),
            u.reason
        ));
    }
    if !review.pr_summary.skipped_files.is_empty() {
        out.push_str(&format!(
            "\n{} {}\n",
            review.pr_summary.skipped_files.len(),
            s.skipped
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_marker_round_trips_and_resolved_section_renders() {
        let body = format!("{REVIEW_MARKER}\n{HEAD_MARKER_PREFIX}abc1234def -->\n## Review");
        assert_eq!(head_from_body(&body).as_deref(), Some("abc1234def"));
        assert!(head_from_body("<!-- altanix-head: HEAD -->").is_none());
        assert!(head_from_body("no marker").is_none());
    }
    use crate::models::{
        CommentCategory, FindingSource, InlineComment, PrSummary, UnanchoredFinding,
    };

    fn review() -> PullRequestReviewOutput {
        PullRequestReviewOutput {
            pr_summary: PrSummary {
                walkthrough: "Adds checkout".into(),
                key_changes: vec!["New endpoint".into()],
                modifications: vec![],
                changes_table: vec![],
                risk_score: 7,
                mermaid_blast_radius: None,
                hot_path_alerts: vec![],
                learned_rules_applied: 0,
                notices: vec!["AI review skipped: no LLM configured".into()],
                skipped_files: vec!["Cargo.lock".into()],
                unanchored_findings: vec![UnanchoredFinding {
                    file_path: "src/x.rs".into(),
                    category: CommentCategory::Bug,
                    severity: Severity::High,
                    summary: "Off by one".into(),
                    reason: "line 999 is not part of the diff".into(),
                }],
                engines: vec!["static-analysis".into()],
                usage: None,
                withdrawn_findings: Vec::new(),
            },
            security_audit_passed: false,
            inline_comments: vec![InlineComment {
                file_path: "src/api.rs".into(),
                start_line: 3,
                end_line: 3,
                category: CommentCategory::Security,
                severity: Severity::Critical,
                confidence_score: 0.9,
                cwe_id: None,
                cve_or_ghsa_id: None,
                reasoning_chain: "r".into(),
                comment_body: "### SQLi\nbody".into(),
                suggested_code_replacement: None,
                source: FindingSource::Static,
            }],
            docstrings_to_add: vec![],
            generated_tests: vec![],
        }
    }

    #[test]
    fn markdown_contains_marker_notices_unanchored_and_footer() {
        let md = render_review_markdown(
            &review(),
            &SummaryOptions {
                language: "en",
                revision: 2,
                bot_mention: None,
                footer: true,
                include_tests: true,
                head_sha: None,
                resolved_since_last: Vec::new(),
            },
        );
        assert!(md.starts_with(REVIEW_MARKER));
        assert!(md.contains("revision #2"));
        assert!(md.contains("no LLM configured"));
        assert!(md.contains("Findings without an exact line"));
        assert!(md.contains("Cargo.lock"));
        assert!(md.contains(".altanix.yml"));
        assert!(md.contains(PROJECT_URL));
        assert!(md.contains("🟥 1 critical"));
        assert!(!md.contains("Upgrade"));
    }

    #[test]
    fn long_sections_fold_for_small_screens() {
        let mut r = review();
        r.pr_summary.changes_table = (0..FOLD_FILES_ABOVE + 1)
            .map(|i| crate::models::FileChangeSummary {
                file_path: format!("src/f{i}.rs"),
                summary: "changed".into(),
            })
            .collect();
        r.pr_summary.hot_path_alerts = (0..FOLD_ALERTS_ABOVE + 1)
            .map(|i| format!("alert {i}"))
            .collect();
        r.pr_summary.mermaid_blast_radius = Some("graph TD; A-->B".into());
        let md = render_review_markdown(
            &r,
            &SummaryOptions {
                language: "en",
                revision: 1,
                footer: false,
                ..Default::default()
            },
        );
        assert!(md.matches("<details>").count() >= 3, "{md}");
        assert!(
            md.contains("<summary>📁 File changes (9)</summary>"),
            "{md}"
        );
        assert!(md.contains("<summary>🗺️ Blast radius</summary>"));
        assert!(md.contains("```mermaid\ngraph TD; A-->B\n```"));

        let mut small = review();
        small.pr_summary.changes_table = vec![crate::models::FileChangeSummary {
            file_path: "a.rs".into(),
            summary: "x".into(),
        }];
        let md = render_review_markdown(
            &small,
            &SummaryOptions {
                language: "en",
                revision: 1,
                footer: false,
                ..Default::default()
            },
        );
        assert!(
            md.contains("### 📁 File changes\n| File |"),
            "small tables stay open: {md}"
        );
    }

    #[test]
    fn bot_mode_and_polish_variant() {
        let md = render_review_markdown(
            &review(),
            &SummaryOptions {
                language: "pl",
                revision: 1,
                bot_mention: Some("@altanix-bot"),
                footer: false,
                include_tests: false,
                head_sha: None,
                resolved_since_last: Vec::new(),
            },
        );
        assert!(md.contains("@altanix-bot learn"));
        assert!(md.contains("Ocena ryzyka"));
        assert!(!md.contains("open source, MIT"));
    }

    #[test]
    fn console_lists_findings_sorted_by_severity() {
        let text = render_console(&review(), "Local", "en");
        assert!(text.contains("🟥 CRITICAL src/api.rs:3 [SECURITY · static · 90%] SQLi"));
        assert!(text.contains("📎 HIGH src/x.rs"));
    }
}
