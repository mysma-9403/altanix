use crate::ai_guard::AiCodeGuard;
use crate::ast_engine::AstEngine;
use crate::compliance::{ComplianceReport, ComplianceSummaryInput, evaluate_compliance};
use crate::deadlock_detector::DeadlockDetector;
use crate::diff_parser::DiffParser;
use crate::landing::Lang;
use crate::taint_analysis::TaintAnalyzer;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicTarget {
    GitHubPr {
        owner: String,
        repo: String,
        pr_number: u64,
    },
    GitLabMr {
        group_path: String,
        repo: String,
        mr_iid: u64,
    },
    GitHubRepo {
        owner: String,
        repo: String,
    },
    InlineDiff {
        label: String,
        diff: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TryScanFinding {
    pub category: String,
    pub severity: String,
    pub file_path: String,
    pub line: usize,
    pub title: String,
    pub details: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TryScanResult {
    pub id: String,
    pub target_label: String,
    pub owner: String,
    pub repo: String,
    pub scanned_at: String,
    pub files_analyzed: usize,
    pub grade: String,
    pub risk_score: u8,
    pub findings: Vec<TryScanFinding>,
    pub compliance: ComplianceReport,
    pub sarif_json: serde_json::Value,
    pub badge_url: String,
    pub badge_markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoBadgeEntry {
    pub grade: String,
    pub risk_score: u8,
    pub scanned_at: String,
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Ścisła walidacja SSRF celu skanowania: wyłącznie github.com, gitlab.com lub `owner/repo`
pub fn parse_public_target(input: &str) -> Result<PublicTarget, String> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(
            "Provide a GitHub PR/repo URL (e.g. owner/repo) or paste a git diff.".to_string(),
        );
    }

    if let Some(rest) = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
    {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 4 && parts[2] == "pull" {
            let pr_num = parts[3]
                .split(&['?', '#'][..])
                .next()
                .unwrap_or("")
                .parse::<u64>()
                .map_err(|_| "Invalid GitHub PR number.".to_string())?;
            let owner = parts[0];
            let repo = parts[1].trim_end_matches(".git");
            if is_safe_segment(owner) && is_safe_segment(repo) {
                return Ok(PublicTarget::GitHubPr {
                    owner: owner.to_string(),
                    repo: repo.to_string(),
                    pr_number: pr_num,
                });
            }
        } else if parts.len() >= 2 {
            let owner = parts[0];
            let repo = parts[1].trim_end_matches(".git");
            if is_safe_segment(owner) && is_safe_segment(repo) {
                return Ok(PublicTarget::GitHubRepo {
                    owner: owner.to_string(),
                    repo: repo.to_string(),
                });
            }
        }
        return Err(
            "Invalid GitHub URL format. Expected https://github.com/owner/repo or .../pull/123"
                .to_string(),
        );
    }

    if let Some(rest) = trimmed
        .strip_prefix("https://gitlab.com/")
        .or_else(|| trimmed.strip_prefix("http://gitlab.com/"))
    {
        if let Some(mr_pos) = rest.find("/-/merge_requests/") {
            let repo_path = &rest[..mr_pos];
            let iid_str = rest[mr_pos + "/-/merge_requests/".len()..]
                .split(&['/', '?', '#'][..])
                .next()
                .unwrap_or("");
            let mr_iid = iid_str
                .parse::<u64>()
                .map_err(|_| "Invalid GitLab Merge Request IID.".to_string())?;
            let mut segs: Vec<&str> = repo_path.split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= 2 && segs.iter().all(|s| is_safe_segment(s)) {
                let repo = segs.pop().unwrap().trim_end_matches(".git").to_string();
                let group_path = segs.join("/");
                return Ok(PublicTarget::GitLabMr {
                    group_path,
                    repo,
                    mr_iid,
                });
            }
        }
        return Err(
            "Invalid GitLab URL. Expected https://gitlab.com/group/repo/-/merge_requests/123"
                .to_string(),
        );
    }

    if trimmed.contains("://") {
        return Err(
            "Only public github.com and gitlab.com URLs are allowed in the live web scanner."
                .to_string(),
        );
    }

    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() == 2 && is_safe_segment(parts[0]) && is_safe_segment(parts[1]) {
        return Ok(PublicTarget::GitHubRepo {
            owner: parts[0].to_string(),
            repo: parts[1].trim_end_matches(".git").to_string(),
        });
    }

    Err(
        "Invalid repository format. Use `owner/repo` or a `https://github.com/...` URL."
            .to_string(),
    )
}

async fn fetch_limited_text(url: &str, client: &reqwest::Client) -> Result<String, String> {
    let resp = client
        .get(url)
        .header(
            "User-Agent",
            "altanix-live-scanner/0.1 (https://altanix.dev)",
        )
        .timeout(std::time::Duration::from_secs(12))
        .send()
        .await
        .map_err(|e| format!("Network error fetching public diff: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Target returned HTTP {} (repository or PR may be private or not found).",
            resp.status()
        ));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed to read response body: {}", e))?;
    let limit = 512 * 1024;
    let slice = if bytes.len() > limit {
        &bytes[..limit]
    } else {
        &bytes[..]
    };
    Ok(String::from_utf8_lossy(slice).to_string())
}

pub async fn run_public_scan(
    target: &PublicTarget,
    client: &reqwest::Client,
) -> Result<TryScanResult, String> {
    let (owner, repo, label, raw_diff) = match target {
        PublicTarget::GitHubPr {
            owner,
            repo,
            pr_number,
        } => {
            let url = format!(
                "https://patch-diff.githubusercontent.com/raw/{}/{}/pull/{}.diff",
                owner, repo, pr_number
            );
            let diff = fetch_limited_text(&url, client).await?;
            (
                owner.clone(),
                repo.clone(),
                format!("{}/{} PR #{}", owner, repo, pr_number),
                diff,
            )
        }
        PublicTarget::GitLabMr {
            group_path,
            repo,
            mr_iid,
        } => {
            let url = format!(
                "https://gitlab.com/{}/{}/-/merge_requests/{}.diff",
                group_path, repo, mr_iid
            );
            let diff = fetch_limited_text(&url, client).await?;
            (
                group_path.clone(),
                repo.clone(),
                format!("{}/{} MR !{}", group_path, repo, mr_iid),
                diff,
            )
        }
        PublicTarget::GitHubRepo { owner, repo } => {
            let commits_url = format!(
                "https://api.github.com/repos/{}/{}/commits?per_page=1",
                owner, repo
            );
            let commits_txt = fetch_limited_text(&commits_url, client).await?;
            let commits_json: serde_json::Value = serde_json::from_str(&commits_txt)
                .map_err(|_| "Unexpected response from GitHub API.".to_string())?;
            let sha = commits_json
                .as_array()
                .and_then(|a| a.first())
                .and_then(|c| c.get("sha"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Could not find commits in this repository.".to_string())?;
            let diff_url = format!("https://github.com/{}/{}/commit/{}.diff", owner, repo, sha);
            let diff = fetch_limited_text(&diff_url, client).await?;
            (
                owner.clone(),
                repo.clone(),
                format!("{}/{} @ {}", owner, repo, &sha[..sha.len().min(7)]),
                diff,
            )
        }
        PublicTarget::InlineDiff { label, diff } => (
            "inline".to_string(),
            "snippet".to_string(),
            label.clone(),
            diff.clone(),
        ),
    };

    if raw_diff.trim().is_empty() {
        return Err("Fetched diff is empty — nothing to analyze.".to_string());
    }

    let parsed_files = DiffParser::parse(&raw_diff);
    let taints = TaintAnalyzer::analyze_diff(&parsed_files);
    let deadlocks = DeadlockDetector::analyze_diff(&parsed_files);
    let ai_guard = AiCodeGuard::analyze_diff_with_registry_check(&parsed_files, client).await;

    let mut hot_path_count = 0usize;
    let mut findings = Vec::new();

    for t in &taints {
        findings.push(TryScanFinding {
            category: "TAINT_FLOW".to_string(),
            severity: t.severity.clone(),
            file_path: t.file_path.clone(),
            line: t.line_number,
            title: format!("Unsanitized {:?} -> {:?}", t.source_kind, t.sink_kind),
            details: t.description.clone(),
            remediation: t.suggested_sanitizer.clone(),
        });
    }

    for d in &deadlocks {
        findings.push(TryScanFinding {
            category: "CONCURRENCY".to_string(),
            severity: d.severity.clone(),
            file_path: d.file_path.clone(),
            line: d.line_number,
            title: format!("{:?} ({})", d.hazard_kind, d.locks_involved.join(", ")),
            details: d.description.clone(),
            remediation: d.remediation.clone(),
        });
    }

    for a in &ai_guard.findings {
        findings.push(TryScanFinding {
            category: format!("{:?}", a.kind),
            severity: a.severity.clone(),
            file_path: a.file_path.clone(),
            line: a.line,
            title: a.title.clone(),
            details: a.details.clone(),
            remediation: a.remediation.clone(),
        });
    }

    for f in &parsed_files {
        let hp = AstEngine::scan_hot_path_and_allocations_with_lang(f, "en");
        for alert in hp {
            hot_path_count += 1;
            findings.push(TryScanFinding {
                category: "HOT_PATH".to_string(),
                severity: "MEDIUM".to_string(),
                file_path: f.new_path.clone(),
                line: 1,
                title: "Hot-Path Allocation / N+1 Risk".to_string(),
                details: alert,
                remediation: "Hoist allocations outside the loop or pre-allocate with capacity."
                    .to_string(),
            });
        }
    }

    let secret_count = ai_guard
        .findings
        .iter()
        .filter(|f| f.kind == crate::ai_guard::AiGuardKind::HardcodedSecret)
        .count();

    let compliance = evaluate_compliance(&ComplianceSummaryInput {
        target: &label,
        taint_count: taints.len(),
        deadlock_count: deadlocks.len(),
        slopsquatting_count: ai_guard.slopsquatting_alerts,
        vacuous_test_count: ai_guard.vacuous_tests,
        secret_count,
        hot_path_count,
        cve_count: 0,
        breaking_semver_count: 0,
    });

    let sarif_results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let level = match f.severity.as_str() {
                "CRITICAL" | "HIGH" => "error",
                "MEDIUM" => "warning",
                _ => "note",
            };
            json!({
                "ruleId": format!("ALTANIX-{}", f.category),
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.details) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file_path },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]
            })
        })
        .collect();

    let sarif_json = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Altanix Verified Changes Engine",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://altanix.dev"
                }
            },
            "results": sarif_results
        }]
    });

    let id = uuid::Uuid::new_v4().to_string()[..12].to_string();
    let badge_url = if owner != "inline" {
        format!("https://altanix.dev/badge/{}/{}.svg", owner, repo)
    } else {
        "https://altanix.dev/badge/altanix/verified.svg".to_string()
    };
    let badge_markdown = format!(
        "[![Altanix Security]({})](https://altanix.dev/try?target={}/{})",
        badge_url, owner, repo
    );

    let result = TryScanResult {
        id: id.clone(),
        target_label: label,
        owner: owner.clone(),
        repo: repo.clone(),
        scanned_at: chrono::Utc::now().to_rfc3339(),
        files_analyzed: parsed_files.len(),
        grade: compliance.grade.clone(),
        risk_score: compliance.risk_score,
        findings,
        compliance,
        sarif_json,
        badge_url,
        badge_markdown,
    };

    let _ = persist_try_result(&result);
    Ok(result)
}

fn persist_try_result(result: &TryScanResult) -> std::io::Result<()> {
    let dir = Path::new("data/try_reports");
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", result.id));
    let json = serde_json::to_string_pretty(result).unwrap_or_default();
    std::fs::write(path, json)?;

    if result.owner != "inline" {
        let badges_path = dir.join("badges.json");
        let mut map: HashMap<String, RepoBadgeEntry> = std::fs::read_to_string(&badges_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let key = format!(
            "{}/{}",
            result.owner.to_lowercase(),
            result.repo.to_lowercase()
        );
        map.insert(
            key,
            RepoBadgeEntry {
                grade: result.grade.clone(),
                risk_score: result.risk_score,
                scanned_at: result.scanned_at.clone(),
            },
        );
        if let Ok(serialized) = serde_json::to_string_pretty(&map) {
            let _ = std::fs::write(badges_path, serialized);
        }
    }

    Ok(())
}

pub fn load_try_result(id: &str) -> Option<TryScanResult> {
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    let path = Path::new("data/try_reports").join(format!("{}.json", id));
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

pub fn lookup_repo_badge_grade(owner: &str, repo: &str) -> Option<(String, u8)> {
    let clean_repo = repo.trim_end_matches(".svg");
    let key = format!("{}/{}", owner.to_lowercase(), clean_repo.to_lowercase());
    let badges_path = Path::new("data/try_reports/badges.json");
    if let Ok(content) = std::fs::read_to_string(badges_path) {
        if let Ok(map) = serde_json::from_str::<HashMap<String, RepoBadgeEntry>>(&content) {
            if let Some(entry) = map.get(&key) {
                return Some((entry.grade.clone(), entry.risk_score));
            }
        }
    }
    None
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn render_badge_svg(label: &str, value: &str, color_hex: &str, style: &str) -> String {
    let safe_label = xml_escape(label);
    let safe_val = xml_escape(value);
    let left_w = (safe_label.len() * 7 + 16).max(60);
    let right_w = (safe_val.len() * 7 + 18).max(64);
    let total_w = left_w + right_w;
    let height = if style == "for-the-badge" { 28 } else { 20 };
    let text_y = if style == "for-the-badge" { 18 } else { 14 };
    let left_x = left_w / 2;
    let right_x = left_w + right_w / 2;

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="{height}" role="img" aria-label="{safe_label}: {safe_val}">
  <title>{safe_label}: {safe_val}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="{total_w}" height="{height}" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{left_w}" height="{height}" fill="#0f172a"/>
    <rect x="{left_w}" width="{right_w}" height="{height}" fill="{color_hex}"/>
    <rect width="{total_w}" height="{height}" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="600">
    <text x="{left_x}" y="{text_y}">{safe_label}</text>
    <text x="{right_x}" y="{text_y}">{safe_val}</text>
  </g>
</svg>"##
    )
}

pub fn render_try_page(
    lang: Lang,
    prefill_target: Option<&str>,
    result: Option<&TryScanResult>,
    error: Option<&str>,
) -> String {
    let lang_code = lang.code();
    let (
        title,
        badge,
        h1,
        sub,
        target_lbl,
        target_ph,
        diff_lbl,
        diff_ph,
        btn_scan,
        example_btn,
        no_findings,
        dl_sarif,
        print_eu,
        back_home,
    ) = match lang {
        Lang::En => (
            "Altanix Live Scanner — Instant Public PR & Repo Audit (No Login)",
            "⚡ ZERO-FRICTION LIVE SCANNER • AST + TAINT + DEADLOCK + SLOPSQUATTING",
            "Scan any Public PR, Repo or Diff in 10 Seconds",
            "No signup required. Paste a GitHub PR / repository URL, GitLab MR link, or raw git diff to run deterministic Taint Analysis, Async Deadlock Radar, AI Slopsquatting Guard, and EU CRA / NIS2 / DORA mapping.",
            "Public GitHub PR, Repo or GitLab MR",
            "e.g. https://github.com/tokio-rs/tokio/pull/1 or owner/repo",
            "Or paste a raw `git diff` snippet (instant offline check)",
            "Paste unified git diff here...",
            "Run Instant Security Scan →",
            "Load Sample Vulnerable AI Diff",
            "Zero issues detected across Taint, Concurrency, Slopsquatting, and Hot-Path engines.",
            "Download SARIF 2.1.0",
            "Print EU CRA / NIS2 / DORA Evidence",
            "← Back to Homepage",
        ),
        Lang::Pl => (
            "Altanix Live Scanner — Natychmiastowy Skan PR i Repo (Bez Logowania)",
            "⚡ SKANER LIVE BEZ LOGOWANIA • AST + TAINT + DEADLOCK + SLOPSQUATTING",
            "Przeskanuj publiczny PR, Repo lub Diff w 10 sekund",
            "Bez zakładania konta. Wklej link do PR/repozytorium na GitHubie, Merge Requesta na GitLabie albo surowy `git diff`, aby natychmiast uruchomić Taint Analysis, Deadlock Radar, AI Slopsquatting Guard oraz mapowanie EU CRA / NIS2 / DORA.",
            "Publiczny PR GitHub, Repo lub GitLab MR",
            "np. https://github.com/tokio-rs/tokio/pull/1 lub owner/repo",
            "Albo wklej własny fragment `git diff` (natychmiastowy test)",
            "Wklej tutaj unified git diff...",
            "Uruchom Natychmiastowy Skan →",
            "Załaduj Przykładowy Diff AI z Lukami",
            "Zero zagrożeń we wszystkich silnikach (Taint, Concurrency, Slopsquatting, Hot-Path).",
            "Pobierz SARIF 2.1.0",
            "Drukuj Raport Zgodności EU CRA / NIS2 / DORA",
            "← Powrót na stronę główną",
        ),
        Lang::De => (
            "Altanix Live-Scanner — Sofortiges PR- & Repo-Audit (Ohne Login)",
            "⚡ LIVE-SCANNER OHNE REGISTRIERUNG • AST + TAINT + DEADLOCK + SLOPSQUATTING",
            "Jeden öffentlichen PR, Repo oder Diff in 10 Sekunden prüfen",
            "Keine Anmeldung erforderlich. Geben Sie eine GitHub-PR-/Repo-URL, einen GitLab-MR-Link oder einen `git diff` ein, um Taint Analysis, Deadlock Radar, AI Slopsquatting Guard und EU CRA / NIS2 / DORA Compliance sofort auszuführen.",
            "Öffentlicher GitHub-PR, Repo oder GitLab-MR",
            "z. B. https://github.com/tokio-rs/tokio/pull/1 oder owner/repo",
            "Oder eigenen `git diff` direkt einfügen (Sofort-Check)",
            "Unified git diff hier einfügen...",
            "Sofort-Sicherheitsscan starten →",
            "Beispiel-Diff mit AI-Lücken laden",
            "Keine Probleme in Taint-, Concurrency-, Slopsquatting- und Hot-Path-Engines gefunden.",
            "SARIF 2.1.0 herunterladen",
            "EU CRA / NIS2 / DORA Nachweis drucken",
            "← Zurück zur Startseite",
        ),
    };

    let en_cls = if lang == Lang::En {
        "bg-cyan-500 text-slate-950 font-bold"
    } else {
        "text-slate-400 hover:text-white"
    };
    let pl_cls = if lang == Lang::Pl {
        "bg-cyan-500 text-slate-950 font-bold"
    } else {
        "text-slate-400 hover:text-white"
    };
    let de_cls = if lang == Lang::De {
        "bg-cyan-500 text-slate-950 font-bold"
    } else {
        "text-slate-400 hover:text-white"
    };

    let err_html = error.map(|e| format!(
        r#"<div class="p-4 rounded-xl bg-rose-950/50 border border-rose-500/40 text-rose-200 text-xs sm:text-sm font-medium">⚠️ {}</div>"#,
        xml_escape(e)
    )).unwrap_or_default();

    let result_html = if let Some(res) = result {
        let mut findings_rows = String::new();
        if res.findings.is_empty() {
            findings_rows.push_str(&format!(
                r#"<div class="p-4 rounded-xl bg-emerald-950/30 border border-emerald-500/30 text-emerald-300 text-sm">✅ {}</div>"#,
                no_findings
            ));
        } else {
            for f in &res.findings {
                let sev_cls = match f.severity.as_str() {
                    "CRITICAL" => "bg-rose-500/20 text-rose-300 border-rose-500/40",
                    "HIGH" => "bg-amber-500/20 text-amber-300 border-amber-500/40",
                    _ => "bg-cyan-500/20 text-cyan-300 border-cyan-500/40",
                };
                findings_rows.push_str(&format!(
                    r#"<div class="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1.5">
                        <div class="flex flex-wrap items-center justify-between gap-2">
                            <span class="font-bold text-white text-sm">{}</span>
                            <span class="px-2 py-0.5 rounded text-[10px] font-bold border {}">{} • {}</span>
                        </div>
                        <div class="text-[11px] font-mono text-cyan-400">{}:{}</div>
                        <p class="text-xs text-slate-300">{}</p>
                        <div class="text-[11px] text-emerald-400">Fix: {}</div>
                    </div>"#,
                    xml_escape(&f.title),
                    sev_cls,
                    xml_escape(&f.severity),
                    xml_escape(&f.category),
                    xml_escape(&f.file_path),
                    f.line,
                    xml_escape(&f.details),
                    xml_escape(&f.remediation),
                ));
            }
        }

        let mut comp_rows = String::new();
        for c in &res.compliance.controls {
            let st_cls = match c.status.as_str() {
                "PASS" => "text-emerald-400",
                "WARNING" => "text-amber-400",
                _ => "text-rose-400",
            };
            comp_rows.push_str(&format!(
                r#"<tr class="border-b border-slate-800/80 text-xs">
                    <td class="py-2 pr-3 font-bold text-white">{} <span class="text-slate-400 font-normal">{}</span></td>
                    <td class="py-2 pr-3 text-slate-300">{}</td>
                    <td class="py-2 pr-3 font-bold {}">{}</td>
                    <td class="py-2 text-slate-400">{}</td>
                </tr>"#,
                xml_escape(&c.framework),
                xml_escape(&c.control_id),
                xml_escape(&c.control_name),
                st_cls,
                xml_escape(&c.status),
                xml_escape(&c.evidence_summary),
            ));
        }

        format!(
            r#"<section class="p-6 sm:p-8 rounded-2xl bg-slate-900/90 border border-cyan-500/30 space-y-6 shadow-2xl">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
                    <div>
                        <div class="text-xs font-mono text-cyan-400 uppercase">Scan ID: {id}</div>
                        <h2 class="text-xl sm:text-2xl font-extrabold text-white">{target}</h2>
                    </div>
                    <div class="flex items-center gap-3">
                        <div class="px-4 py-2 rounded-xl bg-slate-950 border border-slate-800 text-center">
                            <div class="text-[10px] text-slate-400 uppercase">Grade</div>
                            <div class="text-2xl font-extrabold text-cyan-400">{grade}</div>
                        </div>
                        <div class="px-4 py-2 rounded-xl bg-slate-950 border border-slate-800 text-center">
                            <div class="text-[10px] text-slate-400 uppercase">Risk</div>
                            <div class="text-2xl font-extrabold text-white">{risk}/10</div>
                        </div>
                    </div>
                </div>

                <div class="flex flex-wrap items-center gap-3">
                    <a href="/api/try/result/{id}/sarif" class="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-bold text-xs hover:brightness-110 transition">⬇ {dl_sarif}</a>
                    <button type="button" onclick="window.print()" class="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-semibold text-xs transition">🖨️ {print_eu}</button>
                    <a href="/register/{lang_code}" class="px-4 py-2 rounded-lg border border-emerald-500/40 text-emerald-300 hover:bg-emerald-950/30 font-semibold text-xs transition">🚀 Automate on every PR</a>
                </div>

                <div class="space-y-3">
                    <h3 class="text-sm font-bold text-slate-200 uppercase tracking-wider">Security, Concurrency &amp; AI-Slop Findings ({f_count})</h3>
                    {findings_rows}
                </div>

                <div class="space-y-3 pt-2">
                    <h3 class="text-sm font-bold text-slate-200 uppercase tracking-wider">EU Regulatory Mapping (CRA / NIS2 / DORA) — {comp_status}</h3>
                    <div class="overflow-x-auto">
                        <table class="w-full text-left">
                            <thead><tr class="text-[11px] text-slate-400 border-b border-slate-800"><th class="py-2">Control</th><th class="py-2">Requirement</th><th class="py-2">Status</th><th class="py-2">Evidence</th></tr></thead>
                            <tbody>{comp_rows}</tbody>
                        </table>
                    </div>
                </div>

                <div class="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                    <div class="text-xs font-bold text-slate-200">README Security Badge (Markdown)</div>
                    <img src="{badge_url}" alt="Altanix Badge" class="h-5">
                    <pre class="text-[11px] font-mono text-cyan-300 bg-black/50 p-2.5 rounded overflow-x-auto">{badge_md}</pre>
                </div>
            </section>"#,
            id = xml_escape(&res.id),
            target = xml_escape(&res.target_label),
            grade = xml_escape(&res.grade),
            risk = res.risk_score,
            dl_sarif = dl_sarif,
            print_eu = print_eu,
            lang_code = lang_code,
            f_count = res.findings.len(),
            findings_rows = findings_rows,
            comp_status = xml_escape(&res.compliance.overall_status),
            comp_rows = comp_rows,
            badge_url = xml_escape(&res.badge_url),
            badge_md = xml_escape(&res.badge_markdown),
        )
    } else {
        String::new()
    };

    let prefill = xml_escape(prefill_target.unwrap_or(""));

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang_code}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script>
        function loadSampleDiff() {{
            const sample = `diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -5,0 +5,1 @@
+tokiio = "1.0"
diff --git a/src/auth.rs b/src/auth.rs
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -10,0 +10,9 @@
+pub async fn checkout(req_query: &str) {{
+    let _guard = LEDGER.lock().unwrap();
+    save_to_db(req_query).await;
+    let sql = format!("SELECT * FROM orders WHERE id = {{}}", req_query);
+    db.execute(&sql);
+}}
+pub fn test_smoke() {{
+    assert!(true);
+}}`;
            document.getElementById('inline_diff').value = sample;
            document.getElementById('target').value = '';
        }}
    </script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex flex-col font-sans">
    <nav class="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur px-4 sm:px-6 h-14 flex items-center justify-between">
        <a href="/{lang_code}" class="text-xs sm:text-sm text-cyan-400 hover:underline font-semibold">{back_home}</a>
        <div class="inline-flex items-center bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-xs font-mono">
            <a href="/try/en" onclick="localStorage.setItem('altanix_lang','en')" class="px-2 py-0.5 rounded {en_cls}">🇬🇧 EN</a>
            <a href="/try/pl" onclick="localStorage.setItem('altanix_lang','pl')" class="px-2 py-0.5 rounded {pl_cls}">🇵🇱 PL</a>
            <a href="/try/de" onclick="localStorage.setItem('altanix_lang','de')" class="px-2 py-0.5 rounded {de_cls}">🇩🇪 DE</a>
        </div>
    </nav>

    <main class="max-w-4xl mx-auto w-full px-4 py-10 space-y-8 flex-1">
        <div class="text-center space-y-3">
            <div class="inline-flex px-3 py-1 rounded-full bg-cyan-950/60 border border-cyan-500/30 text-cyan-300 text-[11px] font-bold">{badge}</div>
            <h1 class="text-2xl sm:text-4xl font-extrabold text-white">{h1}</h1>
            <p class="text-xs sm:text-sm text-slate-400 max-w-2xl mx-auto">{sub}</p>
        </div>

        {err_html}

        <form action="/api/try/scan" method="POST" class="p-6 rounded-2xl bg-slate-900/90 border border-slate-800 space-y-4 shadow-xl">
            <input type="hidden" name="lang" value="{lang_code}">
            <div>
                <label class="block text-xs font-semibold text-slate-300 mb-1.5">{target_lbl}</label>
                <input id="target" type="text" name="target" value="{prefill}" placeholder="{target_ph}"
                       class="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none">
            </div>
            <div>
                <div class="flex items-center justify-between mb-1.5">
                    <label class="text-xs font-semibold text-slate-300">{diff_lbl}</label>
                    <button type="button" onclick="loadSampleDiff()" class="text-[11px] text-cyan-400 hover:underline font-semibold">{example_btn}</button>
                </div>
                <textarea id="inline_diff" name="inline_diff" rows="5" placeholder="{diff_ph}"
                          class="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"></textarea>
            </div>
            <button type="submit" class="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-400 text-slate-950 font-extrabold text-sm hover:brightness-110 transition shadow-lg shadow-cyan-500/20">
                {btn_scan}
            </button>
        </form>

        {result_html}
    </main>
</body>
</html>"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_public_target_ssrf_safe() {
        assert_eq!(
            parse_public_target("https://github.com/tokio-rs/tokio/pull/123").unwrap(),
            PublicTarget::GitHubPr {
                owner: "tokio-rs".into(),
                repo: "tokio".into(),
                pr_number: 123
            }
        );
        assert_eq!(
            parse_public_target("RustSpaceLab/xtce-rs").unwrap(),
            PublicTarget::GitHubRepo {
                owner: "RustSpaceLab".into(),
                repo: "xtce-rs".into()
            }
        );
        assert_eq!(
            parse_public_target("https://gitlab.com/acme/backend/-/merge_requests/42").unwrap(),
            PublicTarget::GitLabMr {
                group_path: "acme".into(),
                repo: "backend".into(),
                mr_iid: 42
            }
        );
        // SSRF blocks localhost, metadata IPs, unknown hosts
        assert!(parse_public_target("http://127.0.0.1:8080/admin").is_err());
        assert!(parse_public_target("http://169.254.169.254/latest/meta-data").is_err());
        assert!(parse_public_target("https://evil.internal/owner/repo").is_err());
    }

    #[test]
    fn test_render_badge_svg_and_try_page_all_languages() {
        let svg = render_badge_svg("Altanix Security", "A+ (Risk 0/10)", "#10b981", "flat");
        assert!(svg.contains("<svg") && svg.contains("A+ (Risk 0/10)"));

        for lang in [Lang::En, Lang::Pl, Lang::De] {
            let html = render_try_page(lang, None, None, None);
            assert!(html.contains(&format!("lang=\"{}\"", lang.code())));
            assert!(html.contains("/api/try/scan"));
        }
    }

    #[tokio::test]
    async fn test_run_inline_diff_scan_and_sarif() {
        let diff = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,1 +1,2 @@\n+tokiio = \"1.0\"\n";
        let client = reqwest::Client::new();
        let res = run_public_scan(
            &PublicTarget::InlineDiff {
                label: "inline-test".into(),
                diff: diff.into(),
            },
            &client,
        )
        .await
        .expect("inline scan should succeed");
        assert!(!res.findings.is_empty());
        assert_eq!(res.sarif_json["version"], "2.1.0");
        assert_eq!(res.compliance.overall_status, "NON_COMPLIANT");
    }
}
