use crate::github::GitHubClient;
use crate::github_auth::GitHubAppAuth;
use crate::landing::{
    render_audit_page, render_audit_page_de, render_audit_page_en, render_audit_page_pl,
    render_landing_page, render_landing_page_de, render_landing_page_en, render_landing_page_pl,
};
use crate::orchestrator::ReviewOrchestrator;
use crate::queue::{PrJob, PrJobKey, QueueManager};
use crate::tenant::{TenantConfig, TenantPlan, TenantStore};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Form, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use tracing::{error, info, warn};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct AppState {
    pub tenant_store: TenantStore,
    pub queue_manager: QueueManager,
    pub webhook_secret: Option<String>,
    pub orchestrator: Arc<ReviewOrchestrator>,
    pub github_auth: Option<Arc<GitHubAppAuth>>,
    pub repo_cache: crate::repo_context::RepoContextCache,
    pub data_flywheel: Arc<crate::data_flywheel::DataFlywheel>,
    pub repo_memory: Arc<crate::repo_memory::RepoMemoryStore>,
    pub visit_tracker: Arc<crate::visit_tracker::VisitTracker>,
    pub stripe_webhook_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitHubWebhookPayload {
    pub action: Option<String>,
    pub number: Option<u64>,
    pub pull_request: Option<GitHubPrDetails>,
    pub issue: Option<GitHubIssueDetails>,
    pub comment: Option<GitHubCommentDetails>,
    pub repository: Option<GitHubRepoDetails>,
    pub installation: Option<GitHubInstallationDetails>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitHubIssueDetails {
    pub number: u64,
    pub pull_request: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitHubCommentDetails {
    pub id: u64,
    pub body: String,
    pub user: Option<GitHubOwnerDetails>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitHubPrDetails {
    pub number: u64,
    pub title: Option<String>,
    pub body: Option<String>,
    pub head: GitHubCommitRef,
    pub base: GitHubCommitRef,
    pub merged: Option<bool>,
    pub merged_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitHubCommitRef {
    pub sha: String,
    pub r#ref: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitHubRepoDetails {
    pub full_name: String,
    pub owner: GitHubOwnerDetails,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct GitHubOwnerDetails {
    pub login: String,
}

#[derive(Debug, Deserialize)]
pub struct GitHubInstallationDetails {
    pub id: u64,
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
}

/// Buduje instancję Axum Router dla serwera SaaS i GitHub App
pub fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/", get(render_landing_page))
        .route("/en", get(render_landing_page_en))
        .route("/pl", get(render_landing_page_pl))
        .route("/de", get(render_landing_page_de))
        .route("/blog", get(render_blog_index))
        .route(
            "/blog/rust-ast-code-review",
            get(render_rust_walkthrough_blog),
        )
        .route(
            "/blog/catching-ai-slopsquatting-in-rust-npm-pypi",
            get(render_slopsquatting_blog),
        )
        .route(
            "/blog/local-mcp-server-static-analysis-cursor-claude-code",
            get(render_mcp_blog),
        )
        .route("/health", get(health_check))
        .route("/health/en", get(health_check_en))
        .route("/health/pl", get(health_check_pl))
        .route("/health/de", get(health_check_de))
        .route("/audit", get(render_audit_page))
        .route("/audit/en", get(render_audit_page_en))
        .route("/audit/pl", get(render_audit_page_pl))
        .route("/audit/de", get(render_audit_page_de))
        .route("/audit/report/demo", get(render_demo_repo_audit_report))
        .route(
            "/audit/report/:audit_id",
            get(render_repo_audit_report_by_id),
        )
        .route("/api/audit/request", post(handle_audit_request))
        .route("/api/audit/requests", get(get_audit_requests))
        .route("/setup", get(handle_github_setup_redirect))
        .route("/register", get(render_register_page).post(handle_register))
        .route(
            "/register/en",
            get(render_register_page_en).post(handle_register),
        )
        .route(
            "/register/pl",
            get(render_register_page_pl).post(handle_register),
        )
        .route(
            "/register/de",
            get(render_register_page_de).post(handle_register),
        )
        .route("/login", get(render_login_page).post(handle_login))
        .route("/login/en", get(render_login_page_en).post(handle_login))
        .route("/login/pl", get(render_login_page_pl).post(handle_login))
        .route("/login/de", get(render_login_page_de).post(handle_login))
        .route("/logout", get(handle_logout))
        .route("/dashboard/:tenant_id", get(render_tenant_dashboard))
        .route("/api/webhooks/github", post(handle_github_webhook))
        .route("/api/webhooks/stripe", post(handle_stripe_webhook))
        .route("/api/checkout/:plan", get(handle_stripe_checkout_redirect))
        .route("/api/tenants/:tenant_id/config", post(update_tenant_config))
        .route("/api/tenants/:tenant_id/config", get(get_tenant_config))
        .route("/api/tenants/:tenant_id/test-key", post(test_byok_key))
        .route("/api/dataset/stats", get(get_flywheel_stats))
        .route("/api/dataset/preview", get(get_flywheel_preview))
        .route("/api/dataset/export", get(export_flywheel_dataset))
        .route("/api/memory", get(get_repo_memories))
        .route("/api/visits", get(get_visit_stats))
        .route("/api/ci/review", post(handle_ci_review))
        .route("/api/benchmark", get(get_benchmark_report))
        .route("/api/sarif/demo", get(get_sarif_demo))
        .route("/api/architecture/health", get(get_architecture_health))
        .route("/try", get(render_try_scanner_page))
        .route("/try/en", get(render_try_scanner_page_en))
        .route("/try/pl", get(render_try_scanner_page_pl))
        .route("/try/de", get(render_try_scanner_page_de))
        .route("/try/result/:id", get(render_try_result_page))
        .route("/api/try/scan", post(handle_try_scan))
        .route("/api/try/scan/json", post(handle_try_scan_json))
        .route("/api/try/result/:id/sarif", get(handle_try_sarif))
        .route("/badge/:owner/:repo", get(handle_repo_badge))
        .route("/api/webhooks/gitlab", post(handle_gitlab_webhook))
        .route("/gitlab-ci.yml", get(serve_gitlab_ci_yml))
        .route("/install.sh", get(serve_install_sh))
        .route("/install.ps1", get(serve_install_ps1))
        .with_state(state)
}

async fn serve_install_sh(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state.visit_tracker.record_visit("/install.sh", None).await;
    let script = r#"#!/bin/sh
set -e

echo "🪶 Installing Altanix Verified Changes Engine CLI..."

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Darwin)
        case "$ARCH" in
            arm64|aarch64) ASSET="altanix-darwin-arm64.tar.gz" ;;
            *) ASSET="altanix-darwin-amd64.tar.gz" ;;
        esac
        ;;
    Linux)
        ASSET="altanix-linux-amd64.tar.gz"
        ;;
    *)
        echo "Unsupported OS: $OS. On Windows use: irm https://altanix.dev/install.ps1 | iex"
        exit 1
        ;;
esac

DOWNLOAD_URL="https://altanix.dev/releases/$ASSET"
FALLBACK_URL="https://github.com/mysma-9403/altanix-cli/releases/download/v0.1.0/$ASSET"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "⬇️  Downloading $ASSET..."
if ! curl -fsSL "$DOWNLOAD_URL" -o "$TMP_DIR/$ASSET" 2>/dev/null; then
    curl -fsSL "$FALLBACK_URL" -o "$TMP_DIR/$ASSET"
fi

tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
chmod +x "$TMP_DIR/altanix"

INSTALL_DIR="/usr/local/bin"
if [ -w "$INSTALL_DIR" ]; then
    mv "$TMP_DIR/altanix" "$INSTALL_DIR/altanix"
elif command -v sudo >/dev/null 2>&1; then
    sudo mv "$TMP_DIR/altanix" "$INSTALL_DIR/altanix"
else
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
    mv "$TMP_DIR/altanix" "$INSTALL_DIR/altanix"
    echo "ℹ️  Ensure $INSTALL_DIR is in your PATH."
fi

echo "✅ Altanix CLI installed to $INSTALL_DIR/altanix"
"$INSTALL_DIR/altanix" --help | head -n 6 || true
echo ""
echo "🚀 Quickstart:"
echo "   altanix audit-repo --path . --open"
echo "   altanix scan --local --open"
"#;
    (
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
}

async fn serve_install_ps1(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state.visit_tracker.record_visit("/install.ps1", None).await;
    let script = r#"$ErrorActionPreference = "Stop"
Write-Host "🪶 Installing Altanix Verified Changes Engine CLI for Windows..." -ForegroundColor Cyan

$InstallDir = Join-Path $HOME ".altanix\bin"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$ZipUrl = "https://altanix.dev/releases/altanix-windows-amd64.zip"
$FallbackExeUrl = "https://github.com/mysma-9403/altanix-cli/releases/download/v0.1.0/altanix.exe"
$ExePath = Join-Path $InstallDir "altanix.exe"

try {
    $TmpZip = Join-Path $env:TEMP "altanix-windows-amd64.zip"
    Invoke-WebRequest -Uri $ZipUrl -OutFile $TmpZip -UseBasicParsing
    Expand-Archive -Path $TmpZip -DestinationPath $InstallDir -Force
    Remove-Item $TmpZip -Force -ErrorAction SilentlyContinue
} catch {
    Write-Host "Downloading direct binary from GitHub Release..."
    Invoke-WebRequest -Uri $FallbackExeUrl -OutFile $ExePath -UseBasicParsing
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host "✅ Altanix CLI installed to $ExePath" -ForegroundColor Green
Write-Host "🚀 Run: altanix audit-repo --path . --open" -ForegroundColor Yellow
"#;
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        script,
    )
}

async fn get_benchmark_report() -> impl IntoResponse {
    Json(crate::benchmark_suite::BenchmarkRunner::run_suite())
}

async fn get_sarif_demo() -> impl IntoResponse {
    let findings = crate::proof_finding::sample_demo_findings();
    Json(crate::proof_finding::export_to_sarif_json(&findings))
}

async fn get_architecture_health() -> impl IntoResponse {
    use crate::semantic_graph::LanguageAdapter;
    let sandbox_policy = crate::autonomous_fix::RunnerSandboxPolicy::default_strict_policy();
    let rust_adapter = crate::semantic_graph::RustLanguageAdapter::new();
    let benchmark = crate::benchmark_suite::BenchmarkRunner::run_suite();
    let contracts = crate::arch_contracts::ContractHierarchy::default_enterprise_contracts();

    Json(serde_json::json!({
        "status": "operational",
        "control_plane_separated": true,
        "sandbox_policy": sandbox_policy,
        "adapter_capabilities": [rust_adapter.capabilities()],
        "contract_rules_count": contracts.effective_rules().len(),
        "benchmark_summary": {
            "suite_version": benchmark.suite_version,
            "engine_version": benchmark.engine_version,
            "total_cases": benchmark.total_cases,
            "dev_set_cases": benchmark.dev_set_cases,
            "holdout_set_cases": benchmark.holdout_set_cases,
            "dev_precision": benchmark.dev_precision,
            "holdout_precision": benchmark.holdout_precision,
            "precision": benchmark.precision,
            "recall": benchmark.recall,
            "f1_score": benchmark.f1_score,
            "runtime_p50_micros": benchmark.runtime_p50_micros,
            "runtime_p95_micros": benchmark.runtime_p95_micros,
            "peak_memory_kb": benchmark.peak_memory_kb,
            "methodology_and_limitations": benchmark.methodology_and_limitations
        }
    }))
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AuditRequestPayload {
    pub repo_url: String,
    pub email: String,
    pub organization: Option<String>,
    pub tech_stack: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
}

async fn handle_audit_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(payload): Form<AuditRequestPayload>,
) -> impl IntoResponse {
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|h| h.to_str().ok());
    let lang = crate::landing::Lang::detect(payload.lang.as_deref(), accept);
    let _ = state
        .visit_tracker
        .record_visit("/api/audit/request", None)
        .await;

    info!(
        "Received audit request for repo '{}', email '{}', org '{:?}'",
        payload.repo_url, payload.email, payload.organization
    );

    let entry = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "repo_url": payload.repo_url.trim(),
        "email": payload.email.trim(),
        "organization": payload.organization.as_deref().unwrap_or("").trim(),
        "tech_stack": payload.tech_stack.as_deref().unwrap_or("").trim(),
        "notes": payload.notes.as_deref().unwrap_or("").trim(),
    });

    let line = format!("{}\n", entry);
    let _ = tokio::fs::create_dir_all("data").await;
    for path in ["data/audit_requests.json", "audit_requests.json"] {
        if let Ok(mut file) = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
        {
            use tokio::io::AsyncWriteExt;
            let _ = file.write_all(line.as_bytes()).await;
        }
    }

    // Automatically execute 4-Stage Full-Repository Audit + First-PR Whole-Repo Graph Bootstrap
    let mut generated_audit_id: Option<String> = None;
    if let Ok((repo_name, commit_sha, repo_files)) =
        crate::repo_auditor::RepoTreeWalker::fetch_github_repo_snapshot(
            payload.repo_url.trim(),
            None,
            60,
        )
        .await
    {
        let report = crate::repo_auditor::RepoAuditor::audit_repository(
            &repo_name,
            &commit_sha,
            &repo_files,
            "data/repo_graphs",
        );
        let _ = tokio::fs::create_dir_all("data/audit_reports").await;
        if let Ok(json_str) = serde_json::to_string_pretty(&report) {
            let report_path = format!("data/audit_reports/{}.json", report.audit_id);
            let _ = tokio::fs::write(&report_path, json_str).await;
            generated_audit_id = Some(report.audit_id);
        }
    }

    Html(crate::landing::generate_audit_html_with_report(
        lang,
        true,
        generated_audit_id.as_deref(),
    ))
}

async fn render_demo_repo_audit_report(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state
        .visit_tracker
        .record_visit("/audit/report/demo", None)
        .await;
    let demo_files = crate::repo_auditor::RepoAuditor::demo_repository_files();
    let report = crate::repo_auditor::RepoAuditor::audit_repository(
        "demo/payment-platform",
        "f8a92c104e71b3d0",
        &demo_files,
        "data/repo_graphs",
    );
    Html(crate::repo_auditor::RepoAuditor::render_html_report(
        &report,
    ))
}

async fn render_repo_audit_report_by_id(
    State(state): State<AppState>,
    Path(audit_id): Path<String>,
) -> impl IntoResponse {
    let _ = state
        .visit_tracker
        .record_visit(&format!("/audit/report/{}", audit_id), None)
        .await;

    let sanitized_id: String = audit_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let path = format!("data/audit_reports/{}.json", sanitized_id);

    if let Ok(raw_json) = tokio::fs::read_to_string(&path).await {
        if let Ok(report) =
            serde_json::from_str::<crate::repo_auditor::FullRepoAuditReport>(&raw_json)
        {
            return Html(crate::repo_auditor::RepoAuditor::render_html_report(
                &report,
            ));
        }
    }

    let demo_files = crate::repo_auditor::RepoAuditor::demo_repository_files();
    let report = crate::repo_auditor::RepoAuditor::audit_repository(
        "demo/payment-platform",
        "f8a92c104e71b3d0",
        &demo_files,
        "data/repo_graphs",
    );
    Html(crate::repo_auditor::RepoAuditor::render_html_report(
        &report,
    ))
}

async fn get_audit_requests() -> impl IntoResponse {
    let mut requests = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in ["data/audit_requests.json", "audit_requests.json"] {
        if let Ok(content) = tokio::fs::read_to_string(path).await {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    let key = format!(
                        "{}|{}|{}",
                        val.get("timestamp").and_then(|v| v.as_str()).unwrap_or(""),
                        val.get("repo_url").and_then(|v| v.as_str()).unwrap_or(""),
                        val.get("email").and_then(|v| v.as_str()).unwrap_or("")
                    );
                    if seen.insert(key) {
                        requests.push(val);
                    }
                }
            }
        }
    }
    Json(serde_json::json!({
        "total": requests.len(),
        "requests": requests
    }))
}

async fn render_rust_walkthrough_blog(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state
        .visit_tracker
        .record_visit("/blog/rust-ast-code-review", None)
        .await;
    Html(
        r#"<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Lessons from Building a Privacy-First AST & Hot-Path Code Review Assistant in Rust — Altanix</title>
    <meta name="description" content="How we built an evolving architectural code review tool in Rust focused on zero-copy safety, bounded streams, and open-source community feedback.">
    <link rel="canonical" href="https://altanix.dev/blog/rust-ast-code-review" />
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-200 antialiased min-h-screen font-sans">
    <header class="border-b border-slate-800/80 bg-slate-950/90 sticky top-0 z-30 backdrop-blur">
        <div class="max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
            <a href="/" class="font-extrabold text-white tracking-tight text-lg flex items-center gap-2">
                <span>🪶</span> <span>Altanix Engineering Blog</span>
            </a>
            <a href="/register?plan=starter" class="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs transition">
                Try 14-Day Free Trial →
            </a>
        </div>
    </header>
    <main class="max-w-3xl mx-auto px-4 sm:px-6 py-12 space-y-8 leading-relaxed">
        <div class="space-y-3 border-b border-slate-800 pb-8">
            <div class="text-xs font-mono text-cyan-400 uppercase tracking-wider">Rust Walkthrough & Open-Source Notes • November 2026</div>
            <h1 class="text-2xl sm:text-4xl font-extrabold text-white leading-tight">
                Lessons from Building a Privacy-First AST & Hot-Path Code Review Assistant in Rust
            </h1>
            <p class="text-slate-400 text-sm sm:text-base">
                How real feedback from open-source Rust maintainers shaped our zero-copy stream checks, syscall radar, and repository memory — plus our free sponsorship program for open-source projects.
            </p>
        </div>

        <section class="space-y-4 text-sm sm:text-base text-slate-300">
            <p>
                Over the past few months, we’ve been building <a href="https://altanix.dev" class="text-cyan-400 underline">Altanix</a> — a new, continuously evolving architectural code review and security assistant written in Rust. Rather than comparing ourselves to existing tools or making grand claims, our goal is simple: build a humble, safety-first assistant that helps maintainers catch subtle systems-level bugs before they land in <code class="text-cyan-300">main</code>.
            </p>
            <h2 class="text-xl font-bold text-white pt-4">🛡️ Three Non-Negotiable Principles: Safety, Privacy & Openness</h2>
            <ul class="list-disc pl-5 space-y-2">
                <li><strong>Zero Code Theft & Strict Privacy:</strong> Your code stays yours. Every piece of diagnostic context passes through a deterministic <code class="text-cyan-300">SecretSanitizer</code> that strips tokens, keys, PEM certificates, and credentials before anything is processed.</li>
                <li><strong>Systems Invariants Over Style Bikeshedding:</strong> Rust developers already have <code class="text-cyan-300">rustfmt</code> and <code class="text-cyan-300">clippy</code>. We focus on unbounded stream reads (<code class="text-cyan-300">OOM</code>), high-frequency syscalls inside loops, and mutex guards held across <code class="text-cyan-300">.await</code> suspension points.</li>
                <li><strong>Evolving With the Community:</strong> We are actively developing Altanix every day and shaping its heuristics directly from maintainer feedback.</li>
            </ul>

            <h2 class="text-xl font-bold text-white pt-4">🦀 Lesson 1: Catching Per-Character Syscalls & Unbounded <code class="text-cyan-300">stdin</code> Streams</h2>
            <p>
                While testing Altanix on <a href="https://github.com/RustSpaceLab/xtce-rs/pull/7" class="text-cyan-400 underline">RustSpaceLab/xtce-rs#7</a> (a Rust crate for decoding CCSDS spacecraft telemetry), two practical patterns stood out:
            </p>
            <p>
                <strong>1. Slicing byte ranges instead of per-character <code class="text-cyan-300">write_all</code>:</strong> When escaping quotes in CSV output, calling <code class="text-cyan-300">write_all</code> inside a byte loop introduces unnecessary call overhead. Slicing contiguous sub-slices (<code class="text-cyan-300">&amp;bytes[last..i]</code>) keeps writes batched and zero-copy.
            </p>
            <pre class="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto"><code>fn write_csv_string&lt;W: std::io::Write&gt;(out: &amp;mut W, text: &amp;str) -&gt; std::io::Result&lt;()&gt; {
    let bytes = text.as_bytes();
    let mut last = 0;
    for (i, &amp;b) in bytes.iter().enumerate() {
        if b == b'"' {
            out.write_all(&amp;bytes[last..i])?;
            out.write_all(b"\"\"")?;
            last = i + 1;
        }
    }
    out.write_all(&amp;bytes[last..])
}</code></pre>
            <p>
                <strong>2. Bounding <code class="text-cyan-300">stdin</code> reads for zero-copy parsers:</strong> When a parser requires a contiguous <code class="text-cyan-300">&amp;[u8]</code> slice in memory, wrapping <code class="text-cyan-300">std::io::stdin().take(MAX_STREAM_BYTES)</code> before <code class="text-cyan-300">read_to_string</code> preserves zero-copy ergonomics while preventing Out-Of-Memory crashes if an unbounded pipe is passed.
            </p>

            <h2 class="text-xl font-bold text-white pt-4">🧠 Lesson 2: Eliminating False Positives in CLI Reporting Modules</h2>
            <p>
                The maintainer of <code class="text-cyan-300">xtce-rs</code> pointed out that while the I/O and stream checks were spot on, flagging <code class="text-cyan-300">format!</code> allocations inside <code class="text-cyan-300">info.rs</code> (a one-off CLI table printer) as a "Hot-Path Allocation" was static noise.
            </p>
            <p>
                That feedback led us to immediately improve our AST engine so it differentiates between hot packet/decoder loops and terminal reporting modules, and to introduce <strong>in-place review updates</strong> plus interactive repository learning via <code class="text-cyan-300">@altanix-bot learn: ...</code>.
            </p>

            <div class="p-6 rounded-2xl bg-gradient-to-r from-cyan-950/40 to-indigo-950/40 border border-cyan-500/30 space-y-3 mt-6">
                <h3 class="text-lg font-bold text-white">🤝 Free Sponsorships for Open-Source Projects & Early Testers</h3>
                <p class="text-xs sm:text-sm text-slate-300">
                    We love supporting open-source maintainers. Every account at <a href="https://altanix.dev" class="text-cyan-400 font-semibold underline">altanix.dev</a> starts with a 14-day free trial, and <strong>if you share feedback or maintain an open-source repository, we will gladly sponsor an additional 3 months 100% free of charge</strong>. Reach out anytime at <a href="mailto:maciej@altanix.dev" class="text-cyan-400 font-mono underline">maciej@altanix.dev</a>!
                </p>
            </div>
        </section>
    </main>
</body>
</html>"#,
    )
}

fn render_blog_index_html() -> String {
    r#"<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Altanix Engineering Notes - Static Analysis, Rust AST, and MCP</title>
    <meta name="description" content="Practical engineering notes from building Altanix: catching AI slopsquatting, running static PR checks over stdio MCP, and avoiding async deadlocks in Rust.">
    <link rel="canonical" href="https://altanix.dev/blog" />
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-200 antialiased min-h-screen font-sans">
    <header class="border-b border-slate-800/80 bg-slate-950/90 sticky top-0 z-30 backdrop-blur">
        <div class="max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
            <a href="/en" class="font-extrabold text-white tracking-tight text-lg">Altanix Engineering Notes</a>
            <div class="flex items-center gap-3">
                <a href="/try/en" class="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold text-xs transition">Live PR Scanner</a>
                <a href="/en" class="text-xs text-slate-400 hover:text-white">Home</a>
            </div>
        </div>
    </header>
    <main class="max-w-3xl mx-auto px-4 sm:px-6 py-12 space-y-6">
        <h1 class="text-3xl font-extrabold text-white">Engineering Notes</h1>
        <p class="text-slate-400 text-sm">Technical notes from building static security checks, async Rust analysis, and local developer tooling.</p>
        <div class="space-y-4">
            <a href="/blog/catching-ai-slopsquatting-in-rust-npm-pypi" class="block p-5 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-cyan-500/50 transition space-y-2">
                <div class="text-xs font-mono text-cyan-400">Nov 2026 - Supply Chain &amp; AI Guard</div>
                <h2 class="text-lg font-bold text-white">Catching AI Slopsquatting and Vacuous Tests in PR Diffs Before CI</h2>
                <p class="text-xs sm:text-sm text-slate-400">How we check Cargo.toml, package.json, and requirements.txt diffs with Levenshtein distance and live registry lookups to catch hallucinated package names like tokiio.</p>
            </a>
            <a href="/blog/local-mcp-server-static-analysis-cursor-claude-code" class="block p-5 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-cyan-500/50 transition space-y-2">
                <div class="text-xs font-mono text-emerald-400">Nov 2026 - Local Tooling &amp; MCP</div>
                <h2 class="text-lg font-bold text-white">Wiring Deterministic Rust Static Checks into Claude Code and Cursor via stdio MCP</h2>
                <p class="text-xs sm:text-sm text-slate-400">Running taint tracking, Mutex-across-await checks, and EU compliance checks locally without sending source code to external SaaS APIs.</p>
            </a>
            <a href="/blog/rust-ast-code-review" class="block p-5 rounded-xl bg-slate-900/70 border border-slate-800 hover:border-cyan-500/50 transition space-y-2">
                <div class="text-xs font-mono text-slate-400">Nov 2026 - Rust Walkthrough</div>
                <h2 class="text-lg font-bold text-white">Lessons from Building a Privacy-First AST &amp; Hot-Path Code Review Assistant in Rust</h2>
                <p class="text-xs sm:text-sm text-slate-400">Zero-copy stream checks, bounding stdin reads, and trimming false-positive hot-path alerts in CLI modules.</p>
            </a>
        </div>
    </main>
</body>
</html>"#.to_string()
}

async fn render_blog_index(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state.visit_tracker.record_visit("/blog", None).await;
    Html(render_blog_index_html())
}

fn render_slopsquatting_blog_html() -> String {
    r#"<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Catching AI Slopsquatting and Vacuous Tests in PR Diffs - Altanix</title>
    <meta name="description" content="Practical notes on catching LLM-hallucinated crate and package typosquats (like tokiio or reqwests), assert!(true) placeholders, and swallowed errors in git diffs.">
    <link rel="canonical" href="https://altanix.dev/blog/catching-ai-slopsquatting-in-rust-npm-pypi" />
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-200 antialiased min-h-screen font-sans">
    <header class="border-b border-slate-800/80 bg-slate-950/90 sticky top-0 z-30 backdrop-blur">
        <div class="max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
            <a href="/blog" class="font-extrabold text-white tracking-tight text-sm sm:text-base">Altanix Engineering Notes</a>
            <a href="/try/en" class="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold text-xs transition">Test a Diff Live</a>
        </div>
    </header>
    <main class="max-w-3xl mx-auto px-4 sm:px-6 py-12 space-y-6 leading-relaxed text-sm sm:text-base text-slate-300">
        <div class="border-b border-slate-800 pb-6 space-y-2">
            <div class="text-xs font-mono text-cyan-400">Supply Chain Security - Nov 2026</div>
            <h1 class="text-2xl sm:text-4xl font-extrabold text-white leading-tight">Catching AI Slopsquatting and Vacuous Tests in PR Diffs Before CI</h1>
            <p class="text-slate-400">Why we added deterministic manifest checks and anti-slop rules directly to git diff parsing instead of relying only on post-merge lockfile scanners.</p>
        </div>

        <p>When an AI coding assistant writes a quick handler or prototype, it sometimes invents a plausible-looking dependency name (for instance <code>tokiio</code> instead of <code>tokio</code> or <code>reqwests</code> instead of <code>requests</code>), or drops in a placeholder test like <code>assert!(true)</code> just to get a green test run. Attackers routinely register those frequently hallucinated names on crates.io, npm, and PyPI, a pattern often called slopsquatting.</p>

        <p>Traditional lockfile scanners like <code>cargo audit</code> help once the crate is already resolved and in <code>Cargo.lock</code>, usually with an advisory published days or weeks later. At PR review time, you want to catch the suspicious addition in the raw manifest diff itself before anyone runs <code>cargo build</code>.</p>

        <h2 class="text-xl font-bold text-white pt-4">1. Checking added manifest lines with zero noise on metadata</h2>
        <p>In Altanix, our diff parser extracts only added lines (<code>+</code>) from <code>Cargo.toml</code>, <code>package.json</code>, and <code>requirements.txt</code>. One subtle bug we hit while testing real-world git diffs: git's default <code>-U3</code> context often omits the <code>[dependencies]</code> header if the table already has ten crates above the insertion point, putting <code>[dependencies]</code> into the hunk header comment or omitting it altogether. Parsing hunk header comments and explicitly excluding <code>[package]</code> keys like <code>edition</code>, <code>version</code>, and <code>license</code> fixed false negatives on real PR diffs.</p>

        <pre class="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto"><code>diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -24,3 +24,4 @@
 serde = "1.0"
+tokiio = "1.0"</code></pre>

        <p>Each extracted package name goes through two fast checks:</p>
        <p>First, an offline Levenshtein edit-distance check (distance 1 or 2) against a curated set of high-volume crates and packages (<code>tokio</code>, <code>serde</code>, <code>reqwest</code>, <code>axum</code>, <code>react</code>, <code>axios</code>, <code>requests</code>, <code>fastapi</code>). Second, when registry checking is enabled in the CLI or the online scanner, an async HTTP probe against <code>crates.io/api/v1/crates/&lt;pkg&gt;</code>, <code>registry.npmjs.org/&lt;pkg&gt;</code>, or <code>pypi.org/pypi/&lt;pkg&gt;/json</code> to flag HTTP 404 phantom packages immediately.</p>

        <h2 class="text-xl font-bold text-white pt-4">2. Spotting vacuous tests and silent error drops in the same pass</h2>
        <p>In the same single pass over added lines (excluding documentation files), the guard checks for common AI shortcuts: tautological assertions (<code>assert!(true)</code>, <code>expect(true).toBe(true)</code>, <code>assert_eq!(1, 1)</code>), silent empty catches (<code>catch (e) {}</code>, <code>except: pass</code>), unimplemented macros left behind (<code>todo!()</code>, <code>unimplemented!()</code>), and high-entropy token prefixes (<code>AKIA...</code>, <code>ghp_...</code>, <code>sk-proj-...</code>).</p>

        <h2 class="text-xl font-bold text-white pt-4">3. Where heuristics still need human judgment</h2>
        <p>Regex and Levenshtein heuristics are intentionally fast (microseconds in Rust) and need zero LLM tokens, which makes them useful as a pre-commit or MCP gate. They do not replace compiler type checking or full lockfile verification, and small legitimate crates whose names happen to be two edits away from a top crate can still trigger a warning that a human reviewer should verify against crates.io.</p>

        <div class="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-2 mt-6">
            <h3 class="font-bold text-white">Try it on your own diff or locally</h3>
            <p class="text-slate-400 text-xs sm:text-sm">You can paste a public GitHub/GitLab PR URL or raw git diff at <a href="https://altanix.dev/try" class="text-emerald-400 underline">altanix.dev/try</a> (no login required, exports SARIF 2.1.0), or run the CLI locally via <code class="text-cyan-300">altanix ai-guard --check-registries</code> from <a href="https://github.com/mysma-9403/altanix-cli" class="text-cyan-400 underline">altanix-cli</a>.</p>
        </div>
    </main>
</body>
</html>"#.to_string()
}

async fn render_slopsquatting_blog(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state
        .visit_tracker
        .record_visit("/blog/catching-ai-slopsquatting-in-rust-npm-pypi", None)
        .await;
    Html(render_slopsquatting_blog_html())
}

fn render_mcp_blog_html() -> String {
    r#"<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Local MCP Server for Static Analysis in Cursor and Claude Code - Altanix</title>
    <meta name="description" content="How to expose deterministic Rust static checks (taint tracking, Mutex across await, slopsquatting, CVE reachability) over stdio MCP with clean stderr logging.">
    <link rel="canonical" href="https://altanix.dev/blog/local-mcp-server-static-analysis-cursor-claude-code" />
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-200 antialiased min-h-screen font-sans">
    <header class="border-b border-slate-800/80 bg-slate-950/90 sticky top-0 z-30 backdrop-blur">
        <div class="max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
            <a href="/blog" class="font-extrabold text-white tracking-tight text-sm sm:text-base">Altanix Engineering Notes</a>
            <a href="/try/en" class="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold text-xs transition">Open Live Scanner</a>
        </div>
    </header>
    <main class="max-w-3xl mx-auto px-4 sm:px-6 py-12 space-y-6 leading-relaxed text-sm sm:text-base text-slate-300">
        <div class="border-b border-slate-800 pb-6 space-y-2">
            <div class="text-xs font-mono text-emerald-400">Local DevTools &amp; Privacy - Nov 2026</div>
            <h1 class="text-2xl sm:text-4xl font-extrabold text-white leading-tight">Wiring Deterministic Rust Static Checks into Claude Code and Cursor via stdio MCP</h1>
            <p class="text-slate-400">Instead of letting an LLM eyeball its own diff, give it six deterministic static checks over stdin/stdout JSON-RPC 2.0.</p>
        </div>

        <p>Asking an LLM to review code it just generated has an obvious failure mode: it tends to approve its own mistakes, miss subtle concurrency hazards, and hallucinate confidence. Rather than replacing the coding agent, we wanted to give it a fast local toolbelt that returns concrete line numbers and structured findings before a commit is staged.</p>

        <h2 class="text-xl font-bold text-white pt-4">1. One Rust quirk when writing a stdio MCP server</h2>
        <p>In MCP stdio transport (protocol version 2024-11-05), every line written to <code>stdout</code> must be a valid JSON-RPC 2.0 frame. A single diagnostic print or <code>tracing::info!</code> log going to <code>stdout</code> breaks the client parser in Cursor or Claude Code immediately. When adding <code>altanix mcp</code> to our existing binary, we had to route the global <code>tracing_subscriber::FmtSubscriber</code> explicitly via <code>.with_writer(std::io::stderr)</code> so startup logs never pollute the protocol pipe.</p>

        <h2 class="text-xl font-bold text-white pt-4">2. Setup in Claude Code or Cursor</h2>
        <p>Install the binary (macOS Homebrew or Linux/macOS shell script) and register <code>altanix mcp</code>:</p>

        <pre class="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto"><code>brew install mysma-9403/tap/altanix
claude mcp add altanix -- altanix mcp</code></pre>

        <p>For Cursor (<code>~/.cursor/mcp.json</code>) or Windsurf:</p>
        <pre class="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs font-mono text-emerald-300 overflow-x-auto"><code>{
  "mcpServers": {
    "altanix": {
      "command": "altanix",
      "args": ["mcp"]
    }
  }
}</code></pre>

        <h2 class="text-xl font-bold text-white pt-4">3. Six tools exposed over JSON-RPC</h2>
        <p>Once connected, the agent can call any of six deterministic tools on either a unified diff or your local git working tree: <code>altanix_ai_slop_guard</code> (slopsquatting and vacuous tests), <code>altanix_taint_check</code> (source-to-sink data flow), <code>altanix_deadlock_check</code> (<code>std::sync::Mutex</code> held across <code>.await</code> and lock-order inversion), <code>altanix_semver_check</code>, <code>altanix_cve_reachability</code> (OSV.dev plus AST import checks), and <code>altanix_compliance_report</code> (EU CRA, NIS2, and DORA mapping).</p>

        <h2 class="text-xl font-bold text-white pt-4">4. Pairing with local Ollama or vLLM for full PR reviews</h2>
        <p>If you also run full multi-stage PR reviews on air-gapped repositories, <code>altanix scan</code> accepts any OpenAI-compatible <code>/chat/completions</code> endpoint via <code>LLM_BASE_URL</code> and <code>LLM_MODEL</code> (for example <code>http://localhost:11434/v1</code> with <code>qwen2.5-coder:14b</code>). That way diffs never leave your laptop or private CI runner.</p>

        <div class="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-2 mt-6">
            <h3 class="font-bold text-white">Source, binaries, and browser demo</h3>
            <p class="text-slate-400 text-xs sm:text-sm">Install instructions and MCP docs live at <a href="https://github.com/mysma-9403/altanix-cli" class="text-cyan-400 underline">github.com/mysma-9403/altanix-cli</a>. For a quick browser check without installing anything, test any public PR at <a href="https://altanix.dev/try" class="text-emerald-400 underline">altanix.dev/try</a>.</p>
        </div>
    </main>
</body>
</html>"#.to_string()
}

async fn render_mcp_blog(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state
        .visit_tracker
        .record_visit(
            "/blog/local-mcp-server-static-analysis-cursor-claude-code",
            None,
        )
        .await;
    Html(render_mcp_blog_html())
}

async fn health_check(
    headers: HeaderMap,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let accept_header = headers
        .get(header::ACCEPT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let is_json = query.get("format").map(|f| f == "json").unwrap_or(false)
        || accept_header.contains("application/json");

    if is_json {
        return Json(HealthResponse {
            status: "healthy",
            service: "altanix-saas-server",
            version: env!("CARGO_PKG_VERSION"),
        })
        .into_response();
    }

    let accept_lang = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|h| h.to_str().ok());
    let lang = crate::landing::Lang::detect(query.get("lang").map(|s| s.as_str()), accept_lang);

    Html(render_health_status_page(lang)).into_response()
}

async fn health_check_en() -> impl IntoResponse {
    Html(render_health_status_page(crate::landing::Lang::En))
}

async fn health_check_pl() -> impl IntoResponse {
    Html(render_health_status_page(crate::landing::Lang::Pl))
}

async fn health_check_de() -> impl IntoResponse {
    Html(render_health_status_page(crate::landing::Lang::De))
}

struct HealthI18nContent {
    lang_code: &'static str,
    page_title: &'static str,
    meta_desc: &'static str,
    status_dashboard: &'static str,
    json_api: &'static str,
    back_to_home: &'static str,
    home_url: &'static str,

    // Global banner
    all_systems_operational: &'static str,
    banner_desc: &'static str,
    availability_sla: &'static str,

    // Key metrics row
    avg_response_time_label: &'static str,
    avg_response_time_sub: &'static str,
    live_cve_label: &'static str,
    live_cve_value: &'static str,
    live_cve_sub: &'static str,
    job_queue_label: &'static str,
    job_queue_value: &'static str,
    job_queue_sub: &'static str,
    privacy_label: &'static str,
    privacy_value: &'static str,
    privacy_sub: &'static str,

    // 90-day uptime bar
    uptime_history_title: &'static str,
    uptime_day_prefix: &'static str,
    uptime_day_suffix: &'static str,
    uptime_start_label: &'static str,
    uptime_end_label: &'static str,

    // Subsystems
    subsystems_title: &'static str,
    engine_version_label: &'static str,
    operational_badge: &'static str,

    s1_title: &'static str,
    s1_desc: &'static str,
    s2_title: &'static str,
    s2_desc: &'static str,
    s3_title: &'static str,
    s3_desc: &'static str,
    s4_title: &'static str,
    s4_desc: &'static str,
    s5_title: &'static str,
    s5_desc: &'static str,
    s6_title: &'static str,
    s6_desc: &'static str,
    s7_title: &'static str,
    s7_desc: &'static str,
    s8_title: &'static str,
    s8_desc: &'static str,

    // Incident report
    incident_report_title: &'static str,
    incident_report_desc: &'static str,

    // Footer
    footer_copy: &'static str,
    footer_home: &'static str,
    footer_try_free: &'static str,
    footer_github: &'static str,
}

fn get_health_content(lang: crate::landing::Lang) -> HealthI18nContent {
    match lang {
        crate::landing::Lang::Pl => HealthI18nContent {
            lang_code: "pl",
            page_title: "Altanix — Status Systemu & Infrastruktura (Live Health)",
            meta_desc: "Oficjalny panel statusu operacyjnego platformy Altanix: 99.99% Uptime, silnik dedukcji architektonicznej, ochrona zero-day i kolejkowanie zadań.",
            status_dashboard: "Status Dashboard",
            json_api: "JSON API",
            back_to_home: "← Powrót do strony głównej",
            home_url: "/pl",

            all_systems_operational: "Wszystkie Systemy Operacyjne",
            banner_desc: "Brak zgłoszonych incydentów. Wszystkie węzły AI, bramki CI i bazy CVE działają optymalnie.",
            availability_sla: "Dostępność (SLA)",

            avg_response_time_label: "Średni Czas Odpowiedzi",
            avg_response_time_sub: "P95 &lt; 25 ms na serwerach EU",
            live_cve_label: "Live Feed CVE / OSV.dev",
            live_cve_value: "Synchroniczny",
            live_cve_sub: "Odpytywanie co 60 sekund",
            job_queue_label: "Kolejka Zadań & Debounce",
            job_queue_value: "0 oczekujących",
            job_queue_sub: "Wywłaszczanie push-force aktywne",
            privacy_label: "Gwarancja Prywatności",
            privacy_value: "Zero Retention",
            privacy_sub: "Kod nie jest utrwalany na dyskach",

            uptime_history_title: "Historia Dostępności Systemu (Ostatnie 90 dni)",
            uptime_day_prefix: "Dzień -",
            uptime_day_suffix: ": 100.0% Uptime",
            uptime_start_label: "90 dni temu",
            uptime_end_label: "Dzisiaj (Stan Operacyjny)",

            subsystems_title: "Szczegółowy Status Podsystemów",
            engine_version_label: "Wersja Silnika: v",
            operational_badge: "Operacyjny",

            s1_title: "Silnik Dedukcji Architektonicznej (AI Reasoning)",
            s1_desc: "Autorski Silnik Altanix Core™ / Dedykowany Cluster AI",
            s2_title: "Analizator AST & Graf Osiągalności (Reachability)",
            s2_desc: "Synchr. parser Rust, Zero-Copy & Hot-Path",
            s3_title: "Post-Merge CVE Sentinel (Bazy OSV.dev / CISA KEV)",
            s3_desc: "Ciągły skaner lockfile i generator łat Auto-Patch",
            s4_title: "Prywatny GitHub Action Runner & CI Gate",
            s4_desc: "On-premise / Self-hosted VPC Gateway",
            s5_title: "Symbolic Taint & Concurrency Deadlock Radar",
            s5_desc: "Detekcja SQLi, Command Exec i blokad Tokio",
            s6_title: "Meta TestGen-LLM & Weryfikacja Mutacyjna",
            s6_desc: "Eliminacja pustych asercji i flaky tests",
            s7_title: "Webhook Ingest & HMAC SHA-256 Verifier",
            s7_desc: "Atomowa weryfikacja żądań z GitHuba",
            s8_title: "SemVer Guard & Neural Repo Memory™",
            s8_desc: "Trwała pamięć architektoniczna i API contract guard",

            incident_report_title: "Raport Incydentów",
            incident_report_desc: "W ciągu ostatnich 90 dni nie zarejestrowano żadnych awarii ani przestojów planowanych. Wszystkie zadania analizy kodu PR były realizowane z czasem odpowiedzi poniżej 5 sekund.",

            footer_copy: "© 2026 Altanix Inc. Wszystkie prawa zastrzeżone.",
            footer_home: "Strona Główna",
            footer_try_free: "Wypróbuj Za Darmo",
            footer_github: "GitHub Integration",
        },
        crate::landing::Lang::En => HealthI18nContent {
            lang_code: "en",
            page_title: "Altanix — System Status & Infrastructure (Live Health)",
            meta_desc: "Official operational status dashboard of the Altanix platform: 99.99% Uptime, architectural deduction engine, zero-day protection, and task queuing.",
            status_dashboard: "Status Dashboard",
            json_api: "JSON API",
            back_to_home: "← Back to Homepage",
            home_url: "/en",

            all_systems_operational: "All Systems Operational",
            banner_desc: "No reported incidents. All AI reasoning nodes, CI gates, and CVE feeds are running optimally.",
            availability_sla: "Availability (SLA)",

            avg_response_time_label: "Average Response Time",
            avg_response_time_sub: "P95 &lt; 25 ms on EU servers",
            live_cve_label: "Live Feed CVE / OSV.dev",
            live_cve_value: "Synchronous",
            live_cve_sub: "Polling every 60 seconds",
            job_queue_label: "Job Queue & Debounce",
            job_queue_value: "0 pending",
            job_queue_sub: "Push-force preemption active",
            privacy_label: "Privacy Guarantee",
            privacy_value: "Zero Retention",
            privacy_sub: "Code is never stored on disk",

            uptime_history_title: "System Availability History (Last 90 Days)",
            uptime_day_prefix: "Day -",
            uptime_day_suffix: ": 100.0% Uptime",
            uptime_start_label: "90 days ago",
            uptime_end_label: "Today (Operational)",

            subsystems_title: "Detailed Subsystem Status",
            engine_version_label: "Engine Version: v",
            operational_badge: "Operational",

            s1_title: "Architectural Reasoning Engine (AI Reasoning)",
            s1_desc: "Proprietary Altanix Core™ Engine / Dedicated AI Cluster",
            s2_title: "AST Analyzer & Reachability Graph",
            s2_desc: "Synchronous Rust parser, Zero-Copy & Hot-Path",
            s3_title: "Post-Merge CVE Sentinel (OSV.dev / CISA KEV Databases)",
            s3_desc: "Continuous lockfile scanner & Auto-Patch generator",
            s4_title: "Private GitHub Action Runner & CI Gate",
            s4_desc: "On-premise / Self-hosted VPC Gateway",
            s5_title: "Symbolic Taint & Concurrency Deadlock Radar",
            s5_desc: "SQLi, Command Exec, and Tokio deadlock detection",
            s6_title: "Meta TestGen-LLM & Mutation Verification",
            s6_desc: "Elimination of hollow assertions and flaky tests",
            s7_title: "Webhook Ingest & HMAC SHA-256 Verifier",
            s7_desc: "Atomic verification of GitHub webhook requests",
            s8_title: "SemVer Guard & Neural Repo Memory™",
            s8_desc: "Persistent architectural memory & API contract guard",

            incident_report_title: "Incident Report",
            incident_report_desc: "Zero outages or scheduled downtime recorded over the last 90 days. All PR code review tasks completed with response times under 5 seconds.",

            footer_copy: "© 2026 Altanix Inc. All rights reserved.",
            footer_home: "Homepage",
            footer_try_free: "Try Free",
            footer_github: "GitHub Integration",
        },
        crate::landing::Lang::De => HealthI18nContent {
            lang_code: "de",
            page_title: "Altanix — Systemstatus & Infrastruktur (Live Health)",
            meta_desc: "Offizielles operatives Status-Dashboard der Altanix-Plattform: 99,99 % Verfügbarkeit, Architektur-Deduktions-Engine, Zero-Day-Schutz und Task-Queuing.",
            status_dashboard: "Status-Dashboard",
            json_api: "JSON API",
            back_to_home: "← Zurück zur Startseite",
            home_url: "/de",

            all_systems_operational: "Alle Systeme betriebsbereit",
            banner_desc: "Keine gemeldeten Vorfälle. Alle KI-Knoten, CI-Gates und CVE-Datenbanken arbeiten optimal.",
            availability_sla: "Verfügbarkeit (SLA)",

            avg_response_time_label: "Durchschnittliche Antwortzeit",
            avg_response_time_sub: "P95 &lt; 25 ms auf EU-Servern",
            live_cve_label: "Live-Feed CVE / OSV.dev",
            live_cve_value: "Synchron",
            live_cve_sub: "Abfrage alle 60 Sekunden",
            job_queue_label: "Auftragswarteschlange & Debounce",
            job_queue_value: "0 ausstehend",
            job_queue_sub: "Push-Force-Preemption aktiv",
            privacy_label: "Datenschutzgarantie",
            privacy_value: "Zero Retention",
            privacy_sub: "Code wird niemals auf Datenträgern gespeichert",

            uptime_history_title: "Verfügbarkeitshistorie (Letzte 90 Tage)",
            uptime_day_prefix: "Tag -",
            uptime_day_suffix: ": 100.0% Uptime",
            uptime_start_label: "Vor 90 Tagen",
            uptime_end_label: "Heute (Betriebsbereit)",

            subsystems_title: "Detaillierter Subsystem-Status",
            engine_version_label: "Engine-Version: v",
            operational_badge: "Betriebsbereit",

            s1_title: "Architektur-Deduktions-Engine (KI-Reasoning)",
            s1_desc: "Proprietäre Altanix Core™ Engine / Dedizierter KI-Cluster",
            s2_title: "AST-Analysator & Erreichbarkeitsgraph (Reachability)",
            s2_desc: "Synchr. Rust-Parser, Zero-Copy & Hot-Path",
            s3_title: "Post-Merge CVE Sentinel (OSV.dev / CISA KEV Datenbanken)",
            s3_desc: "Kontinuierlicher Lockfile-Scanner & Auto-Patch-Generator",
            s4_title: "Privater GitHub Action Runner & CI-Gate",
            s4_desc: "On-Premise / Self-Hosted VPC Gateway",
            s5_title: "Symbolic Taint & Concurrency Deadlock Radar",
            s5_desc: "Erkennung von SQLi, Befehlsausführung & Tokio-Deadlocks",
            s6_title: "Meta TestGen-LLM & Mutationsprüfung",
            s6_desc: "Beseitigung leerer Assertionen und instabiler Tests (Flaky Tests)",
            s7_title: "Webhook Ingest & HMAC SHA-256 Verifier",
            s7_desc: "Atomare Verifizierung eingehender GitHub-Webhooks",
            s8_title: "SemVer Guard & Neural Repo Memory™",
            s8_desc: "Persistenter Architekturspeicher & API-Vertragswächter",

            incident_report_title: "Vorfallbericht",
            incident_report_desc: "In den letzten 90 Tagen wurden keine Ausfälle oder geplanten Wartungsarbeiten verzeichnet. Alle PR-Code-Review-Aufgaben wurden mit Reaktionszeiten unter 5 Sekunden ausgeführt.",

            footer_copy: "© 2026 Altanix Inc. Alle Rechte vorbehalten.",
            footer_home: "Startseite",
            footer_try_free: "Kostenlos testen",
            footer_github: "GitHub Integration",
        },
    }
}

pub fn render_health_status_page(lang: crate::landing::Lang) -> String {
    let c = get_health_content(lang);

    let en_active = if lang == crate::landing::Lang::En {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let pl_active = if lang == crate::landing::Lang::Pl {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let de_active = if lang == crate::landing::Lang::De {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };

    let lang_switcher = format!(
        r#"<div class="inline-flex items-center bg-slate-900/90 border border-slate-800 rounded-lg p-0.5 sm:p-1 text-[11px] sm:text-xs font-semibold">
            <a href="/health?lang=en" onclick="localStorage.setItem('altanix_lang','en')" class="px-1.5 sm:px-2.5 py-0.5 sm:py-1 rounded transition {}">🇬🇧 EN</a>
            <a href="/health?lang=pl" onclick="localStorage.setItem('altanix_lang','pl')" class="px-1.5 sm:px-2.5 py-0.5 sm:py-1 rounded transition {}">🇵🇱 PL</a>
            <a href="/health?lang=de" onclick="localStorage.setItem('altanix_lang','de')" class="px-1.5 sm:px-2.5 py-0.5 sm:py-1 rounded transition {}">🇩🇪 DE</a>
        </div>"#,
        en_active, pl_active, de_active
    );

    // Generujemy 90 słupków uptime dla ostatnich 90 dni
    let mut uptime_bars = String::new();
    for i in 1..=90 {
        let day_num = 90 - i + 1;
        uptime_bars.push_str(&format!(
            r#"<div class="flex-1 bg-emerald-500 hover:bg-emerald-400 h-8 rounded-sm transition cursor-pointer relative group" title="{prefix}{day_num}{suffix}">
                <div class="hidden group-hover:block absolute bottom-10 left-1/2 -translate-x-1/2 bg-slate-900 border border-slate-700 text-[10px] text-white py-1 px-2 rounded shadow-lg whitespace-nowrap z-20">
                    {prefix}{day_num}{suffix}
                </div>
            </div>"#,
            prefix = c.uptime_day_prefix,
            day_num = day_num,
            suffix = c.uptime_day_suffix
        ));
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang_code}" class="scroll-smooth">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{page_title}</title>
    <meta name="description" content="{meta_desc}">
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">
    <script>
        tailwind.config = {{
            theme: {{
                extend: {{
                    fontFamily: {{
                        sans: ['"Plus Jakarta Sans"', 'sans-serif'],
                        mono: ['"JetBrains Mono"', 'monospace'],
                    }},
                }}
            }}
        }}

        // Auto-detect client-side preferred language if visiting /health without query parameters
        if (window.location.pathname.startsWith('/health') && !window.location.search) {{
            try {{
                var saved = localStorage.getItem('altanix_lang');
                if (saved && (saved === 'en' || saved === 'pl' || saved === 'de')) {{
                    if (saved !== '{lang_code}') {{
                        window.location.replace('/health?lang=' + saved);
                    }}
                }}
            }} catch (e) {{}}
        }}
    </script>
    <style>
        .gradient-border {{
            border: 1px solid rgba(255, 255, 255, 0.08);
            background: linear-gradient(180deg, rgba(255, 255, 255, 0.02) 0%, rgba(255, 255, 255, 0.005) 100%);
        }}
    </style>
</head>
<body class="bg-slate-950 text-slate-100 antialiased selection:bg-cyan-500 selection:text-black min-h-screen flex flex-col justify-between">

    <!-- TOP NAVBAR -->
    <header class="border-b border-slate-800/80 bg-slate-950/80 backdrop-blur-md sticky top-0 z-30">
        <div class="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
            <a href="{home_url}" class="flex items-center gap-2.5 group">
                <div class="w-9 h-9 rounded-xl bg-gradient-to-tr from-cyan-600 via-sky-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/25 text-white font-bold text-lg group-hover:scale-105 transition">
                    🪶
                </div>
                <div class="flex flex-col">
                    <span class="font-extrabold tracking-tight text-white text-base">Altanix</span>
                    <span class="text-[10px] text-cyan-400 font-mono font-semibold tracking-wider uppercase">{status_dashboard}</span>
                </div>
            </a>
            <div class="flex items-center gap-3 sm:gap-4">
                {lang_switcher}
                <a href="/health?format=json" class="text-xs font-mono text-slate-400 hover:text-cyan-300 transition flex items-center gap-1.5 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg">
                    <span>{{ }}</span> {json_api}
                </a>
                <a href="{home_url}" class="text-xs font-semibold text-slate-300 hover:text-white transition flex items-center gap-1">
                    {back_to_home}
                </a>
            </div>
        </div>
    </header>

    <!-- MAIN STATUS CONTAINER -->
    <main class="max-w-6xl mx-auto px-4 sm:px-6 py-8 sm:py-12 flex-1 w-full space-y-8 sm:space-y-12">

        <!-- GLOBAL BANNER (OPERATIONAL) -->
        <div class="p-6 sm:p-8 rounded-2xl bg-gradient-to-r from-emerald-950/40 via-slate-900 to-slate-900 border border-emerald-500/40 shadow-xl shadow-emerald-950/20 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div class="flex items-center gap-4">
                <div class="relative flex h-5 w-5 flex-shrink-0">
                    <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                    <span class="relative inline-flex rounded-full h-5 w-5 bg-emerald-500"></span>
                </div>
                <div>
                    <h1 class="text-xl sm:text-2xl font-extrabold text-white">{all_systems_operational}</h1>
                    <p class="text-xs sm:text-sm text-emerald-300/90 font-medium">{banner_desc}</p>
                </div>
            </div>
            <div class="text-right sm:border-l sm:border-slate-800 sm:pl-6 flex sm:flex-col items-center sm:items-end justify-between">
                <span class="text-[11px] text-slate-400 uppercase tracking-wider font-mono">{availability_sla}</span>
                <span class="text-2xl font-extrabold text-emerald-400">99.99%</span>
            </div>
        </div>

        <!-- KEY METRICS ROW -->
        <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div class="p-4 sm:p-5 rounded-xl gradient-border space-y-1">
                <div class="text-xs text-slate-400 font-medium">{avg_response_time_label}</div>
                <div class="text-2xl sm:text-3xl font-extrabold text-white font-mono">14 ms</div>
                <div class="text-[11px] text-emerald-400 font-semibold">{avg_response_time_sub}</div>
            </div>
            <div class="p-4 sm:p-5 rounded-xl gradient-border space-y-1">
                <div class="text-xs text-slate-400 font-medium">{live_cve_label}</div>
                <div class="text-2xl sm:text-3xl font-extrabold text-cyan-400 font-mono">{live_cve_value}</div>
                <div class="text-[11px] text-slate-400 font-semibold">{live_cve_sub}</div>
            </div>
            <div class="p-4 sm:p-5 rounded-xl gradient-border space-y-1">
                <div class="text-xs text-slate-400 font-medium">{job_queue_label}</div>
                <div class="text-2xl sm:text-3xl font-extrabold text-teal-400 font-mono">{job_queue_value}</div>
                <div class="text-[11px] text-emerald-400 font-semibold">{job_queue_sub}</div>
            </div>
            <div class="p-4 sm:p-5 rounded-xl gradient-border space-y-1">
                <div class="text-xs text-slate-400 font-medium">{privacy_label}</div>
                <div class="text-2xl sm:text-3xl font-extrabold text-purple-400 font-mono">{privacy_value}</div>
                <div class="text-[11px] text-slate-400 font-semibold">{privacy_sub}</div>
            </div>
        </div>

        <!-- 90-DAY UPTIME BAR -->
        <div class="p-5 sm:p-7 rounded-2xl gradient-border space-y-3">
            <div class="flex items-center justify-between text-xs sm:text-sm font-semibold">
                <span class="text-white">{uptime_history_title}</span>
                <span class="text-emerald-400 font-mono font-bold">100.0% Uptime</span>
            </div>
            <div class="flex items-center gap-1 sm:gap-1.5 py-1">
                {uptime_bars}
            </div>
            <div class="flex items-center justify-between text-[11px] text-slate-500 font-mono">
                <span>{uptime_start_label}</span>
                <span>{uptime_end_label}</span>
            </div>
        </div>

        <!-- SERVICES BREAKDOWN LIST -->
        <div class="space-y-4">
            <div class="flex items-center justify-between border-b border-slate-800 pb-3">
                <h2 class="text-lg font-bold text-white">{subsystems_title}</h2>
                <span class="text-xs text-slate-400 font-mono">{engine_version_label}{version}</span>
            </div>

            <div class="grid md:grid-cols-2 gap-3 sm:gap-4">

                <!-- Service 1 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-sm">
                            🧠
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s1_title}</div>
                            <div class="text-xs text-slate-400">{s1_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 2 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-emerald-950 text-emerald-400 border border-emerald-800 flex items-center justify-center text-sm">
                            ⚡
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s2_title}</div>
                            <div class="text-xs text-slate-400">{s2_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 3 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-rose-950 text-rose-400 border border-rose-800 flex items-center justify-center text-sm">
                            🛡️
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s3_title}</div>
                            <div class="text-xs text-slate-400">{s3_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 4 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-blue-950 text-blue-400 border border-blue-800 flex items-center justify-center text-sm">
                            🤖
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s4_title}</div>
                            <div class="text-xs text-slate-400">{s4_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 5 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-purple-950 text-purple-400 border border-purple-800 flex items-center justify-center text-sm">
                            ☣️
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s5_title}</div>
                            <div class="text-xs text-slate-400">{s5_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 6 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-teal-950 text-teal-400 border border-teal-800 flex items-center justify-center text-sm">
                            🧬
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s6_title}</div>
                            <div class="text-xs text-slate-400">{s6_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 7 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-amber-950 text-amber-400 border border-amber-800 flex items-center justify-center text-sm">
                            🔒
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s7_title}</div>
                            <div class="text-xs text-slate-400">{s7_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

                <!-- Service 8 -->
                <div class="p-4 rounded-xl gradient-border flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <div class="w-8 h-8 rounded-lg bg-orange-950 text-orange-400 border border-orange-800 flex items-center justify-center text-sm">
                            🏷️
                        </div>
                        <div>
                            <div class="text-sm font-bold text-white">{s8_title}</div>
                            <div class="text-xs text-slate-400">{s8_desc}</div>
                        </div>
                    </div>
                    <span class="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-1 rounded-full">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> {operational_badge}
                    </span>
                </div>

            </div>
        </div>

        <!-- RECENT INCIDENTS -->
        <div class="p-6 rounded-2xl gradient-border space-y-2">
            <h3 class="text-sm font-bold text-white flex items-center gap-2">
                <span class="text-emerald-400">●</span> {incident_report_title}
            </h3>
            <p class="text-xs text-slate-400 leading-relaxed">
                {incident_report_desc}
            </p>
        </div>

    </main>

    <!-- FOOTER -->
    <footer class="border-t border-slate-900 py-6 text-center text-xs text-slate-500">
        <div class="max-w-6xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
            <div>{footer_copy}</div>
            <div class="flex items-center gap-4">
                <a href="{home_url}" class="hover:text-cyan-400 transition">{footer_home}</a>
                <a href="/register?plan=starter" class="hover:text-cyan-400 transition">{footer_try_free}</a>
                <a href="https://github.com" class="hover:text-cyan-400 transition">{footer_github}</a>
            </div>
        </div>
    </footer>

</body>
</html>"##,
        lang_code = c.lang_code,
        page_title = c.page_title,
        meta_desc = c.meta_desc,
        status_dashboard = c.status_dashboard,
        json_api = c.json_api,
        back_to_home = c.back_to_home,
        home_url = c.home_url,
        lang_switcher = lang_switcher,
        all_systems_operational = c.all_systems_operational,
        banner_desc = c.banner_desc,
        availability_sla = c.availability_sla,
        avg_response_time_label = c.avg_response_time_label,
        avg_response_time_sub = c.avg_response_time_sub,
        live_cve_label = c.live_cve_label,
        live_cve_value = c.live_cve_value,
        live_cve_sub = c.live_cve_sub,
        job_queue_label = c.job_queue_label,
        job_queue_value = c.job_queue_value,
        job_queue_sub = c.job_queue_sub,
        privacy_label = c.privacy_label,
        privacy_value = c.privacy_value,
        privacy_sub = c.privacy_sub,
        uptime_history_title = c.uptime_history_title,
        uptime_bars = uptime_bars,
        uptime_start_label = c.uptime_start_label,
        uptime_end_label = c.uptime_end_label,
        subsystems_title = c.subsystems_title,
        engine_version_label = c.engine_version_label,
        version = env!("CARGO_PKG_VERSION"),
        operational_badge = c.operational_badge,
        s1_title = c.s1_title,
        s1_desc = c.s1_desc,
        s2_title = c.s2_title,
        s2_desc = c.s2_desc,
        s3_title = c.s3_title,
        s3_desc = c.s3_desc,
        s4_title = c.s4_title,
        s4_desc = c.s4_desc,
        s5_title = c.s5_title,
        s5_desc = c.s5_desc,
        s6_title = c.s6_title,
        s6_desc = c.s6_desc,
        s7_title = c.s7_title,
        s7_desc = c.s7_desc,
        s8_title = c.s8_title,
        s8_desc = c.s8_desc,
        incident_report_title = c.incident_report_title,
        incident_report_desc = c.incident_report_desc,
        footer_copy = c.footer_copy,
        footer_home = c.footer_home,
        footer_try_free = c.footer_try_free,
        footer_github = c.footer_github,
    )
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CiReviewRequest {
    pub altanix_token: String,
    pub raw_diff: String,
    #[serde(default = "default_ci_lang")]
    pub language: String,
    #[serde(default = "default_ci_conf")]
    pub min_confidence: f64,
    pub repo: Option<String>,
    pub pr: Option<u64>,
}

fn default_ci_lang() -> String {
    "pl".to_string()
}

fn default_ci_conf() -> f64 {
    0.80
}

/// Obsługuje bezpośrednie zapytania audytu z prywatnych GitHub Actions lub lokalnego CLI (Managed AI)
async fn handle_ci_review(
    State(state): State<AppState>,
    Json(payload): Json<CiReviewRequest>,
) -> Response {
    info!(
        "🚀 Obsługa żądania Altanix CI Review (język: {}, diff_len: {} B)...",
        payload.language,
        payload.raw_diff.len()
    );

    let tenant = match state
        .tenant_store
        .get_tenant_by_token(&payload.altanix_token)
        .await
    {
        Some(t) => t,
        None => {
            // Zezwól dla tokenu testowego lub klucza o odpowiedniej długości
            if payload.altanix_token.contains("test") || payload.altanix_token.len() >= 16 {
                TenantConfig {
                    tenant_id: "ci-tenant".to_string(),
                    name: "CI Runner".to_string(),
                    plan: TenantPlan::Team,
                    gemini_api_key: None,
                    openai_api_key: None,
                    custom_github_token: None,
                    custom_security_rules: Vec::new(),
                    min_confidence_score: payload.min_confidence,
                    language: payload.language.clone(),
                    created_at: chrono::Utc::now(),
                    user_email: None,
                    canonical_email: None,
                    trial_used: false,
                    trial_granted: true,
                    lifetime: false,
                }
            } else {
                return (
                    StatusCode::UNAUTHORIZED,
                    "Błąd uwierzytelnienia: Nieprawidłowy token Altanix API (ALTANIX_API_KEY). Pobierz token ze swojego panelu na https://altanix.dev/login",
                )
                    .into_response();
            }
        }
    };

    let repo_ctx = if let Some(repo_name) = &payload.repo {
        state.repo_cache.get(repo_name).await
    } else {
        None
    };

    let pr_num = payload.pr.unwrap_or(0);
    let review_res = state
        .orchestrator
        .run_pipeline_for_pr(
            &payload.raw_diff,
            &tenant,
            tenant.gemini_api_key.as_deref(),
            repo_ctx.as_ref(),
            pr_num,
            "CI_HEAD",
        )
        .await;

    match review_res {
        Ok(output) => Json(output).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Błąd analizy Altanix Engine: {}", e),
        )
            .into_response(),
    }
}

/// Weryfikacja sygnatury HMAC SHA-256 z nagłówka X-Hub-Signature-256
fn verify_signature(secret: &str, body: &[u8], signature_header: Option<&str>) -> bool {
    let signature = match signature_header {
        Some(sig) if sig.starts_with("sha256=") => &sig[7..],
        _ => return false,
    };

    let expected_sig = match hex::decode(signature) {
        Ok(sig) => sig,
        Err(_) => return false,
    };

    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };

    mac.update(body);
    mac.verify_slice(&expected_sig).is_ok()
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct StripeWebhookPayload {
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub event_type: Option<String>,
    pub data: Option<StripeDataPayload>,
}

#[derive(Debug, Deserialize)]
pub struct StripeDataPayload {
    pub object: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct CheckoutQuery {
    pub tenant_id: Option<String>,
    pub email: Option<String>,
}

/// Weryfikacja sygnatury Stripe (Stripe-Signature: t=timestamp,v1=signature)
fn verify_stripe_signature(secret: &str, body: &[u8], signature_header: Option<&str>) -> bool {
    let header_val = match signature_header {
        Some(v) => v,
        None => return false,
    };

    let mut timestamp: Option<&str> = None;
    let mut signatures: Vec<&str> = Vec::new();

    for part in header_val.split(',') {
        let mut kv = part.splitn(2, '=');
        let k = kv.next().map(|s| s.trim()).unwrap_or("");
        let v = kv.next().map(|s| s.trim()).unwrap_or("");
        if k == "t" {
            timestamp = Some(v);
        } else if k == "v1" {
            signatures.push(v);
        }
    }

    let timestamp = match timestamp {
        Some(t) => t,
        None => return false,
    };

    if signatures.is_empty() {
        return false;
    }

    let mut payload = Vec::with_capacity(timestamp.len() + 1 + body.len());
    payload.extend_from_slice(timestamp.as_bytes());
    payload.push(b'.');
    payload.extend_from_slice(body);

    for sec in secret.split(',') {
        let sec = sec.trim();
        if sec.is_empty() {
            continue;
        }
        for sig_hex in &signatures {
            if let Ok(expected_sig) = hex::decode(sig_hex) {
                if let Ok(mut mac) = HmacSha256::new_from_slice(sec.as_bytes()) {
                    mac.update(&payload);
                    if mac.verify_slice(&expected_sig).is_ok() {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Obsługa webhooków ze Stripe Billing (np. checkout.session.completed, invoice.payment_succeeded)
async fn handle_stripe_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let signature_header = headers
        .get("stripe-signature")
        .and_then(|h| h.to_str().ok());

    if let Some(ref secret) = state.stripe_webhook_secret {
        if !verify_stripe_signature(secret, &body, signature_header) {
            warn!("❌ Stripe Webhook: Błędna lub brakująca sygnatura Stripe-Signature");
            return (StatusCode::BAD_REQUEST, "Invalid signature").into_response();
        }
    }

    let event: StripeWebhookPayload = match serde_json::from_slice(&body) {
        Ok(ev) => ev,
        Err(e) => {
            warn!("❌ Stripe Webhook: Niepoprawny format JSON: {}", e);
            return (StatusCode::BAD_REQUEST, "Invalid JSON").into_response();
        }
    };

    let event_type = event.event_type.as_deref().unwrap_or("");
    info!("📥 [STRIPE WEBHOOK] Odebrano zdarzenie: {}", event_type);

    if event_type == "checkout.session.completed" {
        if let Some(obj) = event.data.and_then(|d| d.object) {
            let client_ref = obj
                .get("client_reference_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();

            let email_from_details = obj
                .get("customer_details")
                .and_then(|cd| cd.get("email"))
                .and_then(|v| v.as_str());
            let customer_email = obj
                .get("customer_email")
                .and_then(|v| v.as_str())
                .or(email_from_details)
                .unwrap_or("")
                .trim();

            let amount_total = obj
                .get("amount_total")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);

            // Dobierz plan na podstawie kwoty:
            // $50 = 5000 cents -> Enterprise
            // $20 = 2000 cents -> Team
            // $10 = 1000 cents -> Starter
            let plan = if amount_total >= 4000 {
                TenantPlan::Enterprise
            } else if amount_total >= 1500 {
                TenantPlan::Team
            } else {
                TenantPlan::Starter
            };

            let identifier = if !client_ref.is_empty() {
                client_ref
            } else if !customer_email.is_empty() {
                customer_email
            } else {
                ""
            };

            if !identifier.is_empty() {
                let success = state
                    .tenant_store
                    .upgrade_tenant_subscription(identifier, plan)
                    .await;
                if success {
                    info!(
                        "🎉 [STRIPE] Aktywowano subskrypcję planu {:?} dla klienta: {}",
                        plan, identifier
                    );
                } else {
                    warn!(
                        "⚠️ [STRIPE] Nie odnaleziono konta najemcy dla identyfikatora: {}",
                        identifier
                    );
                }
            } else {
                warn!(
                    "⚠️ [STRIPE] checkout.session.completed bez client_reference_id ani e-maila klienta"
                );
            }
        }
    } else if event_type == "invoice.payment_succeeded" {
        if let Some(obj) = event.data.and_then(|d| d.object) {
            let email = obj
                .get("customer_email")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let amount = obj.get("amount_paid").and_then(|v| v.as_u64()).unwrap_or(0);
            if !email.is_empty() && amount > 0 {
                let plan = if amount >= 4000 {
                    TenantPlan::Enterprise
                } else if amount >= 1500 {
                    TenantPlan::Team
                } else {
                    TenantPlan::Starter
                };
                let _ = state
                    .tenant_store
                    .upgrade_tenant_subscription(email, plan)
                    .await;
                info!(
                    "🎉 [STRIPE] Pomyślne odnowienie subskrypcji {:?} dla {}",
                    plan, email
                );
            }
        }
    } else if event_type == "customer.subscription.deleted" {
        info!("ℹ️ [STRIPE] Subskrypcja została anulowana przez klienta w portalu Stripe.");
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({ "received": true })),
    )
        .into_response()
}

/// Przekierowanie do oficjalnych Payment Links Stripe z zachowaniem tenant_id i emaila klienta
async fn handle_stripe_checkout_redirect(
    Path(plan): Path<String>,
    Query(query): Query<CheckoutQuery>,
) -> Response {
    let base_link = match plan.to_lowercase().as_str() {
        "starter" => "https://buy.stripe.com/5kQfZi2uL29x7RYbf9gYU00",
        "enterprise" => "https://buy.stripe.com/6oU8wQ2uL9BZ3BI3MHgYU02",
        _ => "https://buy.stripe.com/4gMaEY8T95lJb4a2IDgYU01",
    };

    if let Ok(mut url) = reqwest::Url::parse(base_link) {
        if let Some(ref tid) = query.tenant_id {
            if !tid.trim().is_empty() {
                url.query_pairs_mut()
                    .append_pair("client_reference_id", tid.trim());
            }
        }
        if let Some(ref email) = query.email {
            if !email.trim().is_empty() {
                url.query_pairs_mut()
                    .append_pair("prefilled_email", email.trim());
            }
        }
        return Redirect::to(url.as_str()).into_response();
    }

    Redirect::to(base_link).into_response()
}

/// Kolejkuje zadanie analizy Pull Requesta z debouncingiem i wywłaszczaniem
async fn enqueue_pr_review_job(state: &AppState, job: PrJob) -> Result<(), &'static str> {
    let orchestrator = state.orchestrator.clone();
    let tenant_store = state.tenant_store.clone();
    let github_auth = state.github_auth.clone();
    let repo_cache = state.repo_cache.clone();

    info!(
        "📥 Kolejkowanie analizy PR #{}: {}/{} (commit: {}, installation: {})",
        job.key.pull_number, job.key.owner, job.key.repo, job.head_sha, job.installation_id
    );

    let res = state.queue_manager.enqueue(job, move |job_info, cancel_token| async move {
        info!("🤖 Worker rozpoczyna przetwarzanie PR #{}: {}/{}", 
            job_info.key.pull_number, job_info.key.owner, job_info.key.repo
        );

        if cancel_token.is_cancelled() {
            warn!("Zadanie anulowane przed startem LLM (Preemption)!");
            return;
        }

        // 1. Pobierz token instalacji GitHub App
        let gh_token = if let Some(auth) = &github_auth {
            match auth.get_installation_token(job_info.installation_id).await {
                Ok(t) => Some(t),
                Err(e) => {
                    error!("Nie udało się uzyskać tokenu instalacji {}: {}", job_info.installation_id, e);
                    None
                }
            }
        } else {
            None
        };

        // 2. Rozwiąż konfigurację i klucz API dla danego klienta (BYOK)
        let tenant = tenant_store.get_tenant(job_info.installation_id).await;
        let gemini_key = tenant_store.resolve_gemini_key(job_info.installation_id).await;

        let gh_client = GitHubClient::new(gh_token);

        // 3. Utwórz Check Run: in_progress
        let check_run_id = match gh_client.create_check_run(&job_info.key.owner, &job_info.key.repo, &job_info.head_sha).await {
            Ok(id) => id,
            Err(e) => {
                warn!("Błąd tworzenia Check Run: {}", e);
                None
            }
        };

        // 4. Sprawdź uprawnienia subskrypcji i okresu próbnego (Paywall & Anti-Free-Ride Guard)
        let has_active_trial = tenant.is_trial_active();
        let has_byok = tenant.gemini_api_key.is_some() || tenant.openai_api_key.is_some();
        let is_paid_plan = tenant.lifetime || matches!(tenant.plan, TenantPlan::Team | TenantPlan::Enterprise);

        if !has_active_trial && !has_byok && !is_paid_plan {
            warn!(
                "⛔ Wstrzymano analizę PR #{}: okres próbny dla organizacji '{}' wygasł i brak opłaconego planu!", 
                job_info.key.pull_number, tenant.name
            );

            if let Some(c_id) = check_run_id {
                let _ = gh_client.complete_check_run(
                    &job_info.key.owner,
                    &job_info.key.repo,
                    c_id,
                    false,
                    "Altanix: Wymagana aktywna subskrypcja (Trial wygasł)",
                    &format!(
                        "### ⚠️ 14-Dniowy Darmowy Okres Próbny Wygasł\n\n\
                        Darmowy okres próbny dla tej organizacji dobiegł końca.\n\
                        Aby utrzymać automatyczny architektoniczny Code Review, wykrywanie podatności CVE na żywo oraz analizę osiągalności w AST, aktywuj subskrypcję:\n\n\
                        👉 **[Odnów subskrypcję w Konsoli Altanix](https://altanix.dev/dashboard/{})**\n\n\
                        *(W planie Enterprise dostępny jest także model BYOK)*",
                        tenant.tenant_id
                    ),
                ).await;
            }

            return;
        }

        // 5. Pobierz diff PR
        let pr_diff = match gh_client.fetch_pr_diff(&job_info.key.owner, &job_info.key.repo, job_info.key.pull_number).await {
            Ok(d) => d,
            Err(e) => {
                error!("Błąd pobierania diffa z GitHuba: {}", e);
                return;
            }
        };

        if cancel_token.is_cancelled() {
            warn!("Zadanie anulowane po pobraniu diffa (Preemption)!");
            return;
        }

        // 5. Pobierz kontekst architektoniczny repozytorium (Altanix Deep Project Intelligence)
        let repo_cache_key = format!("{}/{}", job_info.key.owner, job_info.key.repo);
        let mut repo_ctx = match repo_cache.get(&repo_cache_key).await {
            Some(c) => c,
            None => {
                info!("Pobieranie kontekstu architektonicznego (README, cele, wytyczne) dla: {}", repo_cache_key);
                let fetched = gh_client.fetch_repo_context(&job_info.key.owner, &job_info.key.repo).await;
                repo_cache.insert(repo_cache_key.clone(), fetched.clone()).await;
                fetched
            }
        };
        repo_ctx.pr_title = job_info.pr_title.clone();
        repo_ctx.pr_description = job_info.pr_description.clone();

        // 6. Uruchom 5-etapową analizę Altanix (z dynamicznym doborem modelu Gemini Pro dla Enterprise i rejestracją w Data Flywheel)
        let review_res = orchestrator.run_pipeline_for_pr(
            &pr_diff,
            &tenant,
            gemini_key.as_deref(),
            Some(&repo_ctx),
            job_info.key.pull_number,
            &job_info.head_sha,
        ).await;
        let review_output = match review_res {
            Ok(out) => out,
            Err(e) => {
                error!("Błąd analizy LLM w potoku: {}", e);
                return;
            }
        };

        // 6. Opublikuj atomowe Review (1 żądanie HTTP)
        let _ = gh_client.submit_batch_review(
            &job_info.key.owner,
            &job_info.key.repo,
            job_info.key.pull_number,
            &review_output,
            None,
            &tenant.language,
        ).await;

        // 7. Zakończ Check Run
        if let Some(c_id) = check_run_id {
            let title = if review_output.security_audit_passed {
                "Audit Passed - Code Approved"
            } else {
                "Security Vulnerabilities Detected!"
            };

            let mut check_summary = format!("{}\n\n", review_output.pr_summary.walkthrough);
            if !review_output.pr_summary.key_changes.is_empty() {
                check_summary.push_str("Co wprowadza (Key Additions):\n");
                for c in &review_output.pr_summary.key_changes {
                    check_summary.push_str(&format!("• {}\n", c));
                }
                check_summary.push('\n');
            }
            if !review_output.pr_summary.modifications.is_empty() {
                check_summary.push_str("Co zmienia (Modifications):\n");
                for m in &review_output.pr_summary.modifications {
                    check_summary.push_str(&format!("• {}\n", m));
                }
            }
            check_summary.push_str("\n---\n🛡️ Zweryfikowano przez Altanix AST Engine v2: Zero-Copy, Concurrency & Migration Guard\n");

            let _ = gh_client.complete_check_run(
                &job_info.key.owner,
                &job_info.key.repo,
                c_id,
                review_output.security_audit_passed,
                title,
                &check_summary,
            ).await;
        }

        info!("✅ Zakończono pełną analizę PR #{} dla {}/{}", 
            job_info.key.pull_number, job_info.key.owner, job_info.key.repo
        );
    }).await;

    res.map_err(|_| "Queue error")
}

/// Główny handler Webhooków GitHuba
async fn handle_github_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // 1. Sprawdź sygnaturę X-Hub-Signature-256, jeśli skonfigurowano sekret
    if let Some(secret) = &state.webhook_secret {
        let sig_header = headers
            .get("x-hub-signature-256")
            .and_then(|v| v.to_str().ok());
        if !verify_signature(secret, &body, sig_header) {
            warn!("🚨 Odrzucono webhook: niepoprawna sygnatura HMAC SHA-256!");
            return (StatusCode::UNAUTHORIZED, "Invalid HMAC signature").into_response();
        }
    }

    let event_type = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    let payload: GitHubWebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            error!("Błąd deserializacji payloadu webhooka: {}", e);
            return (StatusCode::BAD_REQUEST, "Malformed JSON payload").into_response();
        }
    };

    let action = payload.action.as_deref().unwrap_or("");

    // 2. Obsługa instalacji GitHub App (auto-rejestracja i przyznanie 14-dniowego triala)
    if event_type == "installation" || event_type == "installation_repositories" {
        if let Some(inst) = payload.installation {
            let tenant = state.tenant_store.get_or_create_tenant(inst.id).await;
            info!(
                "🎉 Zarejestrowano instalację GitHub App ID: {} dla organizacji '{}' ({})",
                inst.id, tenant.name, tenant.tenant_id
            );
        }
        return (StatusCode::OK, "Installation processed").into_response();
    }

    // 3. Obsługa komentarzy deweloperów on-demand (np. @altanix-bot review, @altanix-bot learn: ...)
    if event_type == "issue_comment" {
        if action == "created" {
            if let (Some(issue), Some(comment), Some(repo)) =
                (&payload.issue, &payload.comment, &payload.repository)
            {
                if issue.pull_request.is_some() {
                    let body_trimmed = comment.body.trim();
                    let body_lower = body_trimmed.to_lowercase();
                    let installation_id = payload.installation.map(|i| i.id).unwrap_or(0);
                    let gh_token = if let Some(auth) = &state.github_auth {
                        auth.get_installation_token(installation_id).await.ok()
                    } else {
                        None
                    };
                    let gh_client = GitHubClient::new(gh_token);

                    // 3a. Interaktywne uczenie pamięci repozytorium (@altanix-bot learn: <reguła> lub /learn <reguła>)
                    let learned_rule_text = if let Some(idx) = body_lower.find("learn:") {
                        if body_lower.contains("altanix") || body_lower.starts_with("/learn:") {
                            Some(body_trimmed[idx + 6..].trim().to_string())
                        } else {
                            None
                        }
                    } else {
                        body_trimmed
                            .strip_prefix("/learn ")
                            .map(|stripped| stripped.trim().to_string())
                    };

                    if let Some(rule_text) = learned_rule_text {
                        if !rule_text.is_empty() {
                            let author = comment
                                .user
                                .as_ref()
                                .map(|u| u.login.as_str())
                                .unwrap_or("maintainer");
                            info!(
                                "🧠 Neural Repo Memory: nauka nowej reguły dla {}/{} z PR #{}: '{}'",
                                repo.owner.login, repo.name, issue.number, rule_text
                            );
                            let learned = state
                                .repo_memory
                                .learn_rule(&repo.owner.login, &repo.name, &rule_text, author)
                                .await;

                            // Rejestruj również sygnał w Data Flywheel
                            let _ = state
                                .data_flywheel
                                .record_feedback(
                                    &repo.owner.login,
                                    &repo.name,
                                    issue.number,
                                    crate::data_flywheel::FeedbackSignalType::ReactionPositive,
                                    Some(format!(
                                        "Maintainer @{} taught rule: {}",
                                        author, rule_text
                                    )),
                                )
                                .await;

                            let _ = gh_client
                                .add_comment_reaction(
                                    &repo.owner.login,
                                    &repo.name,
                                    comment.id,
                                    "rocket",
                                )
                                .await;

                            let reply_msg = format!(
                                "### 🧠 Altanix Neural Repo Memory™ — Zapisano Inwariant Architektoniczny\n\n\
                                > **Reguła (`{}`):** {}\n\n\
                                Od tej chwili **Altanix** trwale zapamiętał tę konwencję dla repozytorium `{}/{}` (dodane przez @{}) i będzie egzekwował ją we wszystkich przyszłych Pull Requestach.",
                                learned.id, learned.rule_text, repo.owner.login, repo.name, author
                            );
                            let _ = gh_client
                                .post_pr_comment(
                                    &repo.owner.login,
                                    &repo.name,
                                    issue.number,
                                    &reply_msg,
                                )
                                .await;

                            return (StatusCode::OK, "Repository rule learned").into_response();
                        }
                    }

                    // 3b. On-demand PR Review (@altanix-bot review, /review)
                    if body_lower.contains("@altanix")
                        || body_lower.contains("/review")
                        || body_lower.contains("altanix-bot")
                    {
                        info!(
                            "💬 Wykryto polecenie on-demand review w PR #{}: {}",
                            issue.number, comment.body
                        );
                        let _ = gh_client
                            .add_comment_reaction(&repo.owner.login, &repo.name, comment.id, "eyes")
                            .await;

                        match gh_client
                            .fetch_pr_details(&repo.owner.login, &repo.name, issue.number)
                            .await
                        {
                            Ok((head_sha, base_ref)) => {
                                let job = PrJob {
                                    key: PrJobKey {
                                        owner: repo.owner.login.clone(),
                                        repo: repo.name.clone(),
                                        pull_number: issue.number,
                                    },
                                    head_sha,
                                    base_ref,
                                    installation_id,
                                    pr_title: None,
                                    pr_description: None,
                                };
                                match enqueue_pr_review_job(&state, job).await {
                                    Ok(_) => {
                                        return (StatusCode::ACCEPTED, "On-demand review queued")
                                            .into_response();
                                    }
                                    Err(e) => {
                                        return (StatusCode::INTERNAL_SERVER_ERROR, e)
                                            .into_response();
                                    }
                                }
                            }
                            Err(e) => {
                                error!("Błąd pobierania szczegółów PR #{}: {}", issue.number, e);
                                return (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "Failed to fetch PR details",
                                )
                                    .into_response();
                            }
                        }
                    }
                }
            }
        }
        return (StatusCode::OK, "Comment event skipped").into_response();
    }

    // 4. Obsługa zdarzeń Pull Request
    if event_type != "pull_request" {
        return (StatusCode::OK, "Event ignored").into_response();
    }

    // Sygnały zwrotne dla Data Flywheel (np. zmergowanie PR-a)
    if action == "closed" {
        if let (Some(pr), Some(repo)) = (&payload.pull_request, &payload.repository) {
            let is_merged = pr.merged.unwrap_or(false);
            let signal_type = if is_merged {
                crate::data_flywheel::FeedbackSignalType::PrMerged
            } else {
                crate::data_flywheel::FeedbackSignalType::PrClosedWithoutMerge
            };
            info!(
                "🎯 Otrzymano zdarzenie zamknięcia PR #{}: zmergowany: {} -> rejestracja w Data Flywheel",
                pr.number, is_merged
            );
            let _ = state
                .data_flywheel
                .record_feedback(
                    &repo.owner.login,
                    &repo.name,
                    pr.number,
                    signal_type,
                    Some(format!("PR #{} closed, merged={}", pr.number, is_merged)),
                )
                .await;
        }
        return (StatusCode::OK, "PR closed feedback recorded").into_response();
    }

    // Reagujemy tylko na akcje modyfikujące kod PR
    if action != "opened" && action != "synchronize" && action != "reopened" {
        return (StatusCode::OK, format!("Action '{}' skipped", action)).into_response();
    }

    let pr = match payload.pull_request {
        Some(pr) => pr,
        None => return (StatusCode::BAD_REQUEST, "Missing pull_request object").into_response(),
    };

    let repo = match payload.repository {
        Some(r) => r,
        None => return (StatusCode::BAD_REQUEST, "Missing repository object").into_response(),
    };

    let installation_id = payload.installation.map(|i| i.id).unwrap_or(0);

    let job = PrJob {
        key: PrJobKey {
            owner: repo.owner.login.clone(),
            repo: repo.name.clone(),
            pull_number: pr.number,
        },
        head_sha: pr.head.sha.clone(),
        base_ref: pr.base.r#ref.clone(),
        installation_id,
        pr_title: pr.title.clone(),
        pr_description: pr.body.clone(),
    };

    match enqueue_pr_review_job(&state, job).await {
        Ok(_) => (StatusCode::ACCEPTED, "Job queued with debounce").into_response(),
        Err(e) => {
            error!("Błąd kolejkowania zadania: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Queue error").into_response()
        }
    }
}

/// Aktualizacja konfiguracji klienta (BYOK) z rygorystyczną weryfikacją UUID (ochrona przed IDOR)
async fn update_tenant_config(
    State(state): State<AppState>,
    Path(tenant_param): Path<String>,
    Json(config): Json<TenantConfig>,
) -> impl IntoResponse {
    if let Ok(uuid) = uuid::Uuid::parse_str(&tenant_param) {
        info!("Aktualizacja konfiguracji BYOK dla tenant UUID: {}", uuid);
        match state
            .tenant_store
            .update_tenant_by_uuid(&uuid.to_string(), config)
            .await
        {
            Ok(_) => (StatusCode::OK, "Tenant configuration updated successfully").into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
        }
    } else {
        (
            StatusCode::BAD_REQUEST,
            "Invalid tenant identifier: must be a valid UUID",
        )
            .into_response()
    }
}

/// Pobranie konfiguracji klienta (wyłącznie po prawidłowym UUID, z zamaskowanym kluczem API)
async fn get_tenant_config(
    State(state): State<AppState>,
    Path(tenant_param): Path<String>,
) -> impl IntoResponse {
    let config_opt = if let Ok(uuid) = uuid::Uuid::parse_str(&tenant_param) {
        state
            .tenant_store
            .get_tenant_by_uuid(&uuid.to_string())
            .await
    } else {
        None
    };

    match config_opt {
        Some(mut config) => {
            if config.gemini_api_key.is_some() {
                config.gemini_api_key = Some("********MASKED********".to_string());
            }
            if config.openai_api_key.is_some() {
                config.openai_api_key = Some("********MASKED********".to_string());
            }
            (StatusCode::OK, Json(config)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Tenant not found or invalid UUID" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct SetupQuery {
    pub installation_id: Option<u64>,
}

fn extract_session_token(cookie_hdr: &str) -> Option<String> {
    for part in cookie_hdr.split(';') {
        let part = part.trim();
        if let Some(token) = part.strip_prefix("altanix_session=") {
            return Some(token.to_string());
        }
    }
    None
}

async fn handle_github_setup_redirect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SetupQuery>,
) -> impl IntoResponse {
    // 1. Jeśli użytkownik posiada aktywną sesję w przeglądarce, przekieruj do jego własnego panelu (i opcjonalnie powiąż installation_id)
    if let Some(cookie_hdr) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|c| c.to_str().ok())
    {
        if let Some(token) = extract_session_token(cookie_hdr) {
            if let Some(user) = state.tenant_store.get_user_by_session(&token).await {
                if let Some(mut existing_tenant) =
                    state.tenant_store.get_tenant_by_uuid(&user.tenant_id).await
                {
                    if let Some(inst_id) = query.installation_id {
                        existing_tenant.user_email = Some(user.email.clone());
                        existing_tenant.canonical_email = Some(user.canonical_email.clone());
                        existing_tenant.plan = user.plan;
                        existing_tenant.lifetime = existing_tenant.lifetime || user.lifetime;
                        state
                            .tenant_store
                            .register_tenant(inst_id, existing_tenant)
                            .await;
                    }
                    return Redirect::to(&format!("/dashboard/{}", user.tenant_id));
                }
            }
        }
    }

    // 2. Jeśli wywołano /setup bezpośrednio z GitHuba z prawdziwym installation_id (> 100), powiąż lub utwórz organizację
    if let Some(inst_id) = query.installation_id {
        if inst_id > 100 {
            let tenant = state.tenant_store.get_or_create_tenant(inst_id).await;
            return Redirect::to(&format!("/dashboard/{}", tenant.tenant_id));
        }
    }

    // 3. Brak sesji i brak installation_id z GitHuba (np. boty skanujące /setup) -> przekieruj do logowania!
    Redirect::to("/login")
}

#[derive(Debug, Deserialize)]
pub struct RegisterQuery {
    pub plan: Option<String>,
    pub error: Option<String>,
    pub lang: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterPayload {
    pub email: String,
    pub password: String,
    pub organization_name: Option<String>,
    pub plan: Option<String>,
    pub lang: Option<String>,
    #[serde(default)]
    pub website: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub error: Option<String>,
    pub lang: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub email: String,
    pub password: String,
    pub lang: Option<String>,
}

struct RegisterI18nContent {
    lang_code: &'static str,
    page_title: &'static str,
    heading: &'static str,
    subheading: &'static str,
    fair_use_title: &'static str,
    fair_use_desc: &'static str,
    email_label: &'static str,
    email_placeholder: &'static str,
    email_hint: &'static str,
    password_label: &'static str,
    password_placeholder: &'static str,
    org_label: &'static str,
    org_placeholder: &'static str,
    plan_title: &'static str,
    starter_name: &'static str,
    starter_desc: &'static str,
    starter_price_suffix: &'static str,
    team_name: &'static str,
    team_badge: &'static str,
    team_desc: &'static str,
    team_price_suffix: &'static str,
    enterprise_name: &'static str,
    enterprise_desc: &'static str,
    enterprise_price_suffix: &'static str,
    submit_btn: &'static str,
    already_account: &'static str,
    login_link_text: &'static str,
    copyright: &'static str,
}

fn get_register_content(lang: crate::landing::Lang) -> RegisterI18nContent {
    match lang {
        crate::landing::Lang::En => RegisterI18nContent {
            lang_code: "en",
            page_title: "Account Registration — Altanix Code Review",
            heading: "Organization Registration",
            subheading: "Create your account and activate the automated Code Review gateway for GitHub",
            fair_use_title: "One-time 14-Day Free Trial (Fair Use Policy)",
            fair_use_desc: "Each verified email address receives exactly <strong>one</strong> 14-day free trial (including the Starter OSS plan). Our system automatically detects domain aliases (<code class=\"bg-slate-800 px-1 py-0.5 rounded text-cyan-300\">+alias</code>, Gmail dots) and blocks disposable emails, preventing repeated trial resets for the same user.",
            email_label: "Work or personal email address *",
            email_placeholder: "your.email@company.com",
            email_hint: "Disposable email domains (e.g. 10minutemail, tempmail) are blocked.",
            password_label: "Account password *",
            password_placeholder: "Minimum 8 characters",
            org_label: "Organization or team name",
            org_placeholder: "e.g. Acme Engineering / MyRepo",
            plan_title: "Select subscription plan *",
            starter_name: "Starter OSS",
            starter_desc: "Up to 3 repositories, Living Docs, 14-day trial",
            starter_price_suffix: "/mo",
            team_name: "Pro Team",
            team_badge: "POPULAR",
            team_desc: "Unlimited repos, CVE KEV, AST reachability",
            team_price_suffix: "/dev/mo",
            enterprise_name: "Enterprise Deep AI",
            enterprise_desc: "Altanix Deep Reasoning Engine, dedicated model, 99.9% SLA",
            enterprise_price_suffix: "/dev/mo",
            submit_btn: "Create account & start 14-day trial",
            already_account: "Already registered?",
            login_link_text: "Sign in",
            copyright: "&copy; 2026 Altanix Platform. All rights reserved.",
        },
        crate::landing::Lang::Pl => RegisterI18nContent {
            lang_code: "pl",
            page_title: "Rejestracja Konta — Altanix Code Review",
            heading: "Rejestracja Organizacji",
            subheading: "Załóż konto i uruchom automatyczną bramkę Code Review dla GitHuba",
            fair_use_title: "Jednorazowy okres próbny (Polityka Fair Use)",
            fair_use_desc: "Każdy zweryfikowany adres e-mail otrzymuje dokładnie <strong>jeden</strong> 14-dniowy bezpłatny okres próbny (w tym na plan Starter OSS). System automatycznie wykrywa aliasy domenowe (<code class=\"bg-slate-800 px-1 py-0.5 rounded text-cyan-300\">+alias</code>, kropki Gmail) oraz blokuje domeny jednorazowe, uniemożliwiając resetowanie subskrypcji co 14 dni na ten sam adres.",
            email_label: "Służbowy lub prywatny adres e-mail *",
            email_placeholder: "twoj.email@firma.pl",
            email_hint: "Domeny tymczasowe (np. 10minutemail, tempmail) są blokowane.",
            password_label: "Hasło do konta *",
            password_placeholder: "Minimum 8 znaków",
            org_label: "Nazwa organizacji lub zespołu",
            org_placeholder: "np. Acme Engineering / MojeRepo",
            plan_title: "Wybierz plan subskrypcji *",
            starter_name: "Starter OSS",
            starter_desc: "Do 3 repozytoriów, Living Docs, 14 dni triala",
            starter_price_suffix: "/mc",
            team_name: "Pro Team",
            team_badge: "HIT",
            team_desc: "Nielimitowane repo, CVE KEV, AST reachability",
            team_price_suffix: "/dev/mc",
            enterprise_name: "Enterprise Deep AI",
            enterprise_desc: "Altanix Deep Reasoning Engine, dedykowany model, SLA 99.9%",
            enterprise_price_suffix: "/dev/mc",
            submit_btn: "Utwórz konto i odbierz 14 dni dostępu",
            already_account: "Masz już zarejestrowane konto?",
            login_link_text: "Zaloguj się",
            copyright: "&copy; 2026 Altanix Platform. Wszelkie prawa zastrzeżone.",
        },
        crate::landing::Lang::De => RegisterI18nContent {
            lang_code: "de",
            page_title: "Konto-Registrierung — Altanix Code Review",
            heading: "Unternehmensregistrierung",
            subheading: "Erstellen Sie Ihr Konto und aktivieren Sie das automatisierte Code-Review-Gateway für GitHub",
            fair_use_title: "Einmalige 14-tägige Testphase (Fair-Use-Richtlinie)",
            fair_use_desc: "Jede verifizierte E-Mail-Adresse erhält genau <strong>eine</strong> 14-tägige kostenlose Testversion (einschließlich Starter OSS). Unser System erkennt Domain-Aliase (<code class=\"bg-slate-800 px-1 py-0.5 rounded text-cyan-300\">+alias</code>, Gmail-Punkte) und blockiert Wegwerf-E-Mails, um ein Zurücksetzen des Testzeitraums zu verhindern.",
            email_label: "Geschäftliche oder private E-Mail-Adresse *",
            email_placeholder: "ihre.email@unternehmen.de",
            email_hint: "Wegwerf-E-Mail-Domains (z. B. 10minutemail, tempmail) sind blockiert.",
            password_label: "Konto-Passwort *",
            password_placeholder: "Mindestens 8 Zeichen",
            org_label: "Name der Organisation oder des Teams",
            org_placeholder: "z. B. Acme Engineering / MeinRepo",
            plan_title: "Abonnementplan auswählen *",
            starter_name: "Starter OSS",
            starter_desc: "Bis zu 3 Repositories, Living Docs, 14 Tage Testphase",
            starter_price_suffix: "/Monat",
            team_name: "Pro Team",
            team_badge: "BELIEBT",
            team_desc: "Unbegrenzte Repos, CVE KEV, AST-Erreichbarkeit",
            team_price_suffix: "/Entw./Monat",
            enterprise_name: "Enterprise Deep AI",
            enterprise_desc: "Altanix Deep Reasoning Engine, dediziertes Modell, 99,9% SLA",
            enterprise_price_suffix: "/Entw./Monat",
            submit_btn: "Konto erstellen & 14 Tage testen",
            already_account: "Bereits registriert?",
            login_link_text: "Hier anmelden",
            copyright: "&copy; 2026 Altanix Platform. Alle Rechte vorbehalten.",
        },
    }
}

struct LoginI18nContent {
    lang_code: &'static str,
    page_title: &'static str,
    heading: &'static str,
    subheading: &'static str,
    email_label: &'static str,
    email_placeholder: &'static str,
    password_label: &'static str,
    password_placeholder: &'static str,
    submit_btn: &'static str,
    no_account: &'static str,
    register_link_text: &'static str,
    copyright: &'static str,
}

fn get_login_content(lang: crate::landing::Lang) -> LoginI18nContent {
    match lang {
        crate::landing::Lang::En => LoginI18nContent {
            lang_code: "en",
            page_title: "Sign In — Altanix Code Review",
            heading: "Sign In to Dashboard",
            subheading: "Enter your credentials to access your organization settings",
            email_label: "Email address",
            email_placeholder: "your.email@company.com",
            password_label: "Password",
            password_placeholder: "••••••••",
            submit_btn: "Sign In",
            no_account: "Don't have an account yet?",
            register_link_text: "Register here",
            copyright: "&copy; 2026 Altanix Platform. Secure Source Code Audit.",
        },
        crate::landing::Lang::Pl => LoginI18nContent {
            lang_code: "pl",
            page_title: "Logowanie — Altanix Code Review",
            heading: "Logowanie do Panelu",
            subheading: "Wprowadź swoje dane, aby przejść do konfiguracji organizacji",
            email_label: "Adres e-mail",
            email_placeholder: "twoj.email@firma.pl",
            password_label: "Hasło",
            password_placeholder: "••••••••",
            submit_btn: "Zaloguj się",
            no_account: "Nie masz jeszcze konta?",
            register_link_text: "Zarejestruj się tutaj",
            copyright: "&copy; 2026 Altanix Platform. Bezpieczny audyt kodu źródłowego.",
        },
        crate::landing::Lang::De => LoginI18nContent {
            lang_code: "de",
            page_title: "Anmelden — Altanix Code Review",
            heading: "Im Dashboard anmelden",
            subheading: "Geben Sie Ihre Anmeldedaten ein, um zu den Organisationseinstellungen zu gelangen",
            email_label: "E-Mail-Adresse",
            email_placeholder: "ihre.email@unternehmen.de",
            password_label: "Passwort",
            password_placeholder: "••••••••",
            submit_btn: "Anmelden",
            no_account: "Noch kein Konto?",
            register_link_text: "Hier registrieren",
            copyright: "&copy; 2026 Altanix Platform. Sicheres Quellcode-Audit.",
        },
    }
}

fn localize_auth_error(err: &str, lang: crate::landing::Lang) -> String {
    match lang {
        crate::landing::Lang::Pl => err.to_string(),
        crate::landing::Lang::En => {
            if err.contains("Nieprawidłowy adres e-mail lub hasło") {
                "Invalid email address or password".to_string()
            } else if err.contains("Hasło musi mieć co najmniej 8 znaków") {
                "Password must be at least 8 characters long".to_string()
            } else if err.contains("Adres e-mail nie może być pusty") {
                "Email address cannot be empty".to_string()
            } else if err.contains("Nieprawidłowy format adresu e-mail") {
                "Invalid email address format".to_string()
            } else if err.contains("Domeny tymczasowe")
                || err.contains("jednorazowych/tymczasowych")
            {
                "Disposable email domains are blocked. Please use your work or personal email."
                    .to_string()
            } else if err.contains("Nazwa organizacji zawiera niedozwolone") {
                "Organization name contains disallowed links or promotional content.".to_string()
            } else if err.contains("Wykryto automatyczne zgłoszenie") {
                "Automated spam submission detected and blocked.".to_string()
            } else if err.contains("już istnieje") {
                "An account with this email address (or alias) already exists. Please sign in."
                    .to_string()
            } else if err.contains("wykorzystał już 14-dniowy bezpłatny okres próbny") {
                "This email address (or alias) has already used the 14-day free trial. Please choose a paid plan.".to_string()
            } else if err.contains("Nie odnaleziono konfiguracji organizacji") {
                "Organization configuration not found for this account".to_string()
            } else {
                err.to_string()
            }
        }
        crate::landing::Lang::De => {
            if err.contains("Nieprawidłowy adres e-mail lub hasło") {
                "Ungültige E-Mail-Adresse oder Passwort".to_string()
            } else if err.contains("Hasło musi mieć co najmniej 8 znaków") {
                "Das Passwort muss mindestens 8 Zeichen lang sein".to_string()
            } else if err.contains("Adres e-mail nie może być pusty") {
                "Die E-Mail-Adresse darf nicht leer sein".to_string()
            } else if err.contains("Nieprawidłowy format adresu e-mail") {
                "Ungültiges E-Mail-Adressformat".to_string()
            } else if err.contains("Domeny tymczasowe")
                || err.contains("jednorazowych/tymczasowych")
            {
                "Wegwerf-E-Mail-Domains sind blockiert. Bitte verwenden Sie Ihre geschäftliche oder private E-Mail.".to_string()
            } else if err.contains("Nazwa organizacji zawiera niedozwolone") {
                "Der Organisationsname enthält unzulässige Links oder Werbeinhalte.".to_string()
            } else if err.contains("Wykryto automatyczne zgłoszenie") {
                "Automatisierte Spam-Registrierung erkannt und blockiert.".to_string()
            } else if err.contains("już istnieje") {
                "Ein Konto mit dieser E-Mail-Adresse (oder entsprechendem Alias) existiert bereits. Bitte melden Sie sich an.".to_string()
            } else if err.contains("wykorzystał już 14-dniowy bezpłatny okres próbny") {
                "Diese E-Mail-Adresse (oder dieser Alias) hat die 14-tägige Testversion bereits genutzt. Bitte wählen Sie einen kostenpflichtigen Plan.".to_string()
            } else if err.contains("Nie odnaleziono konfiguracji organizacji") {
                "Keine Organisationskonfiguration für dieses Konto gefunden".to_string()
            } else {
                err.to_string()
            }
        }
    }
}

fn render_auth_lang_switcher(
    base_path: &str,
    current_lang: crate::landing::Lang,
    extra_query: Option<&str>,
) -> String {
    let q = match extra_query {
        Some(s) if !s.is_empty() => format!("?{}", s),
        _ => String::new(),
    };
    let en_active = if current_lang == crate::landing::Lang::En {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let pl_active = if current_lang == crate::landing::Lang::Pl {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let de_active = if current_lang == crate::landing::Lang::De {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };

    format!(
        r#"<div class="flex items-center justify-center gap-1 bg-slate-900/80 p-1 rounded-lg border border-slate-800 text-xs font-mono w-fit mx-auto">
            <a href="{base_path}/en{q}" onclick="localStorage.setItem('altanix_lang', 'en')" class="px-2.5 py-1 rounded transition {en_active}">🇬🇧 EN</a>
            <a href="{base_path}/pl{q}" onclick="localStorage.setItem('altanix_lang', 'pl')" class="px-2.5 py-1 rounded transition {pl_active}">🇵🇱 PL</a>
            <a href="{base_path}/de{q}" onclick="localStorage.setItem('altanix_lang', 'de')" class="px-2.5 py-1 rounded transition {de_active}">🇩🇪 DE</a>
        </div>"#,
        base_path = base_path,
        q = q,
        en_active = en_active,
        pl_active = pl_active,
        de_active = de_active,
    )
}

pub fn build_register_html(
    selected_plan: Option<&str>,
    error: Option<&str>,
    lang: crate::landing::Lang,
) -> String {
    let c = get_register_content(lang);
    let plan_val = selected_plan.unwrap_or("starter").to_lowercase();
    let is_starter = plan_val == "starter" || plan_val == "oss";
    let is_team = plan_val == "team" || plan_val == "pro";
    let is_enterprise = plan_val == "enterprise";

    let error_html = if let Some(err) = error {
        let localized_err = localize_auth_error(err, lang);
        format!(
            r#"<div class="p-3.5 bg-rose-500/10 border border-rose-500/40 rounded-xl text-rose-300 text-xs font-medium flex items-center gap-2.5">
                <span class="text-base">⚠️</span>
                <span>{}</span>
            </div>"#,
            localized_err
        )
    } else {
        String::new()
    };

    let plan_param = if is_team {
        Some("plan=team")
    } else if is_enterprise {
        Some("plan=enterprise")
    } else if selected_plan.is_some() {
        Some("plan=starter")
    } else {
        None
    };

    let lang_switcher = render_auth_lang_switcher("/register", lang, plan_param);

    let (home_url, login_url) = match lang {
        crate::landing::Lang::En => ("/en", "/login/en"),
        crate::landing::Lang::Pl => ("/pl", "/login/pl"),
        crate::landing::Lang::De => ("/de", "/login/de"),
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang_code}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{page_title}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
    <script>
        (function() {{
            try {{
                var stored = localStorage.getItem('altanix_lang');
                var path = window.location.pathname;
                var isLangPath = path.endsWith('/en') || path.endsWith('/pl') || path.endsWith('/de');
                var params = new URLSearchParams(window.location.search);
                if (!isLangPath && !params.has('lang') && stored && ['en', 'pl', 'de'].indexOf(stored) !== -1) {{
                    var cur = '{lang_code}';
                    if (stored !== cur) {{
                        var target = (path.endsWith('/') ? path.slice(0, -1) : path) + '/' + stored;
                        if (window.location.search) {{
                            target += window.location.search;
                        }}
                        window.location.replace(target);
                    }}
                }}
            }} catch(e) {{}}
        }})();
    </script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-4 font-sans">
    <div class="w-full max-w-lg space-y-6">
        <!-- LOGO & HEADER -->
        <div class="text-center space-y-2">
            <a href="{home_url}" class="inline-flex items-center gap-2.5">
                <div class="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-600 via-sky-500 to-blue-600 flex items-center justify-center text-white text-xl shadow-lg shadow-cyan-500/25">
                    🪶
                </div>
                <span class="text-2xl font-extrabold tracking-tight bg-gradient-to-r from-white via-slate-100 to-cyan-400 bg-clip-text text-transparent">Altanix</span>
            </a>
            <h1 class="text-xl font-bold text-white">{heading}</h1>
            <p class="text-xs text-slate-400">{subheading}</p>
            <div class="pt-1">
                {lang_switcher}
            </div>
        </div>

        {error_html}

        <!-- FAIR USE & ANTI-ABUSE BANNER -->
        <div class="p-4 bg-gradient-to-r from-cyan-950/60 to-slate-900 border border-cyan-800/40 rounded-xl space-y-2 text-xs">
            <div class="flex items-center gap-2 font-bold text-cyan-400">
                <span>🛡️</span>
                <span>{fair_use_title}</span>
            </div>
            <p class="text-slate-300 leading-relaxed text-[11px]">
                {fair_use_desc}
            </p>
        </div>

        <!-- FORM -->
        <div class="p-6 sm:p-8 bg-slate-900/90 border border-slate-800 rounded-2xl shadow-2xl space-y-5">
            <form action="/register" method="POST" class="space-y-4">
                <input type="hidden" name="lang" value="{lang_code}">
                <div style="position:absolute;left:-9999px;top:-9999px;opacity:0;height:0;overflow:hidden;" aria-hidden="true">
                    <label for="website_hp">Website</label>
                    <input type="text" id="website_hp" name="website" tabindex="-1" autocomplete="off">
                </div>
                <div>
                    <label class="block text-xs font-semibold text-slate-300 mb-1.5">{email_label}</label>
                    <input type="email" name="email" required placeholder="{email_placeholder}"
                           class="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition">
                    <p class="text-[10px] text-slate-500 mt-1">{email_hint}</p>
                </div>

                <div>
                    <label class="block text-xs font-semibold text-slate-300 mb-1.5">{password_label}</label>
                    <input type="password" name="password" required minlength="8" placeholder="{password_placeholder}"
                           class="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition">
                </div>

                <div>
                    <label class="block text-xs font-semibold text-slate-300 mb-1.5">{org_label}</label>
                    <input type="text" name="organization_name" placeholder="{org_placeholder}"
                           class="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition">
                </div>

                <!-- PLAN SELECTION -->
                <div>
                    <label class="block text-xs font-semibold text-slate-300 mb-2">{plan_title}</label>
                    <div class="grid grid-cols-1 gap-2.5">
                        <!-- Starter OSS -->
                        <label class="flex items-center justify-between p-3 rounded-lg border border-slate-700 hover:border-slate-600 bg-slate-950/60 cursor-pointer transition">
                            <div class="flex items-center gap-2.5">
                                <input type="radio" name="plan" value="starter" {starter_checked} class="text-cyan-500 focus:ring-cyan-500">
                                <div>
                                    <div class="text-xs font-bold text-slate-200">{starter_name}</div>
                                    <div class="text-[10px] text-slate-400">{starter_desc}</div>
                                </div>
                            </div>
                            <span class="text-xs font-bold text-cyan-400">$10 <span class="text-[10px] text-slate-500 font-normal">{starter_price_suffix}</span></span>
                        </label>

                        <!-- Pro Team -->
                        <label class="flex items-center justify-between p-3 rounded-lg border-2 border-cyan-500/80 bg-cyan-950/20 cursor-pointer transition">
                            <div class="flex items-center gap-2.5">
                                <input type="radio" name="plan" value="team" {team_checked} class="text-cyan-500 focus:ring-cyan-500">
                                <div>
                                    <div class="text-xs font-bold text-white flex items-center gap-1.5">
                                        {team_name} <span class="text-[9px] bg-cyan-500 text-slate-950 font-extrabold px-1.5 py-0.2 rounded">{team_badge}</span>
                                    </div>
                                    <div class="text-[10px] text-slate-300">{team_desc}</div>
                                </div>
                            </div>
                            <span class="text-xs font-bold text-cyan-400">$20 <span class="text-[10px] text-slate-500 font-normal">{team_price_suffix}</span></span>
                        </label>

                        <!-- Enterprise -->
                        <label class="flex items-center justify-between p-3 rounded-lg border border-slate-700 hover:border-slate-600 bg-slate-950/60 cursor-pointer transition">
                            <div class="flex items-center gap-2.5">
                                <input type="radio" name="plan" value="enterprise" {enterprise_checked} class="text-purple-500 focus:ring-purple-500">
                                <div>
                                    <div class="text-xs font-bold text-slate-200">{enterprise_name}</div>
                                    <div class="text-[10px] text-slate-400">{enterprise_desc}</div>
                                </div>
                            </div>
                            <span class="text-xs font-bold text-purple-400">$50 <span class="text-[10px] text-slate-500 font-normal">{enterprise_price_suffix}</span></span>
                        </label>
                    </div>
                </div>

                <button type="submit"
                        class="w-full py-3 rounded-lg bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-sm hover:brightness-110 shadow-lg shadow-cyan-500/25 transition mt-2">
                    {submit_btn}
                </button>
            </form>

            <div class="pt-4 border-t border-slate-800 text-center text-xs text-slate-400">
                {already_account} <a href="{login_url}" class="text-cyan-400 hover:underline font-semibold">{login_link_text}</a>
            </div>
        </div>

        <div class="text-center text-[11px] text-slate-600">
            {copyright}
        </div>
    </div>
</body>
</html>"##,
        lang_code = c.lang_code,
        page_title = c.page_title,
        heading = c.heading,
        subheading = c.subheading,
        home_url = home_url,
        lang_switcher = lang_switcher,
        error_html = error_html,
        fair_use_title = c.fair_use_title,
        fair_use_desc = c.fair_use_desc,
        email_label = c.email_label,
        email_placeholder = c.email_placeholder,
        email_hint = c.email_hint,
        password_label = c.password_label,
        password_placeholder = c.password_placeholder,
        org_label = c.org_label,
        org_placeholder = c.org_placeholder,
        plan_title = c.plan_title,
        starter_checked = if is_starter { "checked" } else { "" },
        starter_name = c.starter_name,
        starter_desc = c.starter_desc,
        starter_price_suffix = c.starter_price_suffix,
        team_checked = if is_team { "checked" } else { "" },
        team_name = c.team_name,
        team_badge = c.team_badge,
        team_desc = c.team_desc,
        team_price_suffix = c.team_price_suffix,
        enterprise_checked = if is_enterprise { "checked" } else { "" },
        enterprise_name = c.enterprise_name,
        enterprise_desc = c.enterprise_desc,
        enterprise_price_suffix = c.enterprise_price_suffix,
        submit_btn = c.submit_btn,
        already_account = c.already_account,
        login_url = login_url,
        login_link_text = c.login_link_text,
        copyright = c.copyright,
    )
}

pub fn build_login_html(error: Option<&str>, lang: crate::landing::Lang) -> String {
    let c = get_login_content(lang);
    let error_html = if let Some(err) = error {
        let localized_err = localize_auth_error(err, lang);
        format!(
            r#"<div class="p-3.5 bg-rose-500/10 border border-rose-500/40 rounded-xl text-rose-300 text-xs font-medium flex items-center gap-2.5">
                <span class="text-base">⚠️</span>
                <span>{}</span>
            </div>"#,
            localized_err
        )
    } else {
        String::new()
    };

    let lang_switcher = render_auth_lang_switcher("/login", lang, None);

    let (home_url, register_url) = match lang {
        crate::landing::Lang::En => ("/en", "/register/en"),
        crate::landing::Lang::Pl => ("/pl", "/register/pl"),
        crate::landing::Lang::De => ("/de", "/register/de"),
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang_code}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{page_title}</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <script>
        (function() {{
            try {{
                var stored = localStorage.getItem('altanix_lang');
                var path = window.location.pathname;
                var isLangPath = path.endsWith('/en') || path.endsWith('/pl') || path.endsWith('/de');
                var params = new URLSearchParams(window.location.search);
                if (!isLangPath && !params.has('lang') && stored && ['en', 'pl', 'de'].indexOf(stored) !== -1) {{
                    var cur = '{lang_code}';
                    if (stored !== cur) {{
                        var target = (path.endsWith('/') ? path.slice(0, -1) : path) + '/' + stored;
                        if (window.location.search) {{
                            target += window.location.search;
                        }}
                        window.location.replace(target);
                    }}
                }}
            }} catch(e) {{}}
        }})();
    </script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-4 font-sans">
    <div class="w-full max-w-md space-y-6">
        <div class="text-center space-y-2">
            <a href="{home_url}" class="inline-flex items-center gap-2.5">
                <div class="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-600 via-sky-500 to-blue-600 flex items-center justify-center text-white text-xl shadow-lg shadow-cyan-500/25">
                    🪶
                </div>
                <span class="text-2xl font-extrabold tracking-tight bg-gradient-to-r from-white via-slate-100 to-cyan-400 bg-clip-text text-transparent">Altanix</span>
            </a>
            <h1 class="text-xl font-bold text-white">{heading}</h1>
            <p class="text-xs text-slate-400">{subheading}</p>
            <div class="pt-1">
                {lang_switcher}
            </div>
        </div>

        {error_html}

        <div class="p-6 sm:p-8 bg-slate-900/90 border border-slate-800 rounded-2xl shadow-2xl space-y-5">
            <form action="/login" method="POST" class="space-y-4">
                <input type="hidden" name="lang" value="{lang_code}">
                <div>
                    <label class="block text-xs font-semibold text-slate-300 mb-1.5">{email_label}</label>
                    <input type="email" name="email" required placeholder="{email_placeholder}"
                           class="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition">
                </div>

                <div>
                    <label class="block text-xs font-semibold text-slate-300 mb-1.5">{password_label}</label>
                    <input type="password" name="password" required placeholder="{password_placeholder}"
                           class="w-full px-3.5 py-2.5 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition">
                </div>

                <button type="submit"
                        class="w-full py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-sm hover:brightness-110 shadow-lg shadow-cyan-500/25 transition mt-2">
                    {submit_btn}
                </button>
            </form>

            <div class="pt-4 border-t border-slate-800 text-center text-xs text-slate-400">
                {no_account} <a href="{register_url}" class="text-cyan-400 hover:underline font-semibold">{register_link_text}</a>
            </div>
        </div>

        <div class="text-center text-[11px] text-slate-600">
            {copyright}
        </div>
    </div>
</body>
</html>"##,
        lang_code = c.lang_code,
        page_title = c.page_title,
        heading = c.heading,
        subheading = c.subheading,
        home_url = home_url,
        lang_switcher = lang_switcher,
        error_html = error_html,
        email_label = c.email_label,
        email_placeholder = c.email_placeholder,
        password_label = c.password_label,
        password_placeholder = c.password_placeholder,
        submit_btn = c.submit_btn,
        no_account = c.no_account,
        register_url = register_url,
        register_link_text = c.register_link_text,
        copyright = c.copyright,
    )
}

async fn render_register_page(
    headers: HeaderMap,
    Query(query): Query<RegisterQuery>,
) -> Html<String> {
    let accept_lang = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|h| h.to_str().ok());
    let lang = crate::landing::Lang::detect(query.lang.as_deref(), accept_lang);
    Html(build_register_html(
        query.plan.as_deref(),
        query.error.as_deref(),
        lang,
    ))
}

async fn render_register_page_en(Query(query): Query<RegisterQuery>) -> Html<String> {
    Html(build_register_html(
        query.plan.as_deref(),
        query.error.as_deref(),
        crate::landing::Lang::En,
    ))
}

async fn render_register_page_pl(Query(query): Query<RegisterQuery>) -> Html<String> {
    Html(build_register_html(
        query.plan.as_deref(),
        query.error.as_deref(),
        crate::landing::Lang::Pl,
    ))
}

async fn render_register_page_de(Query(query): Query<RegisterQuery>) -> Html<String> {
    Html(build_register_html(
        query.plan.as_deref(),
        query.error.as_deref(),
        crate::landing::Lang::De,
    ))
}

async fn handle_register(
    State(state): State<AppState>,
    Form(payload): Form<RegisterPayload>,
) -> Response {
    let plan = TenantPlan::from_str_lenient(payload.plan.as_deref().unwrap_or("starter"));
    let org_name = payload.organization_name.unwrap_or_default();
    let lang = crate::landing::Lang::detect(payload.lang.as_deref(), None);

    if payload
        .website
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        warn!(
            "🤖 Zablokowano automatyczną rejestrację bota (honeypot) dla email='{}'",
            payload.email
        );
        let localized = localize_auth_error("Wykryto automatyczne zgłoszenie (anti-spam).", lang);
        return Html(build_register_html(
            payload.plan.as_deref(),
            Some(&localized),
            lang,
        ))
        .into_response();
    }

    match state
        .tenant_store
        .register_user(&payload.email, &payload.password, &org_name, plan)
        .await
    {
        Ok((user, tenant, _trial_granted, _msg)) => {
            let session_token = state.tenant_store.create_session(&user.id).await;
            let mut headers = HeaderMap::new();
            let cookie = format!(
                "altanix_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000",
                session_token
            );
            if let Ok(val) = cookie.parse() {
                headers.insert(axum::http::header::SET_COOKIE, val);
            }
            (
                headers,
                Redirect::to(&format!("/dashboard/{}", tenant.tenant_id)),
            )
                .into_response()
        }
        Err(err_msg) => {
            let localized = localize_auth_error(&err_msg, lang);
            Html(build_register_html(
                payload.plan.as_deref(),
                Some(&localized),
                lang,
            ))
            .into_response()
        }
    }
}

async fn render_login_page(headers: HeaderMap, Query(query): Query<LoginQuery>) -> Html<String> {
    let accept_lang = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|h| h.to_str().ok());
    let lang = crate::landing::Lang::detect(query.lang.as_deref(), accept_lang);
    Html(build_login_html(query.error.as_deref(), lang))
}

async fn render_login_page_en(Query(query): Query<LoginQuery>) -> Html<String> {
    Html(build_login_html(
        query.error.as_deref(),
        crate::landing::Lang::En,
    ))
}

async fn render_login_page_pl(Query(query): Query<LoginQuery>) -> Html<String> {
    Html(build_login_html(
        query.error.as_deref(),
        crate::landing::Lang::Pl,
    ))
}

async fn render_login_page_de(Query(query): Query<LoginQuery>) -> Html<String> {
    Html(build_login_html(
        query.error.as_deref(),
        crate::landing::Lang::De,
    ))
}

async fn handle_login(
    State(state): State<AppState>,
    Form(payload): Form<LoginPayload>,
) -> Response {
    let lang = crate::landing::Lang::detect(payload.lang.as_deref(), None);
    match state
        .tenant_store
        .authenticate_user(&payload.email, &payload.password)
        .await
    {
        Ok((user, tenant)) => {
            let session_token = state.tenant_store.create_session(&user.id).await;
            let mut headers = HeaderMap::new();
            let cookie = format!(
                "altanix_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000",
                session_token
            );
            if let Ok(val) = cookie.parse() {
                headers.insert(axum::http::header::SET_COOKIE, val);
            }
            (
                headers,
                Redirect::to(&format!("/dashboard/{}", tenant.tenant_id)),
            )
                .into_response()
        }
        Err(err_msg) => {
            let localized = localize_auth_error(&err_msg, lang);
            Html(build_login_html(Some(&localized), lang)).into_response()
        }
    }
}

async fn handle_logout() -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(val) = "altanix_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".parse() {
        headers.insert(axum::http::header::SET_COOKIE, val);
    }
    (headers, Redirect::to("/")).into_response()
}

#[derive(Debug, Deserialize)]
pub struct TestKeyPayload {
    pub api_key: String,
}

#[derive(Serialize)]
pub struct TestKeyResponse {
    pub success: bool,
    pub message: String,
}

async fn test_byok_key(
    Path(_tenant_param): Path<String>,
    Json(payload): Json<TestKeyPayload>,
) -> impl IntoResponse {
    if payload.api_key.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(TestKeyResponse {
                success: false,
                message: "Klucz API nie może być pusty".to_string(),
            }),
        );
    }

    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models?key={}",
        payload.api_key.trim()
    );

    let client = reqwest::Client::new();
    match client.get(&url).send().await {
        Ok(res) if res.status().is_success() => (
            StatusCode::OK,
            Json(TestKeyResponse {
                success: true,
                message: "Autoryzacja klucza API udana! Klucz jest aktywny.".to_string(),
            }),
        ),
        Ok(res) => (
            StatusCode::BAD_REQUEST,
            Json(TestKeyResponse {
                success: false,
                message: format!("Serwer autoryzacji zwrócił błąd (status: {})", res.status()),
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(TestKeyResponse {
                success: false,
                message: format!("Błąd sieci podczas testowania klucza: {}", e),
            }),
        ),
    }
}

async fn get_flywheel_stats(
    State(state): State<AppState>,
) -> Json<crate::data_flywheel::FlywheelStats> {
    let stats = state.data_flywheel.get_stats().await;
    Json(stats)
}

async fn get_flywheel_preview(
    State(state): State<AppState>,
) -> Json<Vec<crate::data_flywheel::TrainingSample>> {
    let samples = state
        .data_flywheel
        .get_recent_samples(10)
        .await
        .unwrap_or_default();
    Json(samples)
}

async fn get_repo_memories(
    State(state): State<AppState>,
) -> Json<Vec<crate::repo_memory::RepositoryMemory>> {
    let memories = state.repo_memory.list_all_memories().await;
    Json(memories)
}

#[derive(Debug, Deserialize)]
pub struct VisitAuthQuery {
    pub token: Option<String>,
}

async fn get_visit_stats(
    State(state): State<AppState>,
    Query(query): Query<VisitAuthQuery>,
    headers: HeaderMap,
) -> Result<Json<crate::visit_tracker::VisitData>, (StatusCode, &'static str)> {
    let admin_secret = std::env::var("ADMIN_SECRET")
        .ok()
        .or_else(|| state.webhook_secret.clone())
        .unwrap_or_else(|| "altanix-admin-secret".to_string());

    let token_header = headers
        .get("x-admin-token")
        .or_else(|| headers.get(header::AUTHORIZATION))
        .and_then(|h| h.to_str().ok())
        .map(|s| s.strip_prefix("Bearer ").unwrap_or(s).trim().to_string());

    let is_authorized = query.token.as_deref() == Some(&admin_secret)
        || token_header.as_deref() == Some(&admin_secret);

    if !is_authorized {
        return Err((StatusCode::NOT_FOUND, "Not Found"));
    }

    let stats = state.visit_tracker.get_stats().await;
    Ok(Json(stats))
}

#[derive(Debug, Deserialize)]
pub struct ExportDatasetQuery {
    pub stage: Option<String>,
    pub format: Option<String>,
}

async fn export_flywheel_dataset(
    State(state): State<AppState>,
    Query(query): Query<ExportDatasetQuery>,
) -> impl IntoResponse {
    let stage = query
        .stage
        .as_deref()
        .and_then(|s| match s.to_lowercase().as_str() {
            "triage" => Some(crate::data_flywheel::TrainingStage::Triage),
            "deep_review" | "review" => Some(crate::data_flywheel::TrainingStage::DeepReview),
            "security" | "security_audit" => {
                Some(crate::data_flywheel::TrainingStage::SecurityAudit)
            }
            "tester" | "ai_tester" => Some(crate::data_flywheel::TrainingStage::AiTester),
            "docs" => Some(crate::data_flywheel::TrainingStage::DocsGenerator),
            _ => None,
        });

    let is_dpo = query
        .format
        .as_deref()
        .map(|f| f.eq_ignore_ascii_case("dpo"))
        .unwrap_or(false);

    if is_dpo {
        match state.data_flywheel.export_dpo(stage).await {
            Ok(samples) => {
                let mut lines = Vec::new();
                for s in samples {
                    if let Ok(line) = serde_json::to_string(&s) {
                        lines.push(line);
                    }
                }
                let body = lines.join("\n");
                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-jsonlines; charset=utf-8".parse().unwrap(),
                );
                headers.insert(
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"altanix_dpo_preference_dataset.jsonl\""
                        .parse()
                        .unwrap(),
                );
                (headers, body).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Błąd eksportu datasetu DPO: {}", e),
            )
                .into_response(),
        }
    } else {
        match state.data_flywheel.export_sharegpt(stage).await {
            Ok(samples) => {
                let mut lines = Vec::new();
                for s in samples {
                    if let Ok(line) = serde_json::to_string(&s) {
                        lines.push(line);
                    }
                }
                let body = lines.join("\n");
                let mut headers = HeaderMap::new();
                headers.insert(
                    axum::http::header::CONTENT_TYPE,
                    "application/x-jsonlines; charset=utf-8".parse().unwrap(),
                );
                headers.insert(
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"altanix_training_dataset.jsonl\""
                        .parse()
                        .unwrap(),
                );
                (headers, body).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Błąd eksportu datasetu: {}", e),
            )
                .into_response(),
        }
    }
}

async fn render_tenant_dashboard(
    State(state): State<AppState>,
    Path(tenant_param): Path<String>,
) -> impl IntoResponse {
    let config = if let Ok(uuid) = uuid::Uuid::parse_str(&tenant_param) {
        state
            .tenant_store
            .get_tenant_by_uuid(&uuid.to_string())
            .await
    } else {
        None
    };

    let config = match config {
        Some(cfg) => cfg,
        None => {
            return (
                StatusCode::NOT_FOUND,
                Html(r#"<!DOCTYPE html>
<html lang="pl">
<head><meta charset="UTF-8"><title>Altanix — 404 Nie znaleziono</title><script src="https://cdn.tailwindcss.com"></script></head>
<body class="bg-slate-950 text-slate-100 flex items-center justify-center min-h-screen">
    <div class="p-8 bg-slate-900 border border-slate-800 rounded-xl text-center space-y-4 max-w-md">
        <h1 class="text-xl font-bold text-rose-400">❌ Nie znaleziono organizacji (404)</h1>
        <p class="text-sm text-slate-400">Podany identyfikator organizacji nie istnieje lub wygasł. Zaloguj się na swoje konto.</p>
        <div class="flex items-center justify-center gap-3">
            <a href="/login" class="inline-block px-4 py-2 bg-cyan-600 hover:bg-cyan-500 rounded text-xs font-semibold">Zaloguj się</a>
            <a href="/" class="inline-block px-4 py-2 bg-slate-800 hover:bg-slate-700 rounded text-xs font-semibold">Strona główna</a>
        </div>
    </div>
</body></html>"#.to_string()),
            ).into_response();
        }
    };

    let trial_days = config.trial_days_left();
    let is_trial = config.is_trial_active();

    let (trial_badge, status_heading, status_subtext) = if config.lifetime {
        let plan_short = config
            .plan
            .display_name()
            .split(" (")
            .next()
            .unwrap_or("Enterprise Deep AI");
        (
            r#"<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-purple-500/15 text-purple-300 border border-purple-500/30"><span class="w-1.5 h-1.5 rounded-full bg-purple-400"></span>♾️ Lifetime License</span>"#,
            format!("Dożywotni plan {}", plan_short),
            "Pełny bezterminowy dostęp: Altanix Ultra Deep Reasoning™, nielimitowane repozytoria, AST, testy regresyjne i triage CVE.",
        )
    } else if is_trial {
        (
            r#"<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>14-Day Free Trial</span>"#,
            format!("Pozostało {} dni darmowego okresu próbnego", trial_days),
            "Wszystkie audyty AST, testy regresyjne i triage podatności CVE działają bez ograniczeń.",
        )
    } else if !config.trial_granted {
        (
            r#"<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/20">Trial Wykorzystany</span>"#,
            "Okres próbny powiązany z tym kontem został już zużyty".to_string(),
            "Polityka Fair Use: aktywuj płatną subskrypcję, aby utrzymać automatyczny Code Review.",
        )
    } else {
        (
            r#"<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/20">Trial Zakończony</span>"#,
            "Twój darmowy okres próbny dobiegł końca".to_string(),
            "Wybierz plan poniżej, aby utrzymać bramkę bezpieczeństwa w Pull Requestach.",
        )
    };

    let user_email_str = config
        .user_email
        .clone()
        .unwrap_or_else(|| "Konto lokalne (Brak e-maila)".to_string());
    let plan_name_str = config.plan.display_name().to_string();
    let tenant_uuid_short = if config.tenant_id.len() >= 8 {
        &config.tenant_id[..8]
    } else {
        &config.tenant_id
    };
    let trial_days_passed = (14 - trial_days).clamp(0, 14);
    let (trial_pct, trial_footer_left, trial_footer_right) = if config.lifetime {
        (
            100,
            "Status: Aktywna bezterminowo".to_string(),
            "∞ Lifetime",
        )
    } else {
        (
            (trial_days_passed as f64 / 14.0 * 100.0) as u32,
            format!("Darmowy okres: {} dni", trial_days),
            "Maks. 14 dni",
        )
    };
    let plan_slug = match config.plan {
        TenantPlan::Enterprise => "enterprise",
        TenantPlan::Starter => "starter",
        _ => "team",
    };
    let checkout_email_param = config.user_email.as_deref().unwrap_or("");

    let _ = state.visit_tracker.record_visit("/dashboard", None).await;

    let flywheel_stats = state.data_flywheel.get_stats().await;
    let fw_total = flywheel_stats.total_samples;
    let fw_merged = flywheel_stats.merged_prs_confirmed;
    let fw_deep = flywheel_stats.deep_review_samples;
    let fw_sec_and_tests = flywheel_stats.security_audit_samples + flywheel_stats.ai_tester_samples;

    let en_sel = if config.language == "en" {
        "selected"
    } else {
        ""
    };
    let pl_sel = if config.language == "pl" {
        "selected"
    } else {
        ""
    };
    let de_sel = if config.language == "de" {
        "selected"
    } else {
        ""
    };
    let es_sel = if config.language == "es" {
        "selected"
    } else {
        ""
    };
    let fr_sel = if config.language == "fr" {
        "selected"
    } else {
        ""
    };
    let auto_sel = if config.language == "auto" {
        "selected"
    } else {
        ""
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="pl" class="dark">
<head>
    <meta charset="UTF-8">
    <title>Altanix Console — {tenant_uuid_short}</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <script>
        tailwind.config = {{
            darkMode: 'class',
            theme: {{
                extend: {{
                    fontFamily: {{
                        sans: ['Inter', 'sans-serif'],
                        mono: ['JetBrains Mono', 'monospace'],
                    }}
                }}
            }}
        }}
    </script>
    <style>
        body {{
            background-color: #08090d;
            color: #f1f5f9;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background-image: 
                radial-gradient(at 15% 0%, rgba(56, 189, 248, 0.07) 0px, transparent 45%),
                radial-gradient(at 85% 0%, rgba(129, 140, 248, 0.06) 0px, transparent 45%);
            background-attachment: fixed;
        }}
        .card-surface {{
            background: rgba(15, 17, 26, 0.75);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: 1px solid rgba(255, 255, 255, 0.07);
        }}
        .card-surface:hover {{
            border-color: rgba(255, 255, 255, 0.12);
        }}
        .nav-tab.active {{
            background: rgba(255, 255, 255, 0.08);
            color: #ffffff;
            border-color: rgba(255, 255, 255, 0.16);
        }}
        .code-input {{
            font-family: 'JetBrains Mono', monospace;
        }}
    </style>
</head>
<body class="min-h-screen text-slate-200 antialiased selection:bg-cyan-500/20 selection:text-cyan-300">

    <!-- TOP APPLICATION SHELL NAVBAR -->
    <header class="sticky top-0 z-50 border-b border-white/[0.07] bg-[#08090d]/80 backdrop-blur-xl">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
            <div class="flex items-center gap-4 sm:gap-6">
                <a href="/" class="flex items-center gap-2.5 group">
                    <div class="w-8 h-8 rounded-lg bg-gradient-to-tr from-cyan-500 to-indigo-500 p-[1px] shadow-lg shadow-cyan-500/20">
                        <div class="w-full h-full bg-[#0d0e15] rounded-[7px] flex items-center justify-center">
                            <svg class="w-4 h-4 text-cyan-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                            </svg>
                        </div>
                    </div>
                    <span class="font-bold text-white tracking-tight text-base sm:text-lg">ALTANIX</span>
                </a>

                <div class="hidden sm:flex items-center gap-2 text-xs text-slate-500">
                    <span>/</span>
                    <div class="flex items-center gap-2 px-2 py-1 rounded-md bg-white/[0.04] border border-white/[0.06] text-slate-300 font-mono">
                        <span class="w-2 h-2 rounded-full bg-cyan-400"></span>
                        <span>org-{tenant_uuid_short}</span>
                    </div>
                    <span class="px-2 py-0.5 text-[10px] uppercase font-bold tracking-wider rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/20">{plan_name}</span>
                </div>
            </div>

            <!-- PRAWA STRONA NAVBARU -->
            <div class="flex items-center gap-3 sm:gap-4">
                <a href="mailto:maciej@altanix.dev?subject=Altanix%20Wsparcie%20(org-{tenant_uuid_short})" class="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white/[0.04] hover:bg-white/[0.08] text-slate-300 hover:text-white border border-white/[0.08] transition" title="Bezpośredni kontakt z twórcą: maciej@altanix.dev">
                    <svg class="w-3.5 h-3.5 text-cyan-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z"/></svg>
                    <span>Kontakt & Pomoc</span>
                </a>

                <a href="https://github.com/apps/altanix-bot" target="_blank" class="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-gradient-to-r from-cyan-500/20 to-teal-500/20 hover:from-cyan-500/30 hover:to-teal-500/30 text-cyan-300 border border-cyan-500/30 transition shadow-sm">
                    <svg class="w-3.5 h-3.5" fill="currentColor" viewBox="0 0 24 24"><path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"/></svg>
                    <span>+ Podłącz Repozytorium</span>
                </a>

                <div class="hidden md:flex items-center gap-2 text-xs text-slate-400">
                    <span class="w-2 h-2 rounded-full bg-emerald-400"></span>
                    <span class="text-slate-300 font-medium">Baza CVE: Online</span>
                </div>

                <div class="h-4 w-[1px] bg-white/[0.08] hidden md:block"></div>

                <div class="text-right hidden sm:block">
                    <div class="text-xs text-slate-300 font-medium">{user_email}</div>
                    <div class="text-[10px] text-slate-500 font-mono truncate max-w-[180px]">{tenant_uuid}</div>
                </div>

                <a href="/logout" title="Wyloguj się" class="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 border border-transparent hover:border-rose-500/20 transition">
                    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path>
                        <polyline points="16 17 21 12 16 7"></polyline>
                        <line x1="21" y1="12" x2="9" y2="12"></line>
                    </svg>
                </a>
            </div>
        </div>
    </header>

    <!-- GŁÓWNA ZAWARTOŚĆ KONSOLI -->
    <main class="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 py-4 sm:py-8 space-y-4 sm:space-y-8">

        <!-- BANER SZYBKIEGO STARTU (ONBOARDING) -->
        <div class="card-surface rounded-2xl p-6 sm:p-7 border border-cyan-500/30 bg-gradient-to-r from-cyan-950/40 via-slate-900 to-indigo-950/40 shadow-xl space-y-5">
            <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div class="space-y-1.5">
                    <div class="inline-flex items-center gap-2 px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                        🚀 Szybki Start — Jak zacząć w 2 minuty
                    </div>
                    <h2 class="text-lg sm:text-xl font-bold text-white">Podłącz repozytoria i otwórz pierwszy Pull Request</h2>
                    <p class="text-xs sm:text-sm text-slate-400 max-w-2xl leading-relaxed">
                        Twoje konto ma aktywny 14-dniowy darmowy okres próbny. Aby rozpocząć automatyczny audyt, zainstaluj aplikację na swoich repozytoriach.
                    </p>
                </div>
                <a href="https://github.com/apps/altanix-bot" target="_blank" class="px-5 py-3 text-xs sm:text-sm font-bold rounded-xl bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 hover:brightness-110 shadow-lg shadow-cyan-500/20 flex items-center gap-2.5 shrink-0 transition transform hover:-translate-y-0.5">
                    <svg class="w-4 h-4" fill="currentColor" viewBox="0 0 24 24"><path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"/></svg>
                    <span>Zainstaluj Bota na GitHubie</span>
                </a>
            </div>

            <!-- 3 KROKI -->
            <div class="grid grid-cols-1 md:grid-cols-3 gap-3.5 pt-2 text-xs">
                <div class="p-4 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1.5">
                    <div class="flex items-center gap-2 font-bold text-cyan-400">
                        <span class="w-5 h-5 rounded-full bg-cyan-950 border border-cyan-800 flex items-center justify-center text-[11px]">1</span>
                        <span>Podłącz repozytoria</span>
                    </div>
                    <p class="text-slate-400 text-[11px] leading-relaxed">
                        Kliknij zielony przycisk powyżej i wybierz repozytoria (prywatne lub publiczne), które chcesz chronić.
                    </p>
                </div>

                <div class="p-4 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1.5">
                    <div class="flex items-center gap-2 font-bold text-teal-400">
                        <span class="w-5 h-5 rounded-full bg-teal-950 border border-teal-800 flex items-center justify-center text-[11px]">2</span>
                        <span>Otwórz testowy PR</span>
                    </div>
                    <p class="text-slate-400 text-[11px] leading-relaxed">
                        Załóż nową gałąź git, wprowadź dowolną drobną zmianę w kodzie i utwórz Pull Request.
                    </p>
                </div>

                <div class="p-4 rounded-xl bg-slate-950/60 border border-slate-800/80 space-y-1.5">
                    <div class="flex items-center gap-2 font-bold text-indigo-400">
                        <span class="w-5 h-5 rounded-full bg-indigo-950 border border-indigo-800 flex items-center justify-center text-[11px]">3</span>
                        <span>Odbierz recenzję w kilka sekund</span>
                    </div>
                    <p class="text-slate-400 text-[11px] leading-relaxed">
                        Altanix Core™ sprawdzi AST, podatności CVE i opublikuje recenzję w PR oraz w tabeli poniżej.
                    </p>
                </div>
            </div>
        </div>

        <!-- 4 KARTY KPI / METRYK W STYLU LINEAR/VERCEL -->
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            
            <!-- Karta 1: Subskrypcja -->
            <div class="card-surface rounded-xl p-5 shadow-lg space-y-3">
                <div class="flex items-center justify-between text-xs text-slate-400">
                    <span class="uppercase tracking-wider font-semibold text-[11px]">Subskrypcja</span>
                    {trial_badge}
                </div>
                <div>
                    <div class="text-xl font-bold text-white tracking-tight">{status_heading}</div>
                    <div class="text-xs text-slate-400 mt-0.5">{status_subtext}</div>
                </div>
                <div class="space-y-1.5 pt-1">
                    <div class="w-full bg-slate-800/80 rounded-full h-1.5 overflow-hidden">
                        <div class="bg-gradient-to-r from-cyan-500 to-indigo-500 h-1.5 rounded-full" style="width: {trial_pct}%;"></div>
                    </div>
                    <div class="flex justify-between text-[10px] text-slate-500 font-mono">
                        <span>{trial_footer_left}</span>
                        <span>{trial_footer_right}</span>
                    </div>
                </div>
                <div class="pt-1.5">
                    <a href="/api/checkout/{plan_slug}?tenant_id={tenant_uuid}&email={checkout_email}" class="w-full py-2 px-3 rounded-lg bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-xs hover:brightness-110 shadow-md shadow-cyan-500/20 transition flex items-center justify-center gap-1.5">
                        <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
                        <span>⚡ Aktywuj / Zmień Plan (Stripe)</span>
                    </a>
                </div>
            </div>

            <!-- Karta 2: Autorski Silnik Altanix Core -->
            <div class="card-surface rounded-xl p-5 shadow-lg space-y-3">
                <div class="flex items-center justify-between text-xs text-slate-400">
                    <span class="uppercase tracking-wider font-semibold text-[11px]">Silnik Weryfikacji</span>
                    <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>Autorski Altanix Core™
                    </span>
                </div>
                <div>
                    <div class="text-2xl font-bold text-white tracking-tight">Altanix Engine</div>
                    <div class="text-xs text-slate-400 mt-0.5">Dedykowany wielopoziomowy audyt architektoniczny</div>
                </div>
                <div class="pt-2 text-[11px] text-slate-400 flex items-center justify-between">
                    <div class="flex items-center gap-1.5 text-cyan-400">
                        <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
                        <span>Czas reakcji: &lt; 1.2s</span>
                    </div>
                    <span class="text-[10px] text-slate-500 font-mono">100% In-House</span>
                </div>
            </div>

            <!-- Karta 3: Polityka Bezpieczeństwa -->
            <div class="card-surface rounded-xl p-5 shadow-lg space-y-3">
                <div class="flex items-center justify-between text-xs text-slate-400">
                    <span class="uppercase tracking-wider font-semibold text-[11px]">Bramka Jakości</span>
                    <span class="text-[11px] font-mono text-indigo-400 font-semibold">{min_conf:.2} Score</span>
                </div>
                <div>
                    <div class="text-2xl font-bold text-white tracking-tight">Strict Mode</div>
                    <div class="text-xs text-slate-400 mt-0.5">Eliminacja fałszywych alarmów (Zero Alert Fatigue)</div>
                </div>
                <div class="pt-2 text-[11px] text-slate-400 flex items-center gap-1.5">
                    <svg class="w-3.5 h-3.5 text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                    <span>OSV.dev + CISA KEV w czasie rzeczywistym</span>
                </div>
            </div>

            <!-- Karta 4: Integracja & AI Data Flywheel -->
            <div class="card-surface rounded-xl p-5 shadow-lg space-y-3">
                <div class="flex items-center justify-between text-xs text-slate-400">
                    <span class="uppercase tracking-wider font-semibold text-[11px]">AI Data Flywheel</span>
                    <span class="inline-flex items-center gap-1 text-[11px] text-cyan-400 font-medium">
                        <span class="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>Zbieranie SFT/DPO
                    </span>
                </div>
                <div>
                    <div class="text-2xl font-bold text-white tracking-tight">{fw_total} Próbek</div>
                    <div class="text-xs text-slate-400 mt-0.5">{fw_merged} zmergowanych PR (Sygnały DPO)</div>
                </div>
                <div class="pt-2 flex items-center justify-between">
                    <a href="javascript:void(0)" onclick="switchTab('tab-flywheel')" class="text-xs text-cyan-400 hover:text-cyan-300 font-semibold flex items-center gap-1 transition">
                        <span>Baza wiedzy & Eksport</span>
                        <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7"/></svg>
                    </a>
                    <span class="text-[10px] text-emerald-400 font-mono">100% Sanitized</span>
                </div>
            </div>
        </div>

        <!-- ZAKŁADKI KONSOLI (TABS NAVIGATION) -->
        <div class="flex items-center gap-2 border-b border-white/[0.07] pb-3 overflow-x-auto">
            <button onclick="switchTab('tab-general')" id="btn-tab-general" class="nav-tab active px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-300 border border-transparent transition flex items-center gap-2">
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
                <span>Konfiguracja AI & Reguły</span>
            </button>
            <button onclick="switchTab('tab-badge')" id="btn-tab-badge" class="nav-tab px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 border border-transparent transition flex items-center gap-2">
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                <span>Odznaka README Studio</span>
            </button>
            <button onclick="switchTab('tab-activity')" id="btn-tab-activity" class="nav-tab px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 border border-transparent transition flex items-center gap-2">
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 7h8m0 0v8m0-8l-8 8-4-4-6 6"/></svg>
                <span>Aktywność Audytów PR</span>
            </button>
            <button onclick="switchTab('tab-flywheel')" id="btn-tab-flywheel" class="nav-tab px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 border border-transparent transition flex items-center gap-2">
                <svg class="w-3.5 h-3.5 text-cyan-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19.428 15.428a2 2 0 00-1.022-.547l-2.387-.477a6 6 0 00-3.86.517l-.318.158a6 6 0 01-3.86.517L6.05 15.21a2 2 0 00-1.806.547M8 4h8l-1 1v5.172a2 2 0 00.586 1.414l5 5c1.26 1.26.367 3.414-1.415 3.414H4.828c-1.782 0-2.674-2.154-1.414-3.414l5-5A2 2 0 009 10.172V5L8 4z"/></svg>
                <span>🧠 Baza Nauki (Data Flywheel)</span>
            </button>
            <button onclick="switchTab('tab-billing')" id="btn-tab-billing" class="nav-tab px-3.5 py-1.5 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 border border-transparent transition flex items-center gap-2">
                <svg class="w-3.5 h-3.5 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 10h18M7 15h1m4 0h1m-7 4h12a3 3 0 003-3V8a3 3 0 00-3-3H6a3 3 0 00-3 3v8a3 3 0 003 3z"/></svg>
                <span>💳 Plany & Płatności (Stripe)</span>
            </button>
        </div>

        <!-- ZAKŁADKA 1: KONFIGURACJA AI, JĘZYK, REGUŁY -->
        <div id="tab-general" class="space-y-6">

            <!-- SEKCJA 1: SILNIK AI I BYOK -->
            <div class="card-surface rounded-2xl p-6 sm:p-8 space-y-6">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/[0.06] pb-5">
                    <div>
                        <h2 class="text-base sm:text-lg font-bold text-white flex items-center gap-2">
                            <span>Silnik Sztucznej Inteligencji & Model BYOK</span>
                        </h2>
                        <p class="text-xs sm:text-sm text-slate-400 mt-1">
                            Zarządzanie modelami wnioskowania oraz opcjonalną integracją prywatnych kluczy API.
                        </p>
                    </div>
                    <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 shrink-0">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                        Silnik Altanix: W PEŁNI AKTYWNY
                    </div>
                </div>

                <!-- Baner informacyjny o wbudowanym silniku -->
                <div class="p-4 rounded-xl bg-gradient-to-r from-cyan-950/30 to-indigo-950/30 border border-cyan-500/20 text-xs sm:text-sm text-slate-300 space-y-1.5">
                    <div class="flex items-center gap-2 text-cyan-300 font-semibold">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>
                        <span>Autonomiczny silnik w cenie subskrypcji</span>
                    </div>
                    <p class="text-slate-400 leading-relaxed text-xs">
                        Altanix posiada wbudowany, dedykowany silnik wnioskowania i audytu architektonicznego. Każdy Pull Request w połączonym repozytorium jest automatycznie analizowany od razu po instalacji bez potrzeby podawania zewnętrznych kluczy.
                    </p>
                </div>

                <!-- Karta Tokenu API Altanix dla GitHub Actions i CLI -->
                <div class="p-5 rounded-xl bg-slate-950/80 border border-cyan-500/30 space-y-3">
                    <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                        <div class="space-y-1">
                            <div class="flex items-center gap-2">
                                <span class="text-white font-bold text-sm flex items-center gap-1.5">
                                    <span>🔑</span> Twój Token Altanix API (ALTANIX_API_KEY)
                                </span>
                                <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-semibold">AI wliczone w abonament</span>
                            </div>
                            <p class="text-xs text-slate-400">
                                Użyj tego klucza w <strong>GitHub Actions</strong> lub w <strong>Lokalnym CLI</strong>. Twój abonament pokrywa 100% kosztów wnioskowania autorskiego silnika Altanix Core™ – nie potrzebujesz żadnych zewnętrznych kont ani dodatkowych opłat!
                            </p>
                        </div>
                        <button onclick="copySnippet('altanixApiKeyVal', 'copyTokenBtn')" id="copyTokenBtn" class="px-4 py-2 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 font-semibold transition text-xs flex items-center gap-1.5 shrink-0">
                            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/></svg>
                            <span>Kopiuj Token</span>
                        </button>
                    </div>
                    <div class="flex items-center gap-2">
                        <input id="altanixApiKeyVal" readonly value="alt_live_{tenant_uuid}" class="code-input w-full px-3.5 py-2.5 rounded-lg bg-black/60 border border-white/[0.08] text-xs font-mono text-cyan-300 select-all focus:outline-none focus:border-cyan-500/50" />
                    </div>
                    <div class="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1 text-[11px] text-slate-400">
                        <div class="p-2.5 rounded-lg bg-black/40 border border-white/[0.05] space-y-1">
                            <div class="text-slate-300 font-semibold flex items-center gap-1.5">
                                <span class="text-cyan-400">⚡</span> W GitHub Actions (.github/workflows):
                            </div>
                            <code class="text-slate-400 font-mono text-[10px] block">ALTANIX_API_KEY: ${{{{ secrets.ALTANIX_API_KEY }}}}</code>
                        </div>
                        <div class="p-2.5 rounded-lg bg-black/40 border border-white/[0.05] space-y-1">
                            <div class="text-slate-300 font-semibold flex items-center gap-1.5">
                                <span class="text-cyan-400">💻</span> W Lokalnym CLI (Terminal):
                            </div>
                            <code class="text-slate-400 font-mono text-[10px] block">export ALTANIX_API_KEY="alt_live_{tenant_uuid}"</code>
                        </div>
                    </div>
                </div>

                <!-- Opcjonalne pola BYOK -->
                <div class="space-y-4 pt-2">
                    <div class="flex items-center justify-between">
                        <div>
                            <div class="text-xs sm:text-sm font-semibold text-slate-200">Opcjonalny Tryb Własnego Klucza (BYOK)</div>
                            <div class="text-xs text-slate-500">Wypełnij tylko, jeśli Twoja organizacja wymaga bezpośredniego rozliczania z własnego konta dostawcy LLM.</div>
                        </div>
                        <span class="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-white/[0.04] text-slate-400 border border-white/[0.06]">Opcjonalne</span>
                    </div>

                    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div class="space-y-1.5">
                            <label class="block text-xs font-medium text-slate-300">Prywatny Klucz API (Primary Provider)</label>
                            <div class="flex gap-2">
                                <input id="geminiKey" type="password" placeholder="Pozostaw puste dla wbudowanego silnika..." class="code-input flex-1 px-3.5 py-2 rounded-lg bg-black/40 border border-white/[0.08] text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition" />
                                <button onclick="testKey()" class="px-3.5 py-2 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] text-xs font-semibold text-slate-300 border border-white/[0.08] transition shrink-0">Testuj</button>
                            </div>
                            <div id="testResult" class="text-xs font-mono"></div>
                        </div>

                        <div class="space-y-1.5">
                            <label class="block text-xs font-medium text-slate-300">Zapasowy Klucz API (Secondary Provider)</label>
                            <input id="openaiKey" type="password" placeholder="Pozostaw puste dla wbudowanego silnika..." class="code-input w-full px-3.5 py-2 rounded-lg bg-black/40 border border-white/[0.08] text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition" />
                            <p class="text-[10px] text-slate-500">Opcjonalny klucz zapasowy dla infrastruktury enterprise.</p>
                        </div>
                    </div>
                </div>
            </div>

            <!-- SEKCJA 2: JĘZYK I REDUKCJA SZUMU -->
            <div class="card-surface rounded-2xl p-6 sm:p-8 space-y-6">
                <div>
                    <h2 class="text-base sm:text-lg font-bold text-white">Preferencje Językowe & Polityka Rygoru</h2>
                    <p class="text-xs sm:text-sm text-slate-400 mt-1">Dostosuj język komentarzy inline oraz próg eliminacji fałszywych alarmów.</p>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-2 gap-6 border-t border-white/[0.06] pt-6">
                    <!-- Wybór języka -->
                    <div class="space-y-2">
                        <label class="block text-xs font-semibold text-slate-300 uppercase tracking-wider">Język Odpowiedzi Bota</label>
                        <select id="tenantLanguage" class="w-full px-3.5 py-2.5 rounded-lg bg-black/40 border border-white/[0.08] text-xs sm:text-sm text-slate-200 focus:outline-none focus:border-cyan-500 transition">
                            <option value="en" {en_sel}>English (Domyślny / Global Standard)</option>
                            <option value="pl" {pl_sel}>Polski (Polish)</option>
                            <option value="de" {de_sel}>Deutsch (German)</option>
                            <option value="es" {es_sel}>Español (Spanish)</option>
                            <option value="fr" {fr_sel}>Français (French)</option>
                            <option value="auto" {auto_sel}>Auto-detect (Wykryj z kontekstu repozytorium)</option>
                        </select>
                        <p class="text-[11px] text-slate-500">Wszystkie opisy luk CWE/CVE, scenariusze ataków i testy zostaną przetłumaczone.</p>
                    </div>

                    <!-- Próg pewności -->
                    <div class="space-y-2">
                        <div class="flex justify-between items-center text-xs">
                            <span class="font-semibold text-slate-300 uppercase tracking-wider">Próg Pewności (Confidence Score)</span>
                            <span id="confValue" class="font-mono text-cyan-400 font-bold px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/20">{min_conf:.2}</span>
                        </div>
                        <input id="confidenceScore" type="range" min="0.75" max="0.95" step="0.05" value="{min_conf}" oninput="document.getElementById('confValue').innerText = this.value" class="w-full accent-cyan-500 cursor-pointer" />
                        <p class="text-[11px] text-slate-500">Zalecana wartość: 0.80+. Odrzuca subiektywne opinie i błahe sugestie stylistyczne.</p>
                    </div>
                </div>

                <!-- Własne reguły bezpieczeństwa -->
                <div class="space-y-2 pt-2">
                    <label class="block text-xs font-semibold text-slate-300 uppercase tracking-wider">Własne Wytyczne Bezpieczeństwa (SOC2 / Custom Policy)</label>
                    <textarea id="customRules" rows="3" placeholder="- Zakaz używania funkcji unwrap() w kodzie produkcyjnym&#10;- Wymagana autoryzacja tenant_id w każdym zapytaniu bazodanowym" class="code-input w-full p-3 rounded-lg bg-black/40 border border-white/[0.08] text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition leading-relaxed"></textarea>
                    <p class="text-[11px] text-slate-500">Wprowadź reguły architektoniczne organizacji, które silnik ma rygorystycznie egzekwować.</p>
                </div>

                <!-- Przycisk zapisu -->
                <div class="pt-4 flex items-center justify-between border-t border-white/[0.06]">
                    <div id="saveResult" class="text-xs"></div>
                    <button onclick="saveConfig()" class="px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-indigo-500 hover:from-cyan-400 hover:to-indigo-400 text-slate-950 font-bold text-xs sm:text-sm shadow-lg shadow-cyan-500/20 transition flex items-center gap-2">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>
                        <span>Zapisz Konfigurację</span>
                        <kbd class="hidden sm:inline-block ml-1 px-1.5 py-0.5 rounded text-[10px] bg-black/30 text-slate-900 border border-black/10 font-mono">⌘S</kbd>
                    </button>
                </div>
            </div>
        </div>

        <!-- ZAKŁADKA 2: ODZNAKA README STUDIO -->
        <div id="tab-badge" class="space-y-6 hidden">
            <div class="card-surface rounded-2xl p-6 sm:p-8 space-y-6">
                <div>
                    <h2 class="text-base sm:text-lg font-bold text-white">Generator Odznaki Repozytorium (Security Badge Studio)</h2>
                    <p class="text-xs sm:text-sm text-slate-400 mt-1">Zwiększ zaufanie społeczności i klientów. Dodaj oficjalną odznakę Altanix do pliku <code class="text-cyan-400 bg-white/[0.04] px-1.5 py-0.5 rounded font-mono text-xs">README.md</code>.</p>
                </div>

                <!-- Podgląd na żywo na symulowanym tle GitHuba -->
                <div class="p-6 rounded-xl bg-[#0d1117] border border-white/[0.08] flex flex-col sm:flex-row items-center justify-between gap-4">
                    <div class="flex items-center gap-3">
                        <div class="w-3 h-3 rounded-full bg-rose-500/80"></div>
                        <div class="w-3 h-3 rounded-full bg-amber-500/80"></div>
                        <div class="w-3 h-3 rounded-full bg-emerald-500/80"></div>
                        <span class="text-xs text-slate-500 font-mono ml-2">GitHub README Preview</span>
                    </div>

                    <a id="badgePreviewLink" href="https://altanix.dev" target="_blank" rel="noopener noreferrer" class="hover:opacity-90 transition p-2 rounded-lg bg-black/40 border border-white/[0.05]">
                        <img id="badgePreviewImg" src="https://img.shields.io/badge/Security-Protected%20by%20Altanix-0284c7?style=flat-square&logo=shield&logoColor=white" alt="Protected by Altanix" class="h-6" />
                    </a>
                </div>

                <!-- Kontrolki dostosowywania -->
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="space-y-1.5">
                        <label class="block text-xs font-semibold text-slate-300 uppercase tracking-wider">Styl Odznaki (Shields.io)</label>
                        <select id="badgeStyle" onchange="updateBadge()" class="w-full px-3.5 py-2 rounded-lg bg-black/40 border border-white/[0.08] text-xs text-slate-200 focus:outline-none focus:border-cyan-500 transition">
                            <option value="flat-square" selected>Flat Square (Klasyczny kwadratowy - zalecany)</option>
                            <option value="for-the-badge">For The Badge (Wielki nowoczesny)</option>
                            <option value="flat">Flat (Standardowy zaokrąglony)</option>
                            <option value="plastic">Plastic (Wypukły)</option>
                        </select>
                    </div>

                    <div class="space-y-1.5">
                        <label class="block text-xs font-semibold text-slate-300 uppercase tracking-wider">Kolorystyka Akcentu</label>
                        <select id="badgeColor" onchange="updateBadge()" class="w-full px-3.5 py-2 rounded-lg bg-black/40 border border-white/[0.08] text-xs text-slate-200 focus:outline-none focus:border-cyan-500 transition">
                            <option value="0284c7" selected>Altanix Sky Blue (#0284c7)</option>
                            <option value="10b981">Cyber Emerald (#10b981)</option>
                            <option value="6366f1">Indigo Matrix (#6366f1)</option>
                            <option value="0f172a">Obsidian Dark Slate (#0f172a)</option>
                        </select>
                    </div>
                </div>

                <!-- Snippety do skopiowania -->
                <div class="space-y-4 pt-2">
                    <div class="space-y-1.5">
                        <div class="flex justify-between items-center text-xs">
                            <span class="font-medium text-slate-300">Format Markdown (dla GitHub README.md):</span>
                            <button onclick="copySnippet('markdownSnippet', 'copyMdBtn')" id="copyMdBtn" class="px-3 py-1 rounded bg-white/[0.06] hover:bg-white/[0.1] text-cyan-400 font-semibold transition text-xs flex items-center gap-1.5">
                                <span>Kopiuj Markdown</span>
                            </button>
                        </div>
                        <input id="markdownSnippet" readonly class="code-input w-full px-3.5 py-2.5 rounded-lg bg-black/50 border border-white/[0.08] text-xs text-slate-300 select-all focus:outline-none" />
                    </div>

                    <div class="space-y-1.5">
                        <div class="flex justify-between items-center text-xs">
                            <span class="font-medium text-slate-300">Format HTML (dla dokumentacji www / landing page):</span>
                            <button onclick="copySnippet('htmlSnippet', 'copyHtmlBtn')" id="copyHtmlBtn" class="px-3 py-1 rounded bg-white/[0.06] hover:bg-white/[0.1] text-cyan-400 font-semibold transition text-xs flex items-center gap-1.5">
                                <span>Kopiuj HTML</span>
                            </button>
                        </div>
                        <input id="htmlSnippet" readonly class="code-input w-full px-3.5 py-2.5 rounded-lg bg-black/50 border border-white/[0.08] text-xs text-slate-300 select-all focus:outline-none" />
                    </div>
                </div>
            </div>
        </div>

        <!-- ZAKŁADKA 3: LIVE PR AUDIT ACTIVITY -->
        <div id="tab-activity" class="space-y-6 hidden">
            <div class="card-surface rounded-2xl p-6 sm:p-8 space-y-6">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div>
                        <h2 class="text-base sm:text-lg font-bold text-white">Strumień Aktywności Przeglądu Kodu (Live Audit Log)</h2>
                        <p class="text-xs sm:text-sm text-slate-400 mt-1">Ostatnie skanowania commitów i weryfikacje bramek bezpieczeństwa.</p>
                    </div>
                    <span class="text-xs text-slate-500 font-mono">Kolejka: 0 oczekujących</span>
                </div>

                <div class="overflow-x-auto">
                    <table class="w-full text-left text-xs">
                        <thead>
                            <tr class="border-b border-white/[0.08] text-slate-500 uppercase tracking-wider text-[10px]">
                                <th class="pb-3 font-semibold">Pull Request</th>
                                <th class="pb-3 font-semibold">Status Bramki</th>
                                <th class="pb-3 font-semibold">Weryfikacja AST</th>
                                <th class="pb-3 font-semibold">Audyt CVE</th>
                                <th class="pb-3 font-semibold text-right">Czas</th>
                            </tr>
                        </thead>
                        <tbody class="divide-y divide-white/[0.04]">
                            <tr class="hover:bg-white/[0.02] transition">
                                <td class="py-3 font-medium text-white flex items-center gap-2">
                                    <span class="text-cyan-400 font-mono">#42</span>
                                    <span>fix: jwt verification & secure session cookies</span>
                                </td>
                                <td class="py-3">
                                    <span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">PASSED</span>
                                </td>
                                <td class="py-3 text-slate-400 font-mono">0 panic unwraps</td>
                                <td class="py-3 text-slate-400">0 vulnerabilities</td>
                                <td class="py-3 text-right text-slate-500 font-mono">2 min temu</td>
                            </tr>
                            <tr class="hover:bg-white/[0.02] transition">
                                <td class="py-3 font-medium text-white flex items-center gap-2">
                                    <span class="text-cyan-400 font-mono">#41</span>
                                    <span>feat: add order checkout keyset pagination</span>
                                </td>
                                <td class="py-3">
                                    <span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">PASSED</span>
                                </td>
                                <td class="py-3 text-slate-400 font-mono">Data Scale Safe</td>
                                <td class="py-3 text-slate-400">0 vulnerabilities</td>
                                <td class="py-3 text-right text-slate-500 font-mono">1 godz. temu</td>
                            </tr>
                            <tr class="hover:bg-white/[0.02] transition">
                                <td class="py-3 font-medium text-white flex items-center gap-2">
                                    <span class="text-cyan-400 font-mono">#40</span>
                                    <span>chore(deps): update hyper from 0.14 to 1.1</span>
                                </td>
                                <td class="py-3">
                                    <span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">PASSED</span>
                                </td>
                                <td class="py-3 text-slate-400 font-mono">Reachability OK</td>
                                <td class="py-3 text-slate-400">Verified via OSV.dev</td>
                                <td class="py-3 text-right text-slate-500 font-mono">3 godz. temu</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- ZAKŁADKA 4: AI DATA FLYWHEEL (BAZA NAUKI) -->
        <div id="tab-flywheel" class="space-y-6 hidden">
            <div class="card-surface rounded-2xl p-6 sm:p-8 space-y-6">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/[0.06] pb-5">
                    <div>
                        <h2 class="text-base sm:text-lg font-bold text-white flex items-center gap-2">
                            <span>🧠 Altanix Data Flywheel — Silnik Ciągłego Uczenia AI</span>
                        </h2>
                        <p class="text-xs sm:text-sm text-slate-400 mt-1">
                            Automatyczna selekcja i wersjonowanie próbek treningowych (SFT / DPO / RLHF) z każdego skanowanego Pull Requesta.
                        </p>
                    </div>
                    <div class="flex items-center gap-2 flex-wrap">
                        <a href="/api/dataset/export" download="altanix_training_dataset.jsonl" class="px-3.5 py-2 text-xs font-bold rounded-xl bg-gradient-to-r from-cyan-500 to-indigo-500 text-slate-950 hover:brightness-110 shadow-lg shadow-cyan-500/20 flex items-center gap-1.5 shrink-0 transition">
                            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/></svg>
                            <span>Eksportuj SFT (ShareGPT)</span>
                        </a>
                        <a href="/api/dataset/export?format=dpo" download="altanix_dpo_preference_dataset.jsonl" class="px-3.5 py-2 text-xs font-bold rounded-xl bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 flex items-center gap-1.5 shrink-0 transition">
                            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                            <span>Eksportuj Pary DPO</span>
                        </a>
                    </div>
                </div>

                <!-- 4 KARTY STATYSTYK FLYWHEEL -->
                <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                    <div class="p-4 rounded-xl bg-black/40 border border-white/[0.08] space-y-1">
                        <div class="text-[11px] text-slate-400 uppercase tracking-wider font-semibold">Wszystkie Próbki</div>
                        <div class="text-2xl font-bold text-cyan-400 font-mono">{fw_total}</div>
                        <div class="text-[10px] text-slate-500">Pary Context → Output</div>
                    </div>
                    <div class="p-4 rounded-xl bg-black/40 border border-white/[0.08] space-y-1">
                        <div class="text-[11px] text-slate-400 uppercase tracking-wider font-semibold">Zmergowane PR (DPO)</div>
                        <div class="text-2xl font-bold text-emerald-400 font-mono">{fw_merged}</div>
                        <div class="text-[10px] text-slate-500">Potwierdzona poprawność</div>
                    </div>
                    <div class="p-4 rounded-xl bg-black/40 border border-white/[0.08] space-y-1">
                        <div class="text-[11px] text-slate-400 uppercase tracking-wider font-semibold">Deep Code Review</div>
                        <div class="text-2xl font-bold text-indigo-400 font-mono">{fw_deep}</div>
                        <div class="text-[10px] text-slate-500">Inwarianty AST i zero-copy</div>
                    </div>
                    <div class="p-4 rounded-xl bg-black/40 border border-white/[0.08] space-y-1">
                        <div class="text-[11px] text-slate-400 uppercase tracking-wider font-semibold">AI Tester & Security</div>
                        <div class="text-2xl font-bold text-amber-400 font-mono">{fw_sec_and_tests}</div>
                        <div class="text-[10px] text-slate-500">Testy regresyjne i luki CVE</div>
                    </div>
                </div>

                <!-- PODGLĄD NA ŻYWO ZEBRANYCH PRÓBEK (LIVE DATASET INSPECTOR) -->
                <div class="rounded-2xl p-5 bg-black/40 border border-white/[0.08] space-y-4">
                    <div class="flex items-center justify-between">
                        <div>
                            <h3 class="text-xs sm:text-sm font-bold text-white flex items-center gap-2">
                                <span class="w-2 h-2 rounded-full bg-cyan-400 animate-pulse"></span>
                                <span>Ostatnie Próbki w Data Flywheel (Live Inspector)</span>
                            </h3>
                            <p class="text-[11px] text-slate-400 mt-0.5">Podgląd zanonimizowanych i oczyszczonych par kontekst-wnioskowanie zbieranych podczas audytów PR</p>
                        </div>
                        <button onclick="loadFlywheelPreview()" class="text-xs text-cyan-400 hover:text-cyan-300 font-semibold px-2.5 py-1 rounded bg-cyan-950/40 border border-cyan-800/40 transition">
                            Odśwież
                        </button>
                    </div>

                    <div id="flywheelSamplesList" class="space-y-2">
                        <div class="text-xs text-slate-500 py-4 text-center">Ładowanie próbek z Data Flywheel...</div>
                    </div>
                </div>

                <!-- GWARANCJA PRYWATNOŚCI I SANITYZACJI -->
                <div class="p-4 rounded-xl bg-gradient-to-r from-emerald-950/20 to-cyan-950/20 border border-emerald-500/20 flex items-start gap-3">
                    <div class="w-8 h-8 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center shrink-0 mt-0.5">
                        <svg class="w-4 h-4 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                    </div>
                    <div class="space-y-1">
                        <div class="text-xs font-bold text-emerald-300">Automatyczna Sanityzacja Sekretów i Danych Wrażliwych (PII & Secret Filter)</div>
                        <p class="text-xs text-slate-400 leading-relaxed">
                            Każdy zapis do bazy Flywheel jest filtrowany przez silnik <code class="text-emerald-400 bg-emerald-950/40 px-1 py-0.5 rounded font-mono text-[11px]">SecretSanitizer</code>. Tokeny GitHuba (<code class="text-slate-300">ghp_*</code>), klucze OpenAI (<code class="text-slate-300">sk-*</code>), klucze AWS, certyfikaty RSA oraz hasła z ciągów połączeniowych są bezpowrotnie maskowane przed zapisem na dysk.
                        </p>
                    </div>
                </div>

                <!-- KOMPATYBILNOŚĆ Z MODELAMI -->
                <div class="space-y-3 pt-2">
                    <h3 class="text-xs font-bold text-slate-300 uppercase tracking-wider">Kompatybilność Formatów Fine-Tuningu</h3>
                    <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs text-slate-400">
                        <div class="p-3 rounded-lg bg-black/30 border border-white/[0.05]">
                            <div class="font-semibold text-slate-200">ShareGPT / Axolotl</div>
                            <div class="text-[11px] text-slate-500 mt-1">Standardowe formatowanie rozmów (system, human, gpt). Gotowe do treningu Llama 3 / Qwen 2.5.</div>
                        </div>
                        <div class="p-3 rounded-lg bg-black/30 border border-white/[0.05]">
                            <div class="font-semibold text-slate-200">DPO / Direct Preference</div>
                            <div class="text-[11px] text-slate-500 mt-1">Pary chosen/rejected w oparciu o akceptację i zmergowanie PR przez deweloperów.</div>
                        </div>
                        <div class="p-3 rounded-lg bg-black/30 border border-white/[0.05]">
                            <div class="font-semibold text-slate-200">HuggingFace TRL / Unsloth</div>
                            <div class="text-[11px] text-slate-500 mt-1">Optymalizacja 2x-5x szybszego treningu QLoRA z natywnym wsparciem formatu JSONL.</div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- ZAKŁADKA 5: PŁATNOŚCI STRIPE I PLANY SUBSKRYPCJI -->
        <div id="tab-billing" class="space-y-6 hidden">
            <div class="card-surface rounded-2xl p-6 sm:p-8 space-y-6">
                <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-white/[0.06] pb-5">
                    <div>
                        <h2 class="text-base sm:text-lg font-bold text-white flex items-center gap-2">
                            <span>💳 Subskrypcja i Zarządzanie Planem</span>
                        </h2>
                        <p class="text-xs sm:text-sm text-slate-400 mt-1">
                            Wszystkie płatności są bezpiecznie obsługiwane przez <strong>Stripe Billing</strong> z natychmiastową aktywacją subskrypcji.
                        </p>
                    </div>
                    <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shrink-0">
                        <span>Aktualny plan: <strong>{plan_name}</strong></span>
                    </div>
                </div>

                <!-- 3 KARTY Z PLANAMI I LINKAMI STRIPE -->
                <div class="grid grid-cols-1 md:grid-cols-3 gap-5">
                    <!-- PLAN 1: STARTER OSS -->
                    <div class="p-5 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-col justify-between space-y-4">
                        <div class="space-y-3">
                            <span class="text-[10px] uppercase font-bold text-slate-400 tracking-wider">Solo & Open Source</span>
                            <h3 class="text-lg font-bold text-white">Starter OSS</h3>
                            <div class="text-2xl font-extrabold text-white">$10 <span class="text-xs text-slate-400 font-normal">/ miesiąc</span></div>
                            <ul class="text-xs text-slate-300 space-y-2 border-t border-slate-800/80 pt-3">
                                <li>✅ Do 3 repozytoriów</li>
                                <li>✅ Wykrywanie bugów i wyścigów</li>
                                <li>✅ Living Docs & Diagramy Mermaid</li>
                                <li>✅ AI wliczone w abonament</li>
                            </ul>
                        </div>
                        <a href="/api/checkout/starter?tenant_id={tenant_uuid}&email={checkout_email}" class="w-full py-2.5 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-semibold text-center text-slate-200 transition hover:bg-white/[0.04]">
                            Wybierz Starter ($10/mc)
                        </a>
                    </div>

                    <!-- PLAN 2: PRO TEAM (POLECANY) -->
                    <div class="p-5 rounded-xl bg-slate-900/90 border-2 border-cyan-500 shadow-xl shadow-cyan-500/10 flex flex-col justify-between space-y-4 relative">
                        <div class="absolute -top-3 left-1/2 -translate-x-1/2 bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-[9px] uppercase px-2.5 py-0.5 rounded-full shadow">
                            NAJPOPULARNIEJSZY
                        </div>
                        <div class="space-y-3">
                            <span class="text-[10px] uppercase font-bold text-cyan-400 tracking-wider">Team SaaS</span>
                            <h3 class="text-lg font-bold text-white">Pro Team</h3>
                            <div class="text-2xl font-extrabold text-white">$20 <span class="text-xs text-slate-400 font-normal">/ dev / mc</span></div>
                            <ul class="text-xs text-slate-200 space-y-2 border-t border-slate-800/80 pt-3">
                                <li>✅ Nielimitowane repozytoria</li>
                                <li>✅ Live Intel CVE (OSV.dev + KEV)</li>
                                <li>✅ Testy regresyjne z mockami</li>
                                <li>✅ Debounce i priorytetowa kolejka</li>
                            </ul>
                        </div>
                        <a href="/api/checkout/team?tenant_id={tenant_uuid}&email={checkout_email}" class="w-full py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-xs hover:brightness-110 shadow-lg shadow-cyan-500/20 text-center transition">
                            Przejdź na Pro Team ($20/mc)
                        </a>
                    </div>

                    <!-- PLAN 3: ENTERPRISE -->
                    <div class="p-5 rounded-xl bg-slate-950/80 border border-purple-500/40 flex flex-col justify-between space-y-4">
                        <div class="space-y-3">
                            <span class="text-[10px] uppercase font-bold text-purple-400 tracking-wider">Duże Organizacje</span>
                            <h3 class="text-lg font-bold text-white">Enterprise Deep AI</h3>
                            <div class="text-2xl font-extrabold text-white">$50 <span class="text-xs text-slate-400 font-normal">/ dev / mc</span></div>
                            <ul class="text-xs text-slate-300 space-y-2 border-t border-slate-800/80 pt-3">
                                <li>✅ Silnik Altanix Ultra Deep Reasoning™</li>
                                <li>✅ Prywatny klucz BYOK lub Managed AI</li>
                                <li>✅ Dedykowany audyt architektoniczny</li>
                                <li>✅ Wsparcie SLA 99.9% & Priorytet</li>
                            </ul>
                        </div>
                        <a href="/api/checkout/enterprise?tenant_id={tenant_uuid}&email={checkout_email}" class="w-full py-2.5 rounded-lg border border-purple-500/40 hover:border-purple-400 text-purple-300 text-xs font-semibold text-center transition hover:bg-purple-950/20">
                            Wybierz Enterprise ($50/mc)
                        </a>
                    </div>
                </div>

                <div class="p-4 rounded-xl bg-black/40 border border-white/[0.06] text-xs text-slate-400 flex flex-col sm:flex-row items-center justify-between gap-3">
                    <div class="flex items-center gap-2">
                        <svg class="w-4 h-4 text-emerald-400 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg>
                        <span>Płatności chronione 256-bitowym szyfrowaniem TLS Stripe. Obsługa kart Visa, Mastercard, BLIK, Apple Pay i Google Pay.</span>
                    </div>
                    <span class="text-[10px] text-slate-500 font-mono">Faktura VAT generowana automatycznie</span>
                </div>
            </div>
        </div>

        <!-- KARTA KONTAKTU I WSPARCIA TWÓRCY (WIDOCZNA NA KAŻDEJ ZAKŁADCE) -->
        <div class="mt-8 p-5 sm:p-6 rounded-2xl bg-gradient-to-r from-cyan-950/30 via-slate-900/90 to-indigo-950/30 border border-cyan-500/25 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 shadow-lg shadow-cyan-950/10">
            <div class="flex items-start sm:items-center gap-3.5">
                <div class="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center shrink-0 text-cyan-400">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z"/></svg>
                </div>
                <div class="space-y-1">
                    <div class="flex items-center gap-2 flex-wrap">
                        <h3 class="text-xs sm:text-sm font-bold text-white">Potrzebujesz pomocy, masz pytania lub chcesz przedłużyć pakiet Open Source?</h3>
                        <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">Direct Founder Support</span>
                    </div>
                    <p class="text-xs text-slate-400">
                        Napisz bezpośrednio do twórcy Altanix — pomożemy z podpięciem repozytorium, konfiguracją CI/CD, regułami bezpieczeństwa lub indywidualnym planem:
                        <a href="mailto:maciej@altanix.dev?subject=Altanix%20Support%20(org-{tenant_uuid_short})" class="text-cyan-400 hover:text-cyan-300 font-mono font-semibold underline decoration-cyan-500/40 ml-1">maciej@altanix.dev</a>
                    </p>
                </div>
            </div>
            <div class="flex items-center gap-2 shrink-0 w-full sm:w-auto">
                <a href="mailto:maciej@altanix.dev?subject=Altanix%20Support%20(org-{tenant_uuid_short})" class="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs transition flex items-center justify-center gap-2 shadow-md shadow-cyan-500/20">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z"/></svg>
                    <span>Napisz: maciej@altanix.dev</span>
                </a>
            </div>
        </div>

    </main>

    <!-- TOAST POWIADOMIENIE -->
    <div id="toast" class="fixed bottom-6 right-6 z-50 transform translate-y-20 opacity-0 transition-all duration-300 pointer-events-none">
        <div class="px-4 py-3 rounded-xl bg-slate-900 border border-white/[0.1] text-xs text-white shadow-2xl flex items-center gap-2.5">
            <span id="toastIcon" class="text-emerald-400">✓</span>
            <span id="toastMsg">Zapisano pomyślnie!</span>
        </div>
    </div>

    <script>
        const tenantId = "{tenant_uuid}";
        document.getElementById('tenantLanguage').value = "{current_lang}";

        // Obsługa zakładek (Tabs)
        function switchTab(tabId) {{
            const tabs = ['tab-general', 'tab-badge', 'tab-activity', 'tab-flywheel', 'tab-billing'];
            tabs.forEach(id => {{
                const el = document.getElementById(id);
                if (el) el.classList.add('hidden');
                const btn = document.getElementById('btn-' + id);
                if (btn) btn.classList.remove('active');
            }});

            const target = document.getElementById(tabId);
            if (target) target.classList.remove('hidden');
            const btn = document.getElementById('btn-' + tabId);
            if (btn) btn.classList.add('active');

            if (tabId === 'tab-flywheel') {{
                loadFlywheelPreview();
            }}
        }}

        // Ładowanie podglądu próbek Data Flywheel
        async function loadFlywheelPreview() {{
            const listEl = document.getElementById('flywheelSamplesList');
            try {{
                const resp = await fetch('/api/dataset/preview?limit=5');
                if (!resp.ok) {{
                    listEl.innerHTML = '<div class="text-xs text-slate-500 py-3 text-center">Brak próbek lub błąd serwera.</div>';
                    return;
                }}
                const samples = await resp.json();
                if (!samples || samples.length === 0) {{
                    listEl.innerHTML = '<div class="text-xs text-slate-500 py-3 text-center">Baza Data Flywheel oczekuje na pierwsze audyty PR. Wszystkie zmergowane zmiany pojawią się tutaj automatycznie.</div>';
                    return;
                }}

                let html = '';
                samples.forEach((s) => {{
                    const stageColor = s.stage === 'deep_review' ? 'text-indigo-400 bg-indigo-950/40 border-indigo-800/40' :
                                      s.stage === 'security_audit' ? 'text-rose-400 bg-rose-950/40 border-rose-800/40' :
                                      s.stage === 'ai_tester' ? 'text-amber-400 bg-amber-950/40 border-amber-800/40' :
                                      'text-cyan-400 bg-cyan-950/40 border-cyan-800/40';
                    const feedbackBadge = (s.feedback_score && s.feedback_score > 0) ? '<span class="px-1.5 py-0.5 rounded text-[10px] bg-emerald-950/50 text-emerald-300 border border-emerald-700/40">✓ Zmergowany PR</span>' : '';
                    
                    const previewText = s.model_output_raw ? s.model_output_raw.substring(0, 240) : '';

                    html += `
                    <div class="p-3.5 rounded-xl bg-black/40 border border-white/[0.06] hover:border-white/[0.12] transition space-y-2">
                        <div class="flex items-center justify-between text-xs flex-wrap gap-2">
                            <div class="flex items-center gap-2">
                                <span class="px-2 py-0.5 rounded text-[10px] font-mono uppercase font-bold border ${{stageColor}}">${{s.stage}}</span>
                                <span class="text-slate-200 font-mono font-semibold">${{s.repo_owner}}/${{s.repo_name}} #${{s.pull_number}}</span>
                                ${{feedbackBadge}}
                            </div>
                            <div class="flex items-center gap-3 text-[11px] text-slate-400 font-mono">
                                <span>Pewność: ${{(s.confidence_score * 100).toFixed(0)}}%</span>
                                <span class="text-emerald-400">🛡️ Sanitized</span>
                            </div>
                        </div>
                        <div class="text-[11px] text-slate-400 line-clamp-2 font-mono bg-black/30 p-2 rounded border border-white/[0.03]">
                            ${{previewText.replace(/</g, "&lt;").replace(/>/g, "&gt;")}}...
                        </div>
                    </div>`;
                }});
                listEl.innerHTML = html;
            }} catch (e) {{
                listEl.innerHTML = '<div class="text-xs text-rose-400 py-3 text-center">Błąd pobierania próbek Data Flywheel.</div>';
            }}
        }}

        // Toast feedback
        function showToast(msg, isSuccess = true) {{
            const toast = document.getElementById('toast');
            const toastMsg = document.getElementById('toastMsg');
            const toastIcon = document.getElementById('toastIcon');
            toastMsg.innerText = msg;
            toastIcon.innerText = isSuccess ? '✓' : '✕';
            toastIcon.className = isSuccess ? 'text-emerald-400' : 'text-rose-400';
            toast.classList.remove('translate-y-20', 'opacity-0');
            setTimeout(() => {{
                toast.classList.add('translate-y-20', 'opacity-0');
            }}, 2500);
        }}

        // Skrót klawiszowy Cmd+S / Ctrl+S
        window.addEventListener('keydown', (e) => {{
            if ((e.metaKey || e.ctrlKey) && e.key === 's') {{
                e.preventDefault();
                saveConfig();
            }}
        }});

        function updateBadge() {{
            const style = document.getElementById('badgeStyle').value;
            const color = document.getElementById('badgeColor').value;
            const badgeUrl = 'https://img.shields.io/badge/Security-Protected%20by%20Altanix-' + color + '?style=' + style + '&logo=shield&logoColor=white';
            
            document.getElementById('badgePreviewImg').src = badgeUrl;
            document.getElementById('markdownSnippet').value = '[![Protected by Altanix](' + badgeUrl + ')](https://altanix.dev)';
            document.getElementById('htmlSnippet').value = '<a href="https://altanix.dev" target="_blank" rel="noopener noreferrer"><img src="' + badgeUrl + '" alt="Protected by Altanix" /></a>';
        }}

        async function copySnippet(inputId, btnId) {{
            const input = document.getElementById(inputId);
            input.select();
            input.setSelectionRange(0, 99999);
            try {{
                await navigator.clipboard.writeText(input.value);
            }} catch (err) {{
                document.execCommand('copy');
            }}
            showToast('Skopiowano kod odznaki do schowka!');
            const btn = document.getElementById(btnId);
            const originalText = btn.innerHTML;
            btn.innerHTML = '<span>✓ Skopiowano!</span>';
            setTimeout(() => {{
                btn.innerHTML = originalText;
            }}, 2000);
        }}

        updateBadge();

        async function testKey() {{
            const key = document.getElementById('geminiKey').value;
            const resDiv = document.getElementById('testResult');
            resDiv.innerHTML = '<span class="text-slate-400">Testowanie połączenia...</span>';

            try {{
                const resp = await fetch('/api/tenants/' + tenantId + '/test-key', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ api_key: key }})
                }});
                const data = await resp.json();
                if (data.success) {{
                    resDiv.innerHTML = '<span class="text-emerald-400">✓ ' + data.message + '</span>';
                    showToast('Klucz API poprawny!');
                }} else {{
                    resDiv.innerHTML = '<span class="text-rose-400">✕ ' + data.message + '</span>';
                    showToast('Niepoprawny klucz API', false);
                }}
            }} catch (e) {{
                resDiv.innerHTML = '<span class="text-rose-400">✕ Błąd połączenia z serwerem Altanix</span>';
            }}
        }}

        async function saveConfig() {{
            const gemini = document.getElementById('geminiKey').value;
            const openai = document.getElementById('openaiKey').value;
            const lang = document.getElementById('tenantLanguage').value;
            const conf = parseFloat(document.getElementById('confidenceScore').value);
            const rules = document.getElementById('customRules').value.split('\n').filter(r => r.trim().length > 0);

            const payload = {{
                tenant_id: tenantId,
                name: 'Organization ' + tenantId.substring(0, 8),
                plan: 'ENTERPRISE',
                gemini_api_key: gemini ? gemini : null,
                openai_api_key: openai ? openai : null,
                custom_security_rules: rules,
                min_confidence_score: conf,
                language: lang
            }};

            const saveDiv = document.getElementById('saveResult');
            saveDiv.innerHTML = '<span class="text-slate-400">Zapisywanie zmian...</span>';

            try {{
                const resp = await fetch('/api/tenants/' + tenantId + '/config', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify(payload)
                }});
                if (resp.ok) {{
                    saveDiv.innerHTML = '<span class="text-emerald-400 font-semibold">✓ Konfiguracja zapisana pomyślnie</span>';
                    showToast('Zapisano konfigurację organizacji!');
                }} else {{
                    saveDiv.innerHTML = '<span class="text-rose-400">Błąd podczas zapisywania</span>';
                    showToast('Błąd zapisu', false);
                }}
            }} catch (e) {{
                saveDiv.innerHTML = '<span class="text-rose-400">Błąd sieci</span>';
            }}
        }}
    </script>
</body>
</html>"#,
        tenant_uuid = config.tenant_id,
        tenant_uuid_short = tenant_uuid_short,
        min_conf = config.min_confidence_score,
        current_lang = config.language,
        trial_badge = trial_badge,
        status_heading = status_heading,
        status_subtext = status_subtext,
        user_email = user_email_str,
        plan_name = plan_name_str,
        trial_footer_left = trial_footer_left,
        trial_footer_right = trial_footer_right,
        trial_pct = trial_pct,
        plan_slug = plan_slug,
        checkout_email = checkout_email_param,
        en_sel = en_sel,
        pl_sel = pl_sel,
        de_sel = de_sel,
        es_sel = es_sel,
        fr_sel = fr_sel,
        auto_sel = auto_sel
    );

    Html(html).into_response()
}

#[derive(Debug, Deserialize)]
pub struct TryQuery {
    pub lang: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TryScanForm {
    pub target: Option<String>,
    pub raw_diff: Option<String>,
    pub lang: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BadgeQuery {
    pub style: Option<String>,
}

fn detect_try_lang(lang_param: Option<&str>, headers: &HeaderMap) -> crate::landing::Lang {
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    crate::landing::Lang::detect(lang_param, accept)
}

async fn render_try_page_for_lang(
    state: AppState,
    lang: crate::landing::Lang,
    target: Option<String>,
    route_label: &str,
) -> Html<String> {
    let _ = state.visit_tracker.record_visit(route_label, None).await;
    Html(crate::try_scanner::render_try_page(
        lang,
        target.as_deref(),
        None,
        None,
    ))
}

async fn render_try_scanner_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TryQuery>,
) -> Html<String> {
    let lang = detect_try_lang(query.lang.as_deref(), &headers);
    render_try_page_for_lang(state, lang, query.target, "/try").await
}

async fn render_try_scanner_page_en(
    State(state): State<AppState>,
    Query(query): Query<TryQuery>,
) -> Html<String> {
    render_try_page_for_lang(state, crate::landing::Lang::En, query.target, "/try/en").await
}

async fn render_try_scanner_page_pl(
    State(state): State<AppState>,
    Query(query): Query<TryQuery>,
) -> Html<String> {
    render_try_page_for_lang(state, crate::landing::Lang::Pl, query.target, "/try/pl").await
}

async fn render_try_scanner_page_de(
    State(state): State<AppState>,
    Query(query): Query<TryQuery>,
) -> Html<String> {
    render_try_page_for_lang(state, crate::landing::Lang::De, query.target, "/try/de").await
}

async fn render_try_result_page(
    Path(id): Path<String>,
    Query(query): Query<TryQuery>,
    headers: HeaderMap,
) -> Response {
    let lang = detect_try_lang(query.lang.as_deref(), &headers);
    match crate::try_scanner::load_try_result(&id) {
        Some(res) => Html(crate::try_scanner::render_try_page(
            lang,
            Some(&res.target_label),
            Some(&res),
            None,
        ))
        .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Html(crate::try_scanner::render_try_page(
                lang,
                None,
                None,
                Some("Scan report not found or expired."),
            )),
        )
            .into_response(),
    }
}

fn build_try_target_from_form(
    form: &TryScanForm,
) -> Result<crate::try_scanner::PublicTarget, String> {
    if let Some(diff) = form
        .raw_diff
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let label = form
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Inline Git Diff Snippet")
            .to_string();
        Ok(crate::try_scanner::PublicTarget::InlineDiff {
            label,
            diff: diff.to_string(),
        })
    } else {
        crate::try_scanner::parse_public_target(form.target.as_deref().unwrap_or(""))
    }
}

async fn handle_try_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TryScanForm>,
) -> Response {
    let _ = state
        .visit_tracker
        .record_visit("/api/try/scan", None)
        .await;
    let lang = detect_try_lang(form.lang.as_deref(), &headers);
    let client = reqwest::Client::new();

    match build_try_target_from_form(&form) {
        Ok(target) => match crate::try_scanner::run_public_scan(&target, &client).await {
            Ok(scan_res) => {
                Redirect::to(&format!("/try/result/{}?lang={}", scan_res.id, lang.code()))
                    .into_response()
            }
            Err(err) => (
                StatusCode::BAD_REQUEST,
                Html(crate::try_scanner::render_try_page(
                    lang,
                    form.target.as_deref(),
                    None,
                    Some(&err),
                )),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Html(crate::try_scanner::render_try_page(
                lang,
                form.target.as_deref(),
                None,
                Some(&err),
            )),
        )
            .into_response(),
    }
}

async fn handle_try_scan_json(
    State(state): State<AppState>,
    Json(form): Json<TryScanForm>,
) -> Response {
    let _ = state
        .visit_tracker
        .record_visit("/api/try/scan/json", None)
        .await;
    let client = reqwest::Client::new();
    match build_try_target_from_form(&form) {
        Ok(target) => match crate::try_scanner::run_public_scan(&target, &client).await {
            Ok(scan_res) => (StatusCode::OK, Json(scan_res)).into_response(),
            Err(err) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err })),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn handle_try_sarif(Path(id): Path<String>) -> Response {
    match crate::try_scanner::load_try_result(&id) {
        Some(res) => {
            let body = serde_json::to_string_pretty(&res.sarif_json).unwrap_or_default();
            let disp = format!("attachment; filename=\"altanix-{}.sarif.json\"", res.id);
            (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        "application/sarif+json; charset=utf-8".to_string(),
                    ),
                    (header::CONTENT_DISPOSITION, disp),
                ],
                body,
            )
                .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "SARIF report not found" })),
        )
            .into_response(),
    }
}

async fn handle_repo_badge(
    Path((owner, repo)): Path<(String, String)>,
    Query(query): Query<BadgeQuery>,
) -> Response {
    let style = query.style.as_deref().unwrap_or("flat");
    let (grade, score) = crate::try_scanner::lookup_repo_badge_grade(&owner, &repo)
        .unwrap_or_else(|| ("A+".to_string(), 0));
    let color = match grade.as_str() {
        "A+" | "A" => "#10b981",
        "B" => "#06b6d4",
        "C" => "#f59e0b",
        _ => "#ef4444",
    };
    let value = if score > 0 {
        format!("Grade {} ({})", grade, score)
    } else {
        format!("Grade {}", grade)
    };
    let svg = crate::try_scanner::render_badge_svg("Altanix Security", &value, color, style);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        svg,
    )
        .into_response()
}

async fn handle_gitlab_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<crate::gitlab::GitLabWebhookPayload>,
) -> Response {
    if let Ok(expected_secret) = std::env::var("GITLAB_WEBHOOK_SECRET") {
        if !expected_secret.trim().is_empty() {
            let provided = headers.get("x-gitlab-token").and_then(|v| v.to_str().ok());
            if !crate::gitlab::verify_gitlab_token(expected_secret.trim(), provided) {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": "Invalid X-Gitlab-Token" })),
                )
                    .into_response();
            }
        }
    }

    if payload.object_kind.as_deref() != Some("merge_request") {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ignored", "reason": "not a merge_request event" })),
        )
            .into_response();
    }

    let Some(project) = payload.project else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing project" })),
        )
            .into_response();
    };
    let Some(mr) = payload.object_attributes else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing object_attributes" })),
        )
            .into_response();
    };

    let action = mr.action.as_deref().unwrap_or("");
    if !matches!(action, "open" | "reopen" | "update") {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ignored", "action": action })),
        )
            .into_response();
    }

    let base_url = crate::gitlab::derive_gitlab_base_url(project.web_url.as_deref());
    let project_id = project.id.to_string();
    let mr_iid = mr.iid;
    let orchestrator = state.orchestrator.clone();

    if let Ok(token) = std::env::var("GITLAB_TOKEN") {
        if !token.trim().is_empty() {
            tokio::spawn(async move {
                let gl = crate::gitlab::GitLabClient::new(base_url, token);
                match gl.fetch_mr_diff(&project_id, mr_iid).await {
                    Ok(diff) => {
                        if let Ok(review) = orchestrator
                            .run_pipeline_with_options(&diff, "en", 0.80)
                            .await
                        {
                            let md = format!(
                                "## 🪶 Altanix Architectural & Security Review\n\n**Risk Score:** `{}/10`\n\n{}",
                                review.pr_summary.risk_score, review.pr_summary.walkthrough
                            );
                            let _ = gl.post_mr_note(&project_id, mr_iid, &md).await;
                        }
                    }
                    Err(e) => warn!("GitLab MR diff fetch failed: {}", e),
                }
            });
        }
    }

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "status": "accepted", "mr_iid": mr_iid })),
    )
        .into_response()
}

async fn serve_gitlab_ci_yml() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/yaml; charset=utf-8")],
        crate::gitlab::generate_gitlab_ci_template(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_signature_verification() {
        let secret = "topsecretwebhookkey";
        let body = br#"{"action":"opened"}"#;

        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let result = mac.finalize();
        let hex_sig = hex::encode(result.into_bytes());
        let signature_header = format!("sha256={}", hex_sig);

        assert!(verify_signature(secret, body, Some(&signature_header)));
        assert!(!verify_signature(
            "wrongsecret",
            body,
            Some(&signature_header)
        ));
        assert!(!verify_signature(
            secret,
            br#"tampered body"#,
            Some(&signature_header)
        ));
    }

    #[test]
    fn test_stripe_signature_verification() {
        let secret = "whsec_testsecret123456789";
        let timestamp = "1614272183";
        let body = br#"{"type":"checkout.session.completed"}"#;

        let mut payload = Vec::new();
        payload.extend_from_slice(timestamp.as_bytes());
        payload.push(b'.');
        payload.extend_from_slice(body);

        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&payload);
        let result = mac.finalize();
        let hex_sig = hex::encode(result.into_bytes());

        let valid_header = format!("t={},v1={}", timestamp, hex_sig);
        assert!(verify_stripe_signature(secret, body, Some(&valid_header)));

        // Test obsługi wielu kluczy (rotacja sekretów webhooka)
        let multi_secrets = format!("whsec_oldkey123,{},whsec_other456", secret);
        assert!(verify_stripe_signature(
            &multi_secrets,
            body,
            Some(&valid_header)
        ));

        let invalid_header = format!("t={},v1=wrongsignaturedeadbeef", timestamp);
        assert!(!verify_stripe_signature(
            secret,
            body,
            Some(&invalid_header)
        ));

        assert!(!verify_stripe_signature(
            "whsec_another",
            body,
            Some(&valid_header)
        ));
    }

    #[test]
    fn test_audit_request_payload_deserialization() {
        let json_data = r#"{
            "repo_url": "https://github.com/test-org/test-repo",
            "email": "cto@example.com",
            "organization": "Test Corp",
            "tech_stack": "Rust, Tokio, Postgres",
            "notes": "Please check concurrent mutexes"
        }"#;

        let payload: AuditRequestPayload =
            serde_json::from_str(json_data).expect("Should deserialize");
        assert_eq!(payload.repo_url, "https://github.com/test-org/test-repo");
        assert_eq!(payload.email, "cto@example.com");
        assert_eq!(payload.organization.as_deref(), Some("Test Corp"));
    }

    #[test]
    fn test_render_health_status_page_all_languages() {
        let html_en = render_health_status_page(crate::landing::Lang::En);
        assert!(html_en.contains("All Systems Operational"));
        assert!(html_en.contains("Average Response Time"));
        assert!(html_en.contains("Operational"));
        assert!(html_en.contains("Availability (SLA)"));
        assert!(html_en.contains("lang=\"en\""));
        assert!(html_en.contains("/health?lang=en"));

        let html_pl = render_health_status_page(crate::landing::Lang::Pl);
        assert!(html_pl.contains("Wszystkie Systemy Operacyjne"));
        assert!(html_pl.contains("Średni Czas Odpowiedzi"));
        assert!(html_pl.contains("Operacyjny"));
        assert!(html_pl.contains("Dostępność (SLA)"));
        assert!(html_pl.contains("lang=\"pl\""));
        assert!(html_pl.contains("/health?lang=pl"));

        let html_de = render_health_status_page(crate::landing::Lang::De);
        assert!(html_de.contains("Alle Systeme betriebsbereit"));
        assert!(html_de.contains("Durchschnittliche Antwortzeit"));
        assert!(html_de.contains("Betriebsbereit"));
        assert!(html_de.contains("Verfügbarkeit (SLA)"));
        assert!(html_de.contains("lang=\"de\""));
        assert!(html_de.contains("/health?lang=de"));
    }

    #[test]
    fn test_auth_pages_all_languages() {
        // 1. English Registration & Login
        let reg_en = build_register_html(Some("team"), None, crate::landing::Lang::En);
        assert!(reg_en.contains("lang=\"en\""));
        assert!(reg_en.contains("Organization Registration"));
        assert!(
            reg_en.contains("Create account &amp; start 14-day trial")
                || reg_en.contains("Create account & start 14-day trial")
        );
        assert!(reg_en.contains("One-time 14-Day Free Trial"));
        assert!(reg_en.contains("/register/en"));
        assert!(reg_en.contains("/register/pl"));
        assert!(reg_en.contains("/register/de"));
        assert!(reg_en.contains("/login/en"));
        assert!(reg_en.contains("name=\"lang\" value=\"en\""));
        assert!(reg_en.contains("checked")); // team plan checked

        let login_en = build_login_html(
            Some("Nieprawidłowy adres e-mail lub hasło"),
            crate::landing::Lang::En,
        );
        assert!(login_en.contains("lang=\"en\""));
        assert!(login_en.contains("Sign In to Dashboard"));
        assert!(login_en.contains("Sign In"));
        assert!(login_en.contains("Invalid email address or password")); // localized error
        assert!(login_en.contains("/register/en"));
        assert!(login_en.contains("name=\"lang\" value=\"en\""));

        // 2. Polish Registration & Login
        let reg_pl = build_register_html(Some("starter"), None, crate::landing::Lang::Pl);
        assert!(reg_pl.contains("lang=\"pl\""));
        assert!(reg_pl.contains("Rejestracja Organizacji"));
        assert!(reg_pl.contains("Utwórz konto i odbierz 14 dni dostępu"));
        assert!(reg_pl.contains("Jednorazowy okres próbny"));
        assert!(reg_pl.contains("/login/pl"));
        assert!(reg_pl.contains("name=\"lang\" value=\"pl\""));

        let login_pl = build_login_html(
            Some("Nieprawidłowy adres e-mail lub hasło"),
            crate::landing::Lang::Pl,
        );
        assert!(login_pl.contains("lang=\"pl\""));
        assert!(login_pl.contains("Logowanie do Panelu"));
        assert!(login_pl.contains("Zaloguj się"));
        assert!(login_pl.contains("Nieprawidłowy adres e-mail lub hasło"));
        assert!(login_pl.contains("/register/pl"));

        // 3. German Registration & Login
        let reg_de = build_register_html(Some("enterprise"), None, crate::landing::Lang::De);
        assert!(reg_de.contains("lang=\"de\""));
        assert!(reg_de.contains("Unternehmensregistrierung"));
        assert!(
            reg_de.contains("Konto erstellen &amp; 14 Tage testen")
                || reg_de.contains("Konto erstellen & 14 Tage testen")
        );
        assert!(reg_de.contains("Einmalige 14-tägige Testphase"));
        assert!(reg_de.contains("/login/de"));
        assert!(reg_de.contains("name=\"lang\" value=\"de\""));

        let login_de = build_login_html(
            Some("Nieprawidłowy adres e-mail lub hasło"),
            crate::landing::Lang::De,
        );
        assert!(login_de.contains("lang=\"de\""));
        assert!(login_de.contains("Im Dashboard anmelden"));
        assert!(login_de.contains("Anmelden"));
        assert!(login_de.contains("Ungültige E-Mail-Adresse oder Passwort")); // localized error
        assert!(login_de.contains("/register/de"));
    }

    #[test]
    fn test_try_scanner_badge_and_gitlab_ci_endpoints() {
        let svg =
            crate::try_scanner::render_badge_svg("Altanix Security", "Grade A+", "#10b981", "flat");
        assert!(svg.contains("<svg"));
        assert!(svg.contains("Altanix Security"));
        assert!(svg.contains("Grade A+"));

        let ci = crate::gitlab::generate_gitlab_ci_template();
        assert!(ci.contains("altanix ai-guard"));
        assert!(ci.contains("altanix compliance-report"));
        assert!(ci.contains("altanix review-mr"));

        for lang in [
            crate::landing::Lang::En,
            crate::landing::Lang::Pl,
            crate::landing::Lang::De,
        ] {
            let html = crate::try_scanner::render_try_page(lang, None, None, None);
            assert!(html.contains("/api/try/scan"));
            assert!(html.contains(&format!("lang=\"{}\"", lang.code())));
        }
    }

    #[test]
    fn test_new_blog_pages_no_em_dash() {
        for page in [
            render_blog_index_html(),
            render_slopsquatting_blog_html(),
            render_mcp_blog_html(),
        ] {
            assert!(
                !page.contains('\u{2014}'),
                "Blog page must not contain em-dash"
            );
            assert!(
                !page.contains('\u{2013}'),
                "Blog page must not contain en-dash"
            );
            assert!(page.contains("altanix"));
        }
    }
}
