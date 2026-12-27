//! Altanix command line interface.
//!
//! `altanix scan` is the main entry point (local runs and the GitHub Action);
//! `review-pr` and `review-mr` are thin wrappers around it. The remaining
//! commands expose the individual deterministic analyzers, the MCP server and
//! the optional self-hosted bot (`--features server`).

mod ai_guard;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod arch_contracts;
mod ast_engine;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod autonomous_fix;
#[cfg(feature = "server")]
mod benchmark_suite;
mod ci_output;
/// GitLab Code Quality report export.
mod code_quality;
mod compliance;
mod config;
mod conventions_guard;
#[cfg(test)]
mod corpus_tests;
mod cve_sentinel;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod data_flywheel;
mod deadlock_detector;
mod diff_parser;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod github;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod github_auth;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod gitlab;
#[cfg(feature = "server")]
mod landing;
mod language;
mod llm_cache;
mod mcp_server;
mod models;
mod mutation_engine;
mod noise_filter;
mod orchestrator;
#[cfg(test)]
mod orchestrator_llm_tests;
mod paths;
/// Deterministic pull request hygiene checks (size, title, description, binaries, changelog).
mod pr_checks;
mod pr_command;
mod prompts;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod proof_finding;
#[cfg(feature = "server")]
mod queue;
mod repo_auditor;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod repo_context;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod repo_memory;
mod report;
mod review_filters;
mod sarif;
/// Import of third-party SARIF results into the review.
mod sarif_import;
mod scan;
mod schemas;
#[allow(dead_code)]
// library-like module; parts are used only by the `server` feature or by embedders
mod semantic_graph;
mod semver_guard;
#[cfg(feature = "server")]
mod server;
mod static_findings;
mod suggestion_validator;
/// Runner-side syntax check of code suggestions.
mod suggestion_verifier;
mod summary;
mod suppressions;
mod symbol_graph;
#[allow(dead_code)]
// stage 1 of the parser migration: the analyzers start calling it in the next step
mod syntax;
mod taint_analysis;
#[cfg(feature = "server")]
mod tenant;
/// Opt-in execution of generated tests inside the checkout.
mod test_runner;
#[cfg(test)]
mod test_support;
#[cfg(feature = "server")]
mod try_scanner;
#[cfg(feature = "server")]
mod visit_tracker;
mod vuln_client;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use diff_parser::DiffParser;
use scan::{DiffSource, OutputFormat, ScanRequest};
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::process::Command;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "altanix",
    version,
    about = "Evidence-first code review for pull requests: deterministic analyzers plus an LLM review that never fabricates findings.",
    long_about = None,
    propagate_version = true
)]
struct Cli {
    /// Increase log verbosity (-v debug, -vv trace). RUST_LOG overrides this.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Only print errors (and the review itself).
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    quiet: bool,

    #[command(subcommand)]
    command: Commands,
}

/// Model configuration shared by every reviewing command.
#[derive(Args, Clone, Debug)]
struct LlmArgs {
    /// LLM provider: auto, gemini, openai-compatible or none (deterministic analyzers only)
    #[arg(long, env = "ALTANIX_LLM_PROVIDER", value_name = "PROVIDER")]
    llm_provider: Option<String>,

    /// Google Gemini API key
    #[arg(
        long,
        env = "GEMINI_API_KEY",
        hide_env_values = true,
        value_name = "KEY"
    )]
    gemini_api_key: Option<String>,

    /// Model name (a Gemini model, or the model served by --llm-base-url)
    #[arg(long, alias = "llm-model", env = "ALTANIX_MODEL", value_name = "MODEL")]
    model: Option<String>,

    /// OpenAI-compatible chat completions endpoint (Ollama, vLLM, LM Studio, LiteLLM, OpenAI)
    #[arg(long, env = "LLM_BASE_URL", value_name = "URL")]
    llm_base_url: Option<String>,

    /// Bearer token for the OpenAI-compatible endpoint
    #[arg(long, env = "LLM_API_KEY", hide_env_values = true, value_name = "KEY")]
    llm_api_key: Option<String>,

    /// Directory with prompt overrides (files named like the embedded prompts)
    #[arg(long, env = "ALTANIX_PROMPTS_DIR", value_name = "DIR")]
    prompts_dir: Option<PathBuf>,

    /// Use deterministic canned model answers (demos and tests only)
    #[arg(long)]
    mock: bool,
}

/// Review options shared by `scan`, `review-pr` and `review-mr`.
#[derive(Args, Clone, Debug)]
struct ReviewArgs {
    /// Language of the review: en, pl, de, es, fr or auto
    #[arg(long, env = "ALTANIX_LANGUAGE", value_name = "LANG")]
    language: Option<String>,

    /// Minimum confidence (0.0-1.0) for a finding to be reported
    #[arg(long, env = "ALTANIX_MIN_CONFIDENCE", value_name = "SCORE")]
    min_confidence: Option<String>,

    /// Exit with code 1 when a finding of at least this severity exists: none, low, medium, high, critical
    #[arg(long, env = "ALTANIX_FAIL_ON", value_name = "SEVERITY")]
    fail_on: Option<String>,

    /// Deprecated: same as --fail-on critical
    #[arg(long, hide = true, num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
    fail_on_critical: Option<bool>,

    /// Submit the GitHub review as "Request changes" when a finding of at least this severity exists
    #[arg(long, env = "ALTANIX_REQUEST_CHANGES_ON", value_name = "SEVERITY")]
    request_changes_on: Option<String>,

    /// Additional ignore glob (repeatable), e.g. --ignore "**/*.snap"
    #[arg(long = "ignore", value_name = "GLOB")]
    ignore: Vec<String>,

    /// Baseline of known findings that are not reported again (default: .altanix-baseline.json when present)
    #[arg(long, value_name = "FILE")]
    baseline: Option<std::path::PathBuf>,

    /// Write this run's findings to the baseline file and exit 0 (adopt Altanix in an existing repository)
    #[arg(long)]
    update_baseline: bool,

    /// Additional project rule (repeatable), e.g. --rule "never suggest Box<dyn Read>"
    #[arg(long = "rule", value_name = "RULE")]
    rules: Vec<String>,

    /// Character budget for the diff sent to the model
    #[arg(long, value_name = "CHARS")]
    max_diff_chars: Option<usize>,

    /// Maximum number of inline comments
    #[arg(long, value_name = "N")]
    max_comments: Option<usize>,

    /// Skip the documentation stage
    #[arg(long)]
    no_docs: bool,

    /// Skip the test generation stage
    #[arg(long)]
    no_tests: bool,

    /// Skip the verification pass (the model re-checks its own findings against the diff)
    #[arg(long)]
    no_verify: bool,

    /// Do not reuse cached model answers for identical prompts (ALTANIX_LLM_CACHE=0 does the same)
    #[arg(long)]
    no_cache: bool,

    /// Review the whole pull request even when an earlier Altanix review exists (default: only files changed since it go to the model)
    #[arg(long)]
    no_incremental: bool,

    /// Run the generated tests inside the checkout (pytest, jest, vitest, mocha, go test, cargo test, rspec, phpunit); failing ones are dropped
    #[arg(long)]
    run_generated_tests: bool,

    /// Review profile: strict (confidence 0.70), balanced (0.80) or relaxed (0.90, at most 10 comments)
    #[arg(long, value_name = "PROFILE", env = "ALTANIX_PROFILE")]
    profile: Option<String>,

    /// Import findings from a SARIF 2.1.0 file produced by another tool (repeatable)
    #[arg(long = "import-sarif", value_name = "FILE")]
    import_sarif: Vec<std::path::PathBuf>,

    /// Write a GitLab Code Quality report (JSON) for merge request widgets
    #[arg(long, value_name = "FILE")]
    code_quality_output: Option<std::path::PathBuf>,

    /// JSON report path
    #[arg(
        short,
        long,
        default_value = ".ai-review-output/review_result.json",
        value_name = "FILE"
    )]
    output: PathBuf,

    /// HTML report path (default: next to the JSON report)
    #[arg(long, value_name = "FILE")]
    html_output: Option<PathBuf>,

    /// Do not write an HTML report
    #[arg(long)]
    no_html: bool,

    /// SARIF 2.1.0 report path (upload it with github/codeql-action/upload-sarif)
    #[arg(long, value_name = "FILE")]
    sarif_output: Option<PathBuf>,

    /// Open the HTML report in the default browser
    #[arg(long)]
    open: bool,

    /// Print the review as JSON on stdout instead of the text summary
    #[arg(long)]
    json: bool,

    #[command(flatten)]
    llm: LlmArgs,
}

/// Empty strings (typically an unset CI input exported as an empty variable) mean "not given".
fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

impl ReviewArgs {
    fn apply(&self, req: &mut ScanRequest, quiet: bool) -> Result<()> {
        req.language = non_empty(self.language.clone());
        req.min_confidence = match non_empty(self.min_confidence.clone()) {
            Some(raw) => Some(raw.parse::<f64>().with_context(|| {
                format!("--min-confidence must be a number between 0.0 and 1.0, got '{raw}'")
            })?),
            None => None,
        };
        req.fail_on = non_empty(self.fail_on.clone()).or_else(|| match self.fail_on_critical {
            Some(true) => Some("critical".to_string()),
            Some(false) => Some("none".to_string()),
            None => None,
        });
        req.request_changes_on = non_empty(self.request_changes_on.clone());
        req.ignore = self.ignore.clone();
        req.baseline = self.baseline.clone();
        req.update_baseline = self.update_baseline;
        req.rules = self.rules.clone();
        req.max_diff_chars = self.max_diff_chars;
        req.max_comments = self.max_comments;
        req.no_docs = self.no_docs;
        req.no_tests = self.no_tests;
        req.no_verify = self.no_verify;
        req.no_cache = self.no_cache;
        req.no_incremental = self.no_incremental;
        req.run_generated_tests = self.run_generated_tests;
        req.profile = self.profile.clone();
        req.import_sarif = self.import_sarif.clone();
        req.output_code_quality = self.code_quality_output.clone();
        req.output_json = self.output.clone();
        req.output_html = if self.no_html {
            None
        } else {
            Some(
                self.html_output
                    .clone()
                    .unwrap_or_else(|| self.output.with_extension("html")),
            )
        };
        req.output_sarif = self.sarif_output.clone();
        req.open = self.open;
        req.quiet = quiet;
        req.format = if self.json {
            OutputFormat::Json
        } else {
            OutputFormat::Text
        };
        req.mock = self.llm.mock;
        req.llm_provider = non_empty(self.llm.llm_provider.clone());
        req.gemini_api_key = non_empty(self.llm.gemini_api_key.clone());
        req.model = non_empty(self.llm.model.clone());
        req.llm_base_url = non_empty(self.llm.llm_base_url.clone());
        req.llm_api_key = non_empty(self.llm.llm_api_key.clone());
        req.prompts_dir = self
            .llm
            .prompts_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty());
        Ok(())
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Review a diff: a branch against its base, uncommitted changes, or a pull request
    Scan {
        /// Base branch or commit (default: auto-detect origin/HEAD, origin/main, origin/master, ...)
        #[arg(short, long, value_name = "REF")]
        base: Option<String>,

        /// Review uncommitted changes in the working tree (git diff HEAD)
        #[arg(long, conflicts_with_all = ["staged", "diff_file"])]
        local: bool,

        /// Review staged changes only (git diff --staged)
        #[arg(long, conflicts_with = "diff_file")]
        staged: bool,

        /// Review a unified diff file instead of asking git
        #[arg(long, value_name = "FILE")]
        diff_file: Option<PathBuf>,

        /// Where the diff comes from: auto (GitHub API when --repo/--pr/token are present), git or github
        #[arg(long, default_value = "auto", value_parser = ["auto", "git", "github"])]
        diff_source: String,

        /// GitHub repository as owner/name (used for publishing and pull request context)
        #[arg(long, env = "GITHUB_REPOSITORY", value_name = "OWNER/NAME")]
        repo: Option<String>,

        /// Pull request number
        #[arg(long, value_name = "N")]
        pr: Option<u64>,

        /// GitHub token (defaults to GITHUB_TOKEN)
        #[arg(
            long,
            env = "GITHUB_TOKEN",
            hide_env_values = true,
            value_name = "TOKEN"
        )]
        github_token: Option<String>,

        /// Publish the review on the pull request (needs --repo, --pr and a token). Implied inside GitHub Actions.
        #[arg(long)]
        publish: bool,

        /// Never publish, even inside GitHub Actions
        #[arg(long, conflicts_with = "publish")]
        no_publish: bool,

        #[command(flatten)]
        review: ReviewArgs,
    },

    /// Review an open GitHub pull request by number (fetches the diff from the API)
    ReviewPr {
        /// Repository owner (user or organisation)
        #[arg(long)]
        owner: String,

        /// Repository name
        #[arg(long)]
        repo: String,

        /// Pull request number
        #[arg(long)]
        pr: u64,

        /// Publish the review on GitHub (default: print only)
        #[arg(long)]
        publish: bool,

        /// GitHub token (or use GitHub App credentials below)
        #[arg(long, env = "GITHUB_TOKEN", hide_env_values = true)]
        github_token: Option<String>,

        /// GitHub App id (with a private key, used when no token is given)
        #[arg(long, env = "GITHUB_APP_ID")]
        github_app_id: Option<u64>,

        /// Path to the GitHub App RSA private key (.pem); GITHUB_APP_PRIVATE_KEY may hold the PEM text instead
        #[arg(long, env = "GITHUB_APP_PRIVATE_KEY_PATH")]
        github_private_key_path: Option<PathBuf>,

        #[command(flatten)]
        review: ReviewArgs,
    },

    /// Handle a `/altanix …` command from a pull request comment (GitHub Actions `issue_comment` event)
    PrCommand {
        /// Event payload (default: $GITHUB_EVENT_PATH)
        #[arg(long, value_name = "FILE")]
        event_file: Option<PathBuf>,

        /// GitHub token (default: $GITHUB_TOKEN)
        #[arg(long, env = "GITHUB_TOKEN", hide_env_values = true)]
        github_token: Option<String>,
    },

    /// Review a GitLab merge request (gitlab.com or self-hosted)
    ReviewMr {
        /// Project id or URL-encoded path (group/repo)
        #[arg(long)]
        project_id: String,

        /// Merge request IID
        #[arg(long)]
        mr: u64,

        /// GitLab base URL (or $CI_SERVER_URL)
        #[arg(
            long = "base-url",
            alias = "gitlab-url",
            env = "GITLAB_API_URL",
            default_value = "https://gitlab.com"
        )]
        gitlab_url: String,

        /// GitLab access token
        #[arg(long, env = "GITLAB_TOKEN", hide_env_values = true)]
        gitlab_token: String,

        /// Post the review as a merge request note (default: true)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        publish: bool,

        #[command(flatten)]
        review: ReviewArgs,
    },

    /// Write a starter .altanix.yml (and optionally a GitHub workflow) into the current repository
    Init {
        /// Also write .github/workflows/altanix.yml
        #[arg(long)]
        workflow: bool,

        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },

    /// Check a lock file against the OSV.dev vulnerability database
    VulnCheck {
        /// Lock file (Cargo.lock, package-lock.json) or a diff touching one
        #[arg(short, long, default_value = "Cargo.lock")]
        file: PathBuf,

        /// Package ecosystem: crates.io, npm, PyPI, Go
        #[arg(short, long, default_value = "crates.io")]
        ecosystem: String,
    },

    /// Print the diff decorated with exact target line numbers (what the model sees)
    FormatDiff {
        /// Base branch or commit (default: auto-detect)
        #[arg(short, long)]
        base: Option<String>,
    },

    /// Continuous post-merge audit of every lock file in the repository (OSV.dev, CISA KEV)
    SentinelScan {
        #[arg(long, default_value = ".")]
        repo_dir: PathBuf,

        #[arg(long, default_value = ".ai-review-output/sentinel_report.json")]
        output_file: PathBuf,

        /// Exit with code 1 when a CRITICAL vulnerability is found
        #[arg(long, default_value_t = false)]
        fail_on_critical: bool,
    },

    /// Deterministic taint analysis of the added lines (sources -> sinks)
    TaintCheck {
        /// Base branch or commit (default: auto-detect)
        #[arg(short, long)]
        base: Option<String>,
    },

    /// Deterministic concurrency hazard detection (locks across .await, lock order, double locking)
    DeadlockCheck {
        /// Base branch or commit (default: auto-detect)
        #[arg(short, long)]
        base: Option<String>,
    },

    /// Compare public Rust APIs with the base and flag breaking changes
    SemverCheck {
        /// Base branch or commit (default: auto-detect)
        #[arg(short, long)]
        base: Option<String>,
    },

    /// Estimate test strength by injecting logical mutations
    MutationCheck {
        /// Implementation file
        #[arg(short, long)]
        target_file: PathBuf,

        /// Test file (defaults to the implementation file)
        #[arg(long)]
        test_file: Option<PathBuf>,
    },

    /// Detect AI-generated code smells: slopsquatted packages, vacuous tests, swallowed errors, secrets
    AiGuard {
        /// Unified diff file
        #[arg(long)]
        diff_file: Option<PathBuf>,

        /// Base branch or commit (default: uncommitted changes)
        #[arg(long)]
        base: Option<String>,

        /// Verify that newly added packages exist on crates.io / npm / PyPI
        #[arg(long, default_value_t = false)]
        check_registries: bool,
    },

    /// Whole-repository architecture, security and concurrency audit with an HTML report
    AuditRepo {
        /// Local repository directory
        #[arg(short, long, default_value = ".")]
        path: PathBuf,

        /// Remote GitHub repository (owner/name) to audit instead of a local directory
        #[arg(long)]
        repo: Option<String>,

        #[arg(long, default_value = ".ai-review-output/repo_audit_report.html")]
        html_output: PathBuf,

        #[arg(
            short,
            long,
            default_value = ".ai-review-output/repo_audit_result.json"
        )]
        output: PathBuf,

        /// Open the HTML report in the default browser
        #[arg(long)]
        open: bool,
    },

    /// Generate an EU CRA / NIS2 / DORA oriented compliance evidence report
    ComplianceReport {
        #[arg(long, default_value = ".")]
        path: PathBuf,

        #[arg(long, default_value = "altanix-compliance.json")]
        output: PathBuf,

        #[arg(long, default_value = "altanix-compliance.html")]
        html_output: PathBuf,
    },

    /// Run the Model Context Protocol server over stdio (Claude Code, Cursor, Windsurf, ...)
    Mcp,

    /// Run the self-hosted GitHub App webhook server (requires the `server` feature)
    #[cfg(feature = "server")]
    Serve {
        #[arg(short, long, default_value = "3000")]
        port: u16,

        #[arg(long, default_value = "0.0.0.0")]
        host: String,

        /// GitHub App webhook secret (HMAC SHA-256)
        #[arg(long, env = "GITHUB_WEBHOOK_SECRET", hide_env_values = true)]
        webhook_secret: Option<String>,

        /// Debounce window for rapid consecutive pushes
        #[arg(long, default_value = "15")]
        debounce_secs: u64,

        /// Platform-wide Gemini key (tenants may bring their own)
        #[arg(long, env = "GEMINI_API_KEY", hide_env_values = true)]
        gemini_api_key: Option<String>,

        #[arg(long, env = "GITHUB_APP_ID")]
        github_app_id: Option<String>,

        #[arg(long, env = "GITHUB_APP_PRIVATE_KEY_PATH")]
        github_private_key_path: Option<PathBuf>,

        /// Default language for new installations
        #[arg(long, default_value = "en")]
        default_language: String,
    },

    /// Statistics of the recorded training samples (server feature)
    #[cfg(feature = "server")]
    DatasetStats,

    /// Export recorded training samples as ShareGPT or DPO JSONL (server feature)
    #[cfg(feature = "server")]
    ExportDataset {
        #[arg(short, long, default_value = "data/dataset_export.jsonl")]
        output: PathBuf,

        /// sharegpt or dpo
        #[arg(long, default_value = "sharegpt")]
        format: String,

        /// triage, deep_review, security_audit, ai_tester or docs
        #[arg(long)]
        stage: Option<String>,
    },

    /// Back up the training sample store (server feature)
    #[cfg(feature = "server")]
    DumpFlywheel {
        #[arg(short, long, default_value = "data/backups")]
        output_dir: PathBuf,
    },

    /// Show visit statistics of the self-hosted landing page (server feature)
    #[cfg(feature = "server")]
    Visits {
        #[arg(long, default_value = "data/visits.json")]
        data_file: PathBuf,
    },
}

fn init_logging(verbose: u8, quiet: bool) {
    let level = if quiet {
        "error"
    } else {
        match verbose {
            0 => "info",
            1 => "debug",
            _ => "trace",
        }
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("warn,altanix={level}")));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_target(false)
        .without_time()
        .compact()
        .init();
}

async fn git_diff_against(base: Option<&str>, context: &str) -> Result<String> {
    let cwd = std::env::current_dir()?;
    let Some(base_ref) = scan::resolve_base_ref(&cwd, base).await else {
        let out = Command::new("git")
            .args(["diff", context, "HEAD"])
            .output()
            .await?;
        return Ok(String::from_utf8_lossy(&out.stdout).to_string());
    };
    let out = Command::new("git")
        .args(["diff", context, &format!("{base_ref}...HEAD")])
        .output()
        .await?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let out = Command::new("git")
            .args(["diff", context, &base_ref, "HEAD"])
            .output()
            .await?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
}

async fn resolve_github_token(
    token: Option<String>,
    app_id: Option<u64>,
    key_path: Option<PathBuf>,
    owner: &str,
) -> Result<Option<String>> {
    if let Some(t) = token.filter(|t| !t.trim().is_empty()) {
        return Ok(Some(t));
    }
    let Some(app_id) = app_id else {
        return Ok(None);
    };
    let pem = match (key_path, std::env::var("GITHUB_APP_PRIVATE_KEY").ok()) {
        (Some(path), _) => tokio::fs::read_to_string(&path)
            .await
            .with_context(|| format!("cannot read GitHub App private key {}", path.display()))?,
        (None, Some(inline)) if !inline.trim().is_empty() => inline.replace("\\n", "\n"),
        _ => bail!(
            "GITHUB_APP_ID is set but neither GITHUB_APP_PRIVATE_KEY_PATH nor GITHUB_APP_PRIVATE_KEY is"
        ),
    };
    let auth = github_auth::GitHubAppAuth::new(app_id, &pem)?;
    let Some(installation_id) = auth.find_installation_id_for_owner(owner).await? else {
        bail!("the GitHub App (id {app_id}) is not installed for '{owner}'");
    };
    let installation_token = auth.get_installation_token(installation_id).await?;
    info!(owner, "obtained a GitHub App installation token");
    Ok(Some(installation_token))
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    init_logging(cli.verbose, cli.quiet);
    let cwd = std::env::current_dir().context("cannot determine the current directory")?;

    match cli.command {
        Commands::Scan {
            base,
            local,
            staged,
            diff_file,
            diff_source,
            repo,
            pr,
            github_token,
            publish,
            no_publish,
            review,
        } => {
            let mut req = ScanRequest::new(cwd);
            review.apply(&mut req, cli.quiet)?;
            req.base = base;
            req.source = if let Some(path) = diff_file {
                DiffSource::File(path)
            } else if local {
                DiffSource::WorkingTree
            } else if staged {
                DiffSource::Staged
            } else {
                match diff_source.as_str() {
                    "git" => DiffSource::Git,
                    "github" => DiffSource::GitHub,
                    _ => DiffSource::Auto,
                }
            };
            let pr = pr.or_else(|| {
                std::env::var("GITHUB_REF").ok().and_then(|r| {
                    r.strip_prefix("refs/pull/")
                        .and_then(|rest| rest.split('/').next())
                        .and_then(|n| n.parse().ok())
                })
            });
            req.repo = non_empty(repo);
            req.pr = pr;
            req.github_token = non_empty(github_token);
            req.publish = publish
                || (!no_publish
                    && req.repo.is_some()
                    && req.pr.is_some()
                    && ci_output::in_github_actions());
            let outcome = Box::pin(scan::run_scan(req)).await?;
            Ok(ExitCode::from(outcome.exit_code() as u8))
        }

        Commands::ReviewPr {
            owner,
            repo,
            pr,
            publish,
            github_token,
            github_app_id,
            github_private_key_path,
            review,
        } => {
            let token =
                resolve_github_token(github_token, github_app_id, github_private_key_path, &owner)
                    .await?;
            if token.is_none() {
                bail!(
                    "a GitHub token is required to fetch the pull request diff (set GITHUB_TOKEN or GitHub App credentials)"
                );
            }
            let mut req = ScanRequest::new(cwd);
            review.apply(&mut req, cli.quiet)?;
            req.source = DiffSource::GitHub;
            req.repo = Some(format!("{owner}/{repo}"));
            req.pr = Some(pr);
            req.github_token = token;
            req.publish = publish;
            req.title = Some(format!("{owner}/{repo}#{pr}"));
            let outcome = Box::pin(scan::run_scan(req)).await?;
            Ok(ExitCode::from(outcome.exit_code() as u8))
        }

        Commands::PrCommand {
            event_file,
            github_token,
        } => {
            let code = Box::pin(pr_command::run(cwd, event_file, github_token, cli.quiet)).await?;
            Ok(ExitCode::from(code as u8))
        }

        Commands::ReviewMr {
            project_id,
            mr,
            gitlab_url,
            gitlab_token,
            publish,
            review,
        } => {
            let gl = gitlab::GitLabClient::new(gitlab_url, gitlab_token);
            let raw_diff = gl.fetch_mr_diff(&project_id, mr).await?;
            let mut req = ScanRequest::new(cwd);
            review.apply(&mut req, cli.quiet)?;
            req.source = DiffSource::Inline(raw_diff);
            req.title = Some(format!("{project_id}!{mr}"));
            let outcome = Box::pin(scan::run_scan(req)).await?;
            if publish {
                let language = outcome
                    .review
                    .pr_summary
                    .engines
                    .first()
                    .map(|_| ())
                    .map(|_| review.language.clone().unwrap_or_else(|| "en".into()))
                    .unwrap_or_else(|| "en".into());
                let note = summary::render_review_markdown(
                    &outcome.review,
                    &summary::SummaryOptions {
                        language: &language,
                        revision: 1,
                        bot_mention: None,
                        footer: true,
                        include_tests: false,
                        head_sha: None,
                        resolved_since_last: Vec::new(),
                    },
                );
                gl.post_mr_note(&project_id, mr, &note).await?;
                println!("✅ Posted the review as a note on merge request !{mr}");
            }
            Ok(ExitCode::from(outcome.exit_code() as u8))
        }

        Commands::Init { workflow, force } => {
            let mut written = Vec::new();
            let config_path = cwd.join(".altanix.yml");
            if config_path.exists() && !force {
                println!(
                    "ℹ️  {} already exists (use --force to overwrite)",
                    config_path.display()
                );
            } else {
                std::fs::write(&config_path, config::EXAMPLE_CONFIG)?;
                written.push(config_path.display().to_string());
            }
            if workflow {
                let wf_path = cwd.join(".github").join("workflows").join("altanix.yml");
                if wf_path.exists() && !force {
                    println!(
                        "ℹ️  {} already exists (use --force to overwrite)",
                        wf_path.display()
                    );
                } else {
                    std::fs::create_dir_all(wf_path.parent().unwrap())?;
                    std::fs::write(&wf_path, config::EXAMPLE_WORKFLOW)?;
                    written.push(wf_path.display().to_string());
                }
            }
            for path in &written {
                println!("✅ wrote {path}");
            }
            println!(
                "\nNext steps:\n  altanix scan --local            # review uncommitted changes (static analyzers only without a key)\n  export GEMINI_API_KEY=...       # or LLM_BASE_URL=http://localhost:11434/v1 for a local model\n  altanix scan --base origin/main # review the current branch"
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::VulnCheck { file, ecosystem } => {
            info!(file = %file.display(), ecosystem, "querying OSV.dev");
            let content = tokio::fs::read_to_string(&file)
                .await
                .with_context(|| format!("cannot read {}", file.display()))?;
            let client = vuln_client::LiveVulnClient::new();
            let deps: Vec<(String, String, Option<String>)> =
                if file.to_string_lossy().ends_with("Cargo.lock") {
                    DiffParser::parse_cargo_lock_content(&content)
                        .into_iter()
                        .map(|(n, v)| ("crates.io".to_string(), n, Some(v)))
                        .collect()
                } else if file.to_string_lossy().ends_with("package-lock.json") {
                    DiffParser::parse_package_lock_content(&content)
                        .into_iter()
                        .map(|(n, v)| ("npm".to_string(), n, Some(v)))
                        .collect()
                } else {
                    DiffParser::extract_modified_dependencies(&content)
                        .into_iter()
                        .map(|(eco, n, v)| {
                            (
                                if eco.is_empty() {
                                    ecosystem.clone()
                                } else {
                                    eco
                                },
                                n,
                                v,
                            )
                        })
                        .collect()
                };
            println!("Checking {} package(s) against OSV.dev...", deps.len());
            let findings = client.scan_dependencies(&deps).await;
            if findings.is_empty() {
                println!("✅ No known vulnerabilities in the checked packages.");
                Ok(ExitCode::SUCCESS)
            } else {
                println!("⚠️  {} vulnerable package(s):", findings.len());
                for (pkg, vulns) in &findings {
                    println!("\n📦 {pkg}");
                    for v in vulns {
                        println!("   - {} {:?}", v.id, v.aliases);
                        if let Some(s) = &v.summary {
                            println!("     {s}");
                        }
                    }
                }
                Ok(ExitCode::from(1))
            }
        }

        Commands::FormatDiff { base } => {
            let diff_text = git_diff_against(base.as_deref(), "-U10").await?;
            let files = DiffParser::parse(&diff_text);
            print!("{}", DiffParser::format_decorated_diff(&files));
            Ok(ExitCode::SUCCESS)
        }

        Commands::SentinelScan {
            repo_dir,
            output_file,
            fail_on_critical,
        } => {
            let sentinel = cve_sentinel::CveSentinel::new();
            let report = sentinel.scan_repository(&repo_dir).await?;
            println!("{}", report.markdown_summary);
            if let Some(parent) = output_file.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            tokio::fs::write(&output_file, serde_json::to_string_pretty(&report)?).await?;
            info!(path = %output_file.display(), "sentinel report written");
            if fail_on_critical && report.critical_count > 0 {
                eprintln!(
                    "🚨 {} CRITICAL vulnerability(ies) found; exiting with code 1",
                    report.critical_count
                );
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::TaintCheck { base } => {
            let raw_diff = git_diff_against(base.as_deref(), "-U10").await?;
            let files = DiffParser::parse(&raw_diff);
            let vulns = taint_analysis::TaintAnalyzer::analyze_diff(&files);
            println!("\n☣️  Altanix taint analysis");
            println!("{}", "─".repeat(72));
            if vulns.is_empty() {
                println!("✅ No unsanitized flows from untrusted sources to dangerous sinks.");
            } else {
                println!("🚨 {} unsanitized data flow(s):", vulns.len());
                for v in &vulns {
                    println!(
                        "\n• {}:{}  [{}] {}",
                        v.file_path, v.line_number, v.severity, v.cwe_id
                    );
                    println!("  source:   `{}` ({:?})", v.source_variable, v.source_kind);
                    println!("  sink:     {:?}  `{}`", v.sink_kind, v.sink_expression);
                    println!("  trace:    {}", v.propagation_trace.join(" -> "));
                    println!("  fix:      {}", v.suggested_sanitizer);
                }
            }
            Ok(ExitCode::from(u8::from(!vulns.is_empty())))
        }

        Commands::DeadlockCheck { base } => {
            let raw_diff = git_diff_against(base.as_deref(), "-U10").await?;
            let files = DiffParser::parse(&raw_diff);
            let hazards = deadlock_detector::DeadlockDetector::analyze_diff(&files);
            println!("\n🔒 Altanix concurrency radar");
            println!("{}", "─".repeat(72));
            if hazards.is_empty() {
                println!(
                    "✅ No lock-order inversions, double locking or guards held across .await."
                );
            } else {
                println!("🚨 {} concurrency hazard(s):", hazards.len());
                for h in &hazards {
                    println!(
                        "\n• {}:{}  [{}] {:?}",
                        h.file_path, h.line_number, h.severity, h.hazard_kind
                    );
                    println!("  locks: {:?}", h.locks_involved);
                    println!("  {}", h.description);
                    println!("  fix: {}", h.remediation);
                }
            }
            Ok(ExitCode::from(u8::from(!hazards.is_empty())))
        }

        Commands::SemverCheck { base } => {
            let base_ref = scan::resolve_base_ref(&cwd, base.as_deref())
                .await
                .ok_or_else(|| anyhow::anyhow!("no base reference found; pass --base"))?;
            let changed = Command::new("git")
                .args(["diff", "--name-only", &format!("{base_ref}...HEAD")])
                .output()
                .await?;
            let files_str = String::from_utf8_lossy(&changed.stdout).to_string();
            let mut total_breaking = 0;
            println!("\n🏷️  Altanix SemVer guard (base: {base_ref})");
            println!("{}", "─".repeat(72));
            for file_path in files_str.lines().filter(|f| f.ends_with(".rs")) {
                let base_content = Command::new("git")
                    .args(["show", &format!("{base_ref}:{file_path}")])
                    .output()
                    .await
                    .map(|out| String::from_utf8_lossy(&out.stdout).to_string())
                    .unwrap_or_default();
                let current_content = tokio::fs::read_to_string(file_path)
                    .await
                    .unwrap_or_default();
                let report =
                    semver_guard::SemVerGuard::compare_apis(&base_content, &current_content);
                if report.breaking_changes_count > 0 || report.additions_count > 0 {
                    println!(
                        "\n📁 {file_path}: recommended bump {:?}",
                        report.recommended_bump
                    );
                    for f in &report.findings {
                        println!(
                            "   • [{:?}] {}: {}",
                            f.change_kind, f.symbol_name, f.description
                        );
                    }
                    total_breaking += report.breaking_changes_count;
                }
            }
            if total_breaking == 0 {
                println!("\n✅ All public API changes are backward compatible.");
                Ok(ExitCode::SUCCESS)
            } else {
                println!(
                    "\n🚨 {total_breaking} breaking change(s) detected; a MAJOR version bump is required."
                );
                Ok(ExitCode::from(1))
            }
        }

        Commands::MutationCheck {
            target_file,
            test_file,
        } => {
            let target_code = tokio::fs::read_to_string(&target_file).await?;
            let test_code = match test_file {
                Some(tf) => tokio::fs::read_to_string(tf).await?,
                None => target_code.clone(),
            };
            let report =
                mutation_engine::MutationEngine::evaluate_test_quality(&test_code, &target_code);
            println!("\n🧪 Altanix mutation testing");
            println!("{}", "─".repeat(72));
            println!("mutants generated: {}", report.total_mutants_generated);
            println!("killed:            {}", report.killed_mutants);
            println!("survived:          {}", report.surviving_mutants);
            println!("mutation score:    {:.1}%", report.mutation_score * 100.0);
            println!("verdict:           {}", report.verdict);
            if !report.mutants.is_empty() {
                println!("\nsample mutations:");
                for m in report.mutants.iter().take(5) {
                    println!(
                        "   • L{}: {} -> {}",
                        m.line_number,
                        m.original_line.trim(),
                        m.mutated_line.trim()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::AiGuard {
            diff_file,
            base,
            check_registries,
        } => {
            let raw_diff = match diff_file {
                Some(path) => tokio::fs::read_to_string(path).await?,
                None => match base {
                    Some(b) => git_diff_against(Some(&b), "-U5").await?,
                    None => {
                        let out = Command::new("git")
                            .args(["diff", "-U5", "HEAD"])
                            .output()
                            .await?;
                        String::from_utf8_lossy(&out.stdout).to_string()
                    }
                },
            };
            let parsed = DiffParser::parse(&raw_diff);
            let report = if check_registries {
                let client = reqwest::Client::new();
                ai_guard::AiCodeGuard::analyze_diff_with_registry_check(&parsed, &client).await
            } else {
                ai_guard::AiCodeGuard::analyze_diff(&parsed)
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(ExitCode::from(u8::from(!report.findings.is_empty())))
        }

        Commands::AuditRepo {
            path,
            repo,
            html_output,
            output,
            open,
        } => {
            let github_token = std::env::var("GITHUB_TOKEN").ok();
            let (repo_name, commit_sha, files) = if let Some(remote_repo) = &repo {
                info!(
                    repo = remote_repo,
                    "fetching repository snapshot from GitHub"
                );
                repo_auditor::RepoTreeWalker::fetch_github_repo_snapshot(
                    remote_repo,
                    github_token.as_deref(),
                    120,
                )
                .await
                .map_err(|e| anyhow::anyhow!(e))?
            } else {
                let entries = repo_auditor::RepoTreeWalker::walk_local_directory(&path, 250)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let dir_name = path
                    .canonicalize()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                    .unwrap_or_else(|| "local/repository".to_string());
                (dir_name, "HEAD".to_string(), entries)
            };
            let storage = paths::repo_graphs_dir();
            let audit_report = repo_auditor::RepoAuditor::audit_repository(
                &repo_name,
                &commit_sha,
                &files,
                &storage.to_string_lossy(),
            );
            for p in [&output, &html_output] {
                if let Some(parent) = p.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
            }
            tokio::fs::write(&output, serde_json::to_string_pretty(&audit_report)?).await?;
            tokio::fs::write(
                &html_output,
                repo_auditor::RepoAuditor::render_html_report(&audit_report),
            )
            .await?;
            println!("\n🏛️  Repository audit: {}", audit_report.repo_name);
            println!(
                "   files scanned:   {} ({} lines)",
                audit_report.total_files_scanned, audit_report.total_lines_scanned
            );
            println!(
                "   architecture:    {}",
                audit_report.detected_architecture_style
            );
            println!(
                "   graph:           {} nodes / {} edges",
                audit_report.total_nodes, audit_report.total_edges
            );
            println!(
                "   health score:    {}/100 (architecture {}, concurrency {}, security {}, database {})",
                audit_report.overall_health_score,
                audit_report.architecture_score,
                audit_report.concurrency_score,
                audit_report.security_score,
                audit_report.database_score
            );
            println!(
                "   findings:        {} (verified fixes: {})",
                audit_report.findings.len(),
                audit_report.verified_fixes.len()
            );
            println!(
                "   JSON: {}\n   HTML: {}",
                output.display(),
                html_output.display()
            );
            if open {
                #[cfg(target_os = "macos")]
                let _ = std::process::Command::new("open").arg(&html_output).spawn();
                #[cfg(target_os = "linux")]
                let _ = std::process::Command::new("xdg-open")
                    .arg(&html_output)
                    .spawn();
                #[cfg(target_os = "windows")]
                let _ = std::process::Command::new("cmd")
                    .args(["/C", "start", "", &html_output.to_string_lossy()])
                    .spawn();
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::ComplianceReport {
            path,
            output,
            html_output,
        } => {
            let entries = repo_auditor::RepoTreeWalker::walk_local_directory(&path, 250)
                .map_err(|e| anyhow::anyhow!(e))?;
            let dir_name = path
                .canonicalize()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                .unwrap_or_else(|| "local/repository".to_string());
            let mut combined_diff = String::new();
            for entry in entries.iter().take(40) {
                combined_diff.push_str(&format!(
                    "--- a/{0}\n+++ b/{0}\n@@ -0,0 +1,1 @@\n",
                    entry.path
                ));
                for line in entry.content.lines().take(200) {
                    combined_diff.push('+');
                    combined_diff.push_str(line);
                    combined_diff.push('\n');
                }
            }
            let parsed = DiffParser::parse(&combined_diff);
            let taints = taint_analysis::TaintAnalyzer::analyze_diff(&parsed).len();
            let deadlocks = deadlock_detector::DeadlockDetector::analyze_diff(&parsed).len();
            let guard = ai_guard::AiCodeGuard::analyze_diff(&parsed);
            let secrets = guard
                .findings
                .iter()
                .filter(|f| f.kind == ai_guard::AiGuardKind::HardcodedSecret)
                .count();
            let comp = compliance::evaluate_compliance(&compliance::ComplianceSummaryInput {
                target: &dir_name,
                taint_count: taints,
                deadlock_count: deadlocks,
                slopsquatting_count: guard.slopsquatting_alerts,
                vacuous_test_count: guard.vacuous_tests,
                secret_count: secrets,
                hot_path_count: 0,
                cve_count: 0,
                breaking_semver_count: 0,
            });
            tokio::fs::write(&output, serde_json::to_string_pretty(&comp)?).await?;
            tokio::fs::write(&html_output, compliance::render_compliance_html(&comp)).await?;
            println!(
                "🇪🇺 EU CRA / NIS2 / DORA grade: {} (risk score {}/100) -> {} and {}",
                comp.grade,
                comp.risk_score,
                output.display(),
                html_output.display()
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Mcp => {
            mcp_server::run_stdio_server().await?;
            Ok(ExitCode::SUCCESS)
        }

        #[cfg(feature = "server")]
        Commands::Serve {
            port,
            host,
            webhook_secret,
            debounce_secs,
            gemini_api_key,
            github_app_id,
            github_private_key_path,
            default_language,
        } => {
            use std::sync::Arc;
            info!(default_language, "starting the self-hosted Altanix server");
            let data_dir = paths::data_dir();
            let parsed_app_id = github_app_id.and_then(|s| s.trim().parse::<u64>().ok());
            let valid_key_path =
                github_private_key_path.filter(|p| !p.as_os_str().is_empty() && p.exists());
            let github_auth = match (parsed_app_id, valid_key_path) {
                (Some(app_id), Some(key_path)) => {
                    match tokio::fs::read_to_string(&key_path).await {
                        Ok(pem) => match github_auth::GitHubAppAuth::new(app_id, &pem) {
                            Ok(auth) => {
                                info!(app_id, "GitHub App authentication initialised");
                                Some(Arc::new(auth))
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "GitHub App authentication unavailable; running without it");
                                None
                            }
                        },
                        Err(e) => {
                            tracing::warn!(error = %e, path = %key_path.display(), "cannot read the GitHub App private key");
                            None
                        }
                    }
                }
                _ => {
                    info!("running without GitHub App credentials (webhooks cannot be answered)");
                    None
                }
            };

            let tenant_store = tenant::TenantStore::new(gemini_api_key.clone());
            let queue_manager = queue::QueueManager::new(debounce_secs);
            let data_flywheel = Arc::new(data_flywheel::DataFlywheel::new(Some(
                data_dir.join("flywheel"),
            )));
            let repo_memory = Arc::new(repo_memory::RepoMemoryStore::new(Some(
                data_dir.join("repo_memory.json"),
            )));
            let visit_tracker = Arc::new(visit_tracker::VisitTracker::new(Some(
                data_dir.join("visits.json"),
            )));
            let mut orchestrator_inner =
                orchestrator::ReviewOrchestrator::new(None, gemini_api_key, false);
            if std::env::var("ALTANIX_RECORD_TRAINING_DATA")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            {
                orchestrator_inner.set_data_flywheel(data_flywheel.clone());
            }
            orchestrator_inner.set_repo_memory(repo_memory.clone());
            let orchestrator = Arc::new(orchestrator_inner);
            let repo_cache =
                repo_context::RepoContextCache::new(std::time::Duration::from_secs(3600));
            let stripe_webhook_secret = std::env::var("STRIPE_WEBHOOK_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty());

            let state = server::AppState {
                tenant_store,
                queue_manager,
                webhook_secret,
                orchestrator,
                github_auth,
                repo_cache,
                data_flywheel,
                repo_memory,
                visit_tracker,
                stripe_webhook_secret,
            };
            let app = server::build_app(state);
            let addr: std::net::SocketAddr = format!("{host}:{port}").parse()?;
            info!(%addr, "listening");
            info!("webhook endpoint: http://{addr}/api/webhooks/github");
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
            Ok(ExitCode::SUCCESS)
        }

        #[cfg(feature = "server")]
        Commands::DatasetStats => {
            let flywheel =
                data_flywheel::DataFlywheel::new(Some(paths::data_dir().join("flywheel")));
            flywheel.recompute_stats().await;
            let stats = flywheel.get_stats().await;
            println!("🧠 Training sample store");
            println!("  total samples:    {}", stats.total_samples);
            println!("  triage:           {}", stats.triage_samples);
            println!("  deep review:      {}", stats.deep_review_samples);
            println!("  security audit:   {}", stats.security_audit_samples);
            println!("  test generator:   {}", stats.ai_tester_samples);
            println!("  merged PR signals:{}", stats.merged_prs_confirmed);
            println!("  languages:        {:?}", stats.languages);
            println!("  on disk:          {} bytes", stats.storage_bytes);
            Ok(ExitCode::SUCCESS)
        }

        #[cfg(feature = "server")]
        Commands::Visits { data_file } => {
            let tracker = visit_tracker::VisitTracker::new(Some(data_file));
            let stats = tracker.get_stats().await;
            println!(
                "👁️  Visits: {} total, {} unique",
                stats.total_visits, stats.unique_visitors
            );
            let mut paths: Vec<(&String, &u64)> = stats.by_path.iter().collect();
            paths.sort_by(|a, b| b.1.cmp(a.1));
            for (path, count) in paths {
                println!("  {path:20} {count}");
            }
            Ok(ExitCode::SUCCESS)
        }

        #[cfg(feature = "server")]
        Commands::DumpFlywheel { output_dir } => {
            let flywheel =
                data_flywheel::DataFlywheel::new(Some(paths::data_dir().join("flywheel")));
            let archive_path = flywheel.create_backup_archive(&output_dir).await?;
            println!("✅ backup written to {}", archive_path.display());
            Ok(ExitCode::SUCCESS)
        }

        #[cfg(feature = "server")]
        Commands::ExportDataset {
            output,
            format,
            stage,
        } => {
            use tokio::io::AsyncWriteExt;
            let flywheel =
                data_flywheel::DataFlywheel::new(Some(paths::data_dir().join("flywheel")));
            flywheel.recompute_stats().await;
            let filter_stage = stage
                .as_deref()
                .and_then(|s| match s.to_lowercase().as_str() {
                    "triage" => Some(data_flywheel::TrainingStage::Triage),
                    "deep_review" | "review" => Some(data_flywheel::TrainingStage::DeepReview),
                    "security" | "security_audit" => {
                        Some(data_flywheel::TrainingStage::SecurityAudit)
                    }
                    "tester" | "ai_tester" => Some(data_flywheel::TrainingStage::AiTester),
                    "docs" => Some(data_flywheel::TrainingStage::DocsGenerator),
                    _ => None,
                });
            if let Some(parent) = output.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut out_file = tokio::fs::File::create(&output).await?;
            let count = if format.eq_ignore_ascii_case("dpo") {
                let samples = flywheel.export_dpo(filter_stage).await?;
                for s in &samples {
                    out_file
                        .write_all(format!("{}\n", serde_json::to_string(s)?).as_bytes())
                        .await?;
                }
                samples.len()
            } else {
                let samples = flywheel.export_sharegpt(filter_stage).await?;
                for s in &samples {
                    out_file
                        .write_all(format!("{}\n", serde_json::to_string(s)?).as_bytes())
                        .await?;
                }
                samples.len()
            };
            println!("✅ exported {count} sample(s) to {}", output.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    // A review builds large futures. Running them on a dedicated thread with a
    // generous stack keeps debug builds safe on platforms whose main thread has
    // a small stack (1 MiB on Windows); the reservation is virtual memory only.
    let worker = std::thread::Builder::new()
        .name("altanix-main".to_string())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 * 1024 * 1024)
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("error: cannot start the async runtime: {e}");
                    return ExitCode::from(2);
                }
            };
            runtime.block_on(async {
                match run().await {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("error: {e:#}");
                        ExitCode::from(2)
                    }
                }
            })
        });
    match worker.and_then(|handle| {
        handle
            .join()
            .map_err(|_| std::io::Error::other("main worker thread panicked"))
    }) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
