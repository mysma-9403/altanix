//! The `scan` command: resolve the diff, merge configuration, run the
//! pipeline, write reports, publish to GitHub and decide the exit code.
//! `review-pr` and the GitHub Action are thin wrappers around this module.

use crate::config::{self, FileConfig};
use crate::github::{GitHubClient, PublishOptions, PublishReport};
use crate::models::{PrSummary, PullRequestReviewOutput, Severity};
use crate::orchestrator::{
    DEFAULT_GEMINI_MODEL, DEFAULT_LOCAL_MODEL, LlmProvider, LlmSettings, PipelineOptions,
    ReviewOrchestrator, StageToggles,
};
use crate::review_filters::DEFAULT_MAX_DIFF_CHARS;
use anyhow::{Context, Result, anyhow, bail};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;
use tracing::{info, warn};

/// Where the diff comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffSource {
    /// GitHub API when `--repo`/`--pr`/token are available, otherwise git.
    Auto,
    /// `git diff <base>...HEAD` with automatic base detection.
    Git,
    /// The pull request diff from the GitHub API (what reviewers see).
    GitHub,
    /// Uncommitted changes (`git diff HEAD`).
    WorkingTree,
    /// Staged changes (`git diff --staged`).
    Staged,
    /// A unified diff file.
    File(PathBuf),
    /// A unified diff already in memory (GitLab merge requests, tests).
    Inline(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
}

/// Everything the scan needs; `None` means "not given on the command line".
#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub cwd: PathBuf,
    pub source: DiffSource,
    pub base: Option<String>,
    pub repo: Option<String>,
    pub pr: Option<u64>,
    pub github_token: Option<String>,
    pub publish: bool,
    pub language: Option<String>,
    pub min_confidence: Option<f64>,
    pub fail_on: Option<String>,
    pub request_changes_on: Option<String>,
    pub output_json: PathBuf,
    pub output_html: Option<PathBuf>,
    pub output_sarif: Option<PathBuf>,
    pub open: bool,
    pub mock: bool,
    pub llm_provider: Option<String>,
    pub gemini_api_key: Option<String>,
    pub model: Option<String>,
    pub llm_base_url: Option<String>,
    pub llm_api_key: Option<String>,
    pub prompts_dir: Option<PathBuf>,
    pub ignore: Vec<String>,
    pub rules: Vec<String>,
    pub baseline: Option<PathBuf>,
    pub update_baseline: bool,
    pub max_diff_chars: Option<usize>,
    pub max_comments: Option<usize>,
    pub no_docs: bool,
    pub no_tests: bool,
    pub no_verify: bool,
    pub no_cache: bool,
    pub no_incremental: bool,
    pub run_generated_tests: bool,
    pub profile: Option<String>,
    pub import_sarif: Vec<PathBuf>,
    pub output_code_quality: Option<PathBuf>,
    /// Run only the triage stage (used by `/altanix describe`).
    pub triage_only: bool,
    pub quiet: bool,
    pub format: OutputFormat,
    pub title: Option<String>,
}

impl ScanRequest {
    pub fn new(cwd: PathBuf) -> Self {
        Self {
            cwd,
            source: DiffSource::Auto,
            base: None,
            repo: None,
            pr: None,
            github_token: None,
            publish: false,
            language: None,
            min_confidence: None,
            fail_on: None,
            request_changes_on: None,
            output_json: PathBuf::from(".ai-review-output/review_result.json"),
            output_html: None,
            output_sarif: None,
            open: false,
            mock: false,
            llm_provider: None,
            gemini_api_key: None,
            model: None,
            llm_base_url: None,
            llm_api_key: None,
            prompts_dir: None,
            ignore: Vec::new(),
            rules: Vec::new(),
            baseline: None,
            update_baseline: false,
            max_diff_chars: None,
            max_comments: None,
            no_docs: false,
            no_tests: false,
            no_verify: false,
            no_cache: false,
            no_incremental: false,
            run_generated_tests: false,
            profile: None,
            import_sarif: Vec::new(),
            output_code_quality: None,
            triage_only: false,
            quiet: false,
            format: OutputFormat::Text,
            title: None,
        }
    }
}

/// Result of a scan.
#[derive(Debug)]
#[allow(dead_code)]
pub struct ScanOutcome {
    pub review: PullRequestReviewOutput,
    pub fail_threshold: Option<Severity>,
    pub failing_findings: usize,
    pub published: Option<PublishReport>,
    pub json_path: PathBuf,
    pub html_path: Option<PathBuf>,
    pub sarif_path: Option<PathBuf>,
    pub diff_description: String,
    pub config_path: Option<PathBuf>,
}

impl ScanOutcome {
    /// 0 = clean or below threshold, 1 = findings at or above `fail_on`.
    pub fn exit_code(&self) -> i32 {
        if self.failing_findings > 0 { 1 } else { 0 }
    }
}

/// Effective settings after merging CLI, environment, config file and defaults.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub language: String,
    pub min_confidence: f64,
    pub fail_on: Option<Severity>,
    pub request_changes_on: Option<Severity>,
    pub ignore: Vec<String>,
    pub rules: Vec<String>,
    pub guidelines: Option<String>,
    pub stages: StageToggles,
    pub max_diff_chars: usize,
    pub max_comments: Option<usize>,
    pub llm: LlmSettings,
    /// Baseline file to honour (CLI, `ALTANIX_BASELINE`, config, or the default file when it exists).
    pub baseline_path: Option<PathBuf>,
    pub path_instructions: Vec<crate::config::PathInstruction>,
    pub labels: bool,
    pub approve_on_clean: bool,
    pub update_pr_description: bool,
    pub skip_drafts: bool,
    pub pr_checks: crate::pr_checks::PrChecksConfig,
}

/// True when the GitHub Actions event payload describes a draft pull request.
fn github_event_is_draft_pull_request() -> bool {
    let Some(path) = env_non_empty("GITHUB_EVENT_PATH") else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v["pull_request"]["draft"].as_bool())
        .unwrap_or(false)
}

/// `true`/`false` (also 1/0, yes/no) from an environment variable; `None` when unset or empty.
fn env_flag(name: &str) -> Option<bool> {
    match env_non_empty(name)?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_threshold(value: Option<&str>) -> Result<Option<Severity>> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v)
            if v.eq_ignore_ascii_case("none")
                || v.eq_ignore_ascii_case("never")
                || v.eq_ignore_ascii_case("false") =>
        {
            Ok(None)
        }
        Some(v) => Severity::parse_loose(v).map(Some).ok_or_else(|| {
            anyhow!("'{v}' is not a severity (use none, low, medium, high or critical)")
        }),
    }
}

/// Merges request, environment and configuration file into effective settings.
pub fn resolve(req: &ScanRequest, file: &FileConfig) -> Result<Resolved> {
    let language = req
        .language
        .clone()
        .or_else(|| env_non_empty("ALTANIX_LANGUAGE"))
        .or_else(|| file.language.clone())
        .unwrap_or_else(|| "en".to_string());
    let profile_name = req
        .profile
        .clone()
        .or_else(|| env_non_empty("ALTANIX_PROFILE"))
        .or_else(|| file.profile.clone());
    let profile = match profile_name.as_deref() {
        Some(name) => crate::config::Profile::parse(name)
            .ok_or_else(|| anyhow!("profile must be strict, balanced or relaxed (got `{name}`)"))?,
        None => crate::config::Profile::Balanced,
    };
    let min_confidence = req
        .min_confidence
        .or_else(|| env_non_empty("ALTANIX_MIN_CONFIDENCE").and_then(|v| v.parse().ok()))
        .or(file.min_confidence)
        .unwrap_or(profile.min_confidence())
        .clamp(0.0, 1.0);
    let fail_on = parse_threshold(
        req.fail_on
            .as_deref()
            .or(env_non_empty("ALTANIX_FAIL_ON").as_deref())
            .or(file.fail_on.as_deref()),
    )?;
    let request_changes_on = parse_threshold(
        req.request_changes_on
            .as_deref()
            .or(env_non_empty("ALTANIX_REQUEST_CHANGES_ON").as_deref())
            .or(file.request_changes_on.as_deref()),
    )?;

    let mut ignore = file.ignore.clone();
    ignore.extend(req.ignore.iter().cloned());
    let mut rules = file.rules.clone();
    rules.extend(req.rules.iter().cloned());

    let stages = StageToggles {
        triage: file.stages.triage,
        review: file.stages.review,
        security: file.stages.security,
        docs: file.stages.docs && !req.no_docs,
        tests: file.stages.tests && !req.no_tests,
        verify: file.stages.verify && !req.no_verify,
    };
    let stages = if req.triage_only {
        StageToggles {
            triage: true,
            review: false,
            security: false,
            docs: false,
            tests: false,
            verify: false,
        }
    } else {
        stages
    };

    let provider = req
        .llm_provider
        .clone()
        .or_else(|| env_non_empty("ALTANIX_LLM_PROVIDER"))
        .or_else(|| file.llm.provider.clone())
        .unwrap_or_else(|| "auto".to_string())
        .to_ascii_lowercase();

    let mut providers = Vec::new();
    if req.mock {
        providers.push(LlmProvider::Mock);
    } else if provider != "none" {
        let base_url = req
            .llm_base_url
            .clone()
            .or_else(|| env_non_empty("LLM_BASE_URL"))
            .or_else(|| file.llm.base_url.clone());
        let wants_openai = matches!(
            provider.as_str(),
            "auto" | "openai" | "openai-compatible" | "ollama" | "local"
        );
        if wants_openai {
            if let Some(base_url) = base_url {
                let model = req
                    .model
                    .clone()
                    .or_else(|| env_non_empty("LLM_MODEL"))
                    .or_else(|| file.llm.model.clone())
                    .unwrap_or_else(|| DEFAULT_LOCAL_MODEL.to_string());
                let api_key = req
                    .llm_api_key
                    .clone()
                    .or_else(|| env_non_empty("LLM_API_KEY"))
                    .or_else(|| file.llm.api_key_env.as_deref().and_then(env_non_empty));
                providers.push(LlmProvider::OpenAiCompatible {
                    base_url,
                    model,
                    api_key,
                });
            } else if provider != "auto" {
                bail!(
                    "llm.provider is '{provider}' but no base URL was given (use --llm-base-url, LLM_BASE_URL or llm.base_url in .altanix.yml)"
                );
            }
        }
        let wants_gemini = matches!(provider.as_str(), "auto" | "gemini" | "google");
        if wants_gemini {
            let key = req
                .gemini_api_key
                .clone()
                .or_else(|| env_non_empty("GEMINI_API_KEY"))
                .or_else(|| file.llm.api_key_env.as_deref().and_then(env_non_empty));
            if let Some(api_key) = key {
                let model = req
                    .model
                    .clone()
                    .filter(|_| req.llm_base_url.is_none())
                    .or_else(|| env_non_empty("GEMINI_MODEL"))
                    .or_else(|| {
                        file.llm
                            .model
                            .clone()
                            .filter(|_| file.llm.base_url.is_none())
                    })
                    .unwrap_or_else(|| DEFAULT_GEMINI_MODEL.to_string());
                providers.push(LlmProvider::Gemini {
                    api_key,
                    model,
                    base_url: env_non_empty("GEMINI_BASE_URL").unwrap_or_else(|| {
                        crate::orchestrator::DEFAULT_GEMINI_BASE_URL.to_string()
                    }),
                });
            } else if provider != "auto" {
                bail!("llm.provider is '{provider}' but GEMINI_API_KEY is not set");
            }
        }
        if !matches!(
            provider.as_str(),
            "auto"
                | "none"
                | "openai"
                | "openai-compatible"
                | "ollama"
                | "local"
                | "gemini"
                | "google"
        ) {
            bail!(
                "unknown llm.provider '{provider}' (use auto, gemini, openai-compatible or none)"
            );
        }
    }
    let timeout = env_non_empty("ALTANIX_LLM_TIMEOUT_SECS")
        .and_then(|v| v.parse::<u64>().ok())
        .or(file.llm.timeout_secs)
        .map(Duration::from_secs)
        .unwrap_or(crate::orchestrator::DEFAULT_LLM_TIMEOUT);

    Ok(Resolved {
        language,
        min_confidence,
        fail_on,
        request_changes_on,
        ignore,
        rules,
        guidelines: file.guidelines.clone(),
        stages,
        max_diff_chars: req
            .max_diff_chars
            .or_else(|| env_non_empty("ALTANIX_MAX_DIFF_CHARS").and_then(|v| v.parse().ok()))
            .or(file.max_diff_chars)
            .unwrap_or(DEFAULT_MAX_DIFF_CHARS),
        max_comments: req
            .max_comments
            .or(file.max_comments)
            .or(profile.max_comments()),
        path_instructions: file.path_instructions.clone(),
        labels: env_flag("ALTANIX_LABELS").unwrap_or(file.labels),
        approve_on_clean: env_flag("ALTANIX_APPROVE_ON_CLEAN").unwrap_or(file.approve_on_clean),
        update_pr_description: env_flag("ALTANIX_UPDATE_PR_DESCRIPTION")
            .unwrap_or(file.update_pr_description),
        skip_drafts: env_flag("ALTANIX_SKIP_DRAFTS").unwrap_or(file.skip_drafts),
        pr_checks: file.pr_checks.clone(),
        baseline_path: req
            .baseline
            .clone()
            .or_else(|| env_non_empty("ALTANIX_BASELINE").map(PathBuf::from))
            .or_else(|| file.baseline.as_ref().map(|b| req.cwd.join(b)))
            .or_else(|| {
                let default = req.cwd.join(crate::suppressions::DEFAULT_BASELINE_FILE);
                default.is_file().then_some(default)
            }),
        llm: LlmSettings {
            providers,
            timeout,
            max_attempts: crate::orchestrator::DEFAULT_LLM_ATTEMPTS,
            retry_backoff: Duration::from_secs(1),
            stage_models: file.llm.stage_models.clone(),
            price_per_million_input: env_non_empty("ALTANIX_PRICE_PER_MILLION_INPUT")
                .and_then(|v| v.parse().ok())
                .or(file.llm.price_per_million_input_tokens),
            price_per_million_output: env_non_empty("ALTANIX_PRICE_PER_MILLION_OUTPUT")
                .and_then(|v| v.parse().ok())
                .or(file.llm.price_per_million_output_tokens),
            cache_dir: if req.no_cache
                || req.mock
                || env_non_empty("ALTANIX_LLM_CACHE").as_deref() == Some("0")
            {
                None
            } else {
                Some(crate::paths::cache_dir().join("llm"))
            },
            cache_ttl: crate::orchestrator::DEFAULT_LLM_CACHE_TTL,
        },
    })
}

async fn git(cwd: &Path, args: &[&str]) -> Result<Option<String>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .await;
    match output {
        Ok(out) if out.status.success() => {
            Ok(Some(String::from_utf8_lossy(&out.stdout).to_string()))
        }
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("git is not installed or not on PATH")
        }
        Err(e) => Err(e.into()),
    }
}

async fn is_git_repository(cwd: &Path) -> bool {
    matches!(
        git(cwd, &["rev-parse", "--is-inside-work-tree"]).await,
        Ok(Some(out)) if out.trim() == "true"
    )
}

async fn head_exists(cwd: &Path) -> bool {
    matches!(
        git(cwd, &["rev-parse", "--verify", "--quiet", "HEAD"]).await,
        Ok(Some(_))
    )
}

/// The hash of the empty tree, for diffing a repository that has no commits yet.
async fn empty_tree_hash(cwd: &Path) -> &'static str {
    match git(cwd, &["rev-parse", "--show-object-format"]).await {
        Ok(Some(format)) if format.trim() == "sha256" => {
            "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
        }
        _ => "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    }
}

/// Uncommitted changes: everything that differs from HEAD, or from the empty
/// tree when the repository has no commits yet (then staged files count).
async fn working_tree_diff(cwd: &Path) -> Result<(String, &'static str)> {
    if head_exists(cwd).await {
        let text = git(cwd, &["diff", "-U10", "HEAD"])
            .await?
            .unwrap_or_default();
        return Ok((text, "uncommitted changes (git diff HEAD)"));
    }
    let tree = empty_tree_hash(cwd).await;
    let text = git(cwd, &["diff", "-U10", tree]).await?.unwrap_or_default();
    Ok((text, "uncommitted changes (no commits yet; staged files)"))
}

async fn git_ref_exists(cwd: &Path, reference: &str) -> bool {
    matches!(
        git(
            cwd,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{reference}^{{commit}}")
            ]
        )
        .await,
        Ok(Some(_))
    )
}

/// Picks the base reference: explicit value, `GITHUB_BASE_REF`, the remote's default branch, then common names.
pub async fn resolve_base_ref(cwd: &Path, explicit: Option<&str>) -> Option<String> {
    if let Some(base) = explicit.map(str::trim).filter(|b| !b.is_empty()) {
        if git_ref_exists(cwd, base).await {
            return Some(base.to_string());
        }
        let remote = format!("origin/{base}");
        if git_ref_exists(cwd, &remote).await {
            return Some(remote);
        }
        warn!(
            base,
            "base reference not found locally; falling back to automatic detection"
        );
    }
    if let Some(base_ref) = env_non_empty("GITHUB_BASE_REF") {
        let remote = format!("origin/{base_ref}");
        if git_ref_exists(cwd, &remote).await {
            return Some(remote);
        }
    }
    if let Ok(Some(head)) = git(
        cwd,
        &[
            "symbolic-ref",
            "--quiet",
            "--short",
            "refs/remotes/origin/HEAD",
        ],
    )
    .await
    {
        let head = head.trim().to_string();
        if !head.is_empty() && git_ref_exists(cwd, &head).await {
            return Some(head);
        }
    }
    for candidate in [
        "origin/main",
        "origin/master",
        "origin/develop",
        "main",
        "master",
        "develop",
    ] {
        if git_ref_exists(cwd, candidate).await {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Decodes a diff file leniently: UTF-16 with a byte-order mark (what
/// PowerShell's `>` redirection writes), a UTF-8 BOM, or UTF-8 with stray
/// bytes from Latin-1 sources, which are replaced instead of rejected.
fn decode_diff_bytes(bytes: &[u8]) -> String {
    fn utf16(bytes: &[u8], le: bool) -> String {
        let units = bytes.as_chunks::<2>().0.iter().map(|&pair| {
            if le {
                u16::from_le_bytes(pair)
            } else {
                u16::from_be_bytes(pair)
            }
        });
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    }
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Returns `(diff, description)`.
async fn resolve_diff(req: &ScanRequest, gh: Option<&GitHubClient>) -> Result<(String, String)> {
    let cwd = &req.cwd;
    match &req.source {
        DiffSource::File(path) => {
            let bytes = tokio::fs::read(path)
                .await
                .with_context(|| format!("cannot read diff file {}", path.display()))?;
            Ok((
                decode_diff_bytes(&bytes),
                format!("diff file {}", path.display()),
            ))
        }
        DiffSource::Inline(text) => Ok((text.clone(), "provided diff".to_string())),
        DiffSource::WorkingTree => {
            if !is_git_repository(cwd).await {
                bail!(
                    "{} is not a git repository; run inside one or pass --diff-file",
                    cwd.display()
                );
            }
            let (text, description) = working_tree_diff(cwd).await?;
            Ok((text, description.to_string()))
        }
        DiffSource::Staged => Ok((
            git(cwd, &["diff", "-U10", "--staged"])
                .await?
                .unwrap_or_default(),
            "staged changes (git diff --staged)".to_string(),
        )),
        DiffSource::GitHub => {
            let (repo, pr) = match (&req.repo, req.pr) {
                (Some(r), Some(p)) => (r, p),
                _ => bail!("--diff-source github needs --repo owner/name and --pr <number>"),
            };
            let gh = gh.ok_or_else(|| {
                anyhow!("a GitHub token is required to fetch the pull request diff")
            })?;
            let (owner, name) = split_repo(repo)?;
            let diff = gh.fetch_pr_diff(owner, name, pr).await?;
            Ok((diff, format!("GitHub pull request {repo}#{pr}")))
        }
        DiffSource::Auto | DiffSource::Git => {
            if req.source == DiffSource::Auto
                && let (Some(repo), Some(pr), Some(gh)) = (&req.repo, req.pr, gh)
                && gh.has_token()
            {
                let (owner, name) = split_repo(repo)?;
                match gh.fetch_pr_diff(owner, name, pr).await {
                    Ok(diff) => {
                        return Ok((diff, format!("GitHub pull request {repo}#{pr}")));
                    }
                    Err(e) => {
                        warn!(error = %e, "could not fetch the pull request diff from GitHub; using git")
                    }
                }
            }
            if !is_git_repository(cwd).await {
                bail!(
                    "{} is not a git repository; run inside one or pass --diff-file",
                    cwd.display()
                );
            }
            let Some(base) = resolve_base_ref(cwd, req.base.as_deref()).await else {
                // No base at all: last commit, then the working tree.
                if let Some(text) = git(cwd, &["diff", "-U10", "HEAD~1...HEAD"]).await?
                    && !text.trim().is_empty()
                {
                    return Ok((text, "last commit (git diff HEAD~1...HEAD)".to_string()));
                }
                let (text, description) = working_tree_diff(cwd).await?;
                return Ok((text, format!("{description}; no base branch found")));
            };
            if let Some(text) = git(cwd, &["diff", "-U10", &format!("{base}...HEAD")]).await? {
                if !text.trim().is_empty() {
                    return Ok((text, format!("git diff {base}...HEAD (merge base)")));
                }
                // Nothing compared to base: fall back to the working tree so local runs stay useful.
                let (text, _) = working_tree_diff(cwd).await?;
                if !text.trim().is_empty() {
                    return Ok((
                        text,
                        format!("uncommitted changes (no commits compared to {base})"),
                    ));
                }
                info!(
                    base,
                    "HEAD has no commits beyond the base branch and the working tree is clean; use --base <ref> to compare against something else"
                );
                return Ok((String::new(), format!("git diff {base}...HEAD")));
            }
            warn!(
                base,
                "no merge base available (shallow clone?); comparing directly against the base tip"
            );
            let text = git(cwd, &["diff", "-U10", &base, "HEAD"])
                .await?
                .unwrap_or_default();
            Ok((text, format!("git diff {base} HEAD (no merge base)")))
        }
    }
}

pub fn split_repo(slug: &str) -> Result<(&str, &str)> {
    let mut parts = slug.trim().trim_end_matches(".git").splitn(2, '/');
    match (parts.next(), parts.next()) {
        (Some(owner), Some(name))
            if !owner.is_empty() && !name.is_empty() && !name.contains('/') =>
        {
            Ok((owner, name))
        }
        _ => bail!("repository must be given as owner/name, got '{slug}'"),
    }
}

fn empty_review(walkthrough: &str) -> PullRequestReviewOutput {
    PullRequestReviewOutput {
        pr_summary: PrSummary {
            walkthrough: walkthrough.to_string(),
            key_changes: vec![],
            modifications: vec![],
            changes_table: vec![],
            risk_score: 1,
            mermaid_blast_radius: None,
            hot_path_alerts: vec![],
            learned_rules_applied: 0,
            notices: vec![],
            skipped_files: vec![],
            unanchored_findings: vec![],
            engines: vec![],
            usage: None,
            withdrawn_findings: Vec::new(),
        },
        security_audit_passed: true,
        inline_comments: vec![],
        docstrings_to_add: vec![],
        generated_tests: vec![],
    }
}

async fn write_text(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(path, content)
        .await
        .with_context(|| format!("cannot write {}", path.display()))
}

fn open_in_browser(path: &Path) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", &path.to_string_lossy()])
        .spawn();
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Empty strings from the environment or CI inputs mean "not given".
fn normalize_request(mut req: ScanRequest) -> ScanRequest {
    req.repo = trimmed(req.repo);
    req.github_token = trimmed(req.github_token);
    req.language = trimmed(req.language);
    req.fail_on = trimmed(req.fail_on);
    req.request_changes_on = trimmed(req.request_changes_on);
    req.llm_provider = trimmed(req.llm_provider);
    req.gemini_api_key = trimmed(req.gemini_api_key);
    req.model = trimmed(req.model);
    req.llm_base_url = trimmed(req.llm_base_url);
    req.llm_api_key = trimmed(req.llm_api_key);
    req.base = trimmed(req.base);
    req.title = trimmed(req.title);
    req.prompts_dir = req.prompts_dir.filter(|p| !p.as_os_str().is_empty());
    req
}

/// Runs a complete scan.
pub async fn run_scan(req: ScanRequest) -> Result<ScanOutcome> {
    let started = std::time::Instant::now();
    let req = normalize_request(req);
    let loaded = config::load_from_dir(&req.cwd)?;
    let config_path = loaded.as_ref().map(|l| l.path.clone());
    let file_config = loaded.map(|l| l.config).unwrap_or_default();
    if let Some(path) = &config_path {
        info!(config = %path.display(), "loaded configuration");
    }
    let resolved = resolve(&req, &file_config)?;

    let github_token = req
        .github_token
        .clone()
        .or_else(|| env_non_empty("GITHUB_TOKEN"));
    let gh = GitHubClient::new(github_token);

    let draft_skipped = resolved.skip_drafts && github_event_is_draft_pull_request();
    let (mut raw_diff, mut diff_description) = resolve_diff(&req, Some(&gh)).await?;
    info!(source = %diff_description, bytes = raw_diff.len(), "diff resolved");
    if draft_skipped {
        info!("draft pull request skipped (skip_drafts)");
        raw_diff = String::new();
        diff_description = "draft pull request (skipped by skip_drafts)".to_string();
    }

    let title = req
        .title
        .clone()
        .unwrap_or_else(|| match (&req.repo, req.pr) {
            (Some(repo), Some(pr)) => format!("{repo}#{pr}"),
            _ => diff_description.clone(),
        });

    let mut reviewed_head: Option<String> = None;
    let mut pr_title_seen: Option<String> = None;
    let mut pr_body_seen: Option<String> = None;
    // Third-party results (semgrep, eslint, trivy, …) join the review as deterministic findings.
    let mut imported_findings: Vec<crate::models::InlineComment> = Vec::new();
    let mut imported_tools: Vec<String> = Vec::new();
    for path in &req.import_sarif {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read SARIF file {}", path.display()))?;
        let findings = crate::sarif_import::parse_sarif(&text, Some(&req.cwd))
            .with_context(|| format!("cannot parse SARIF file {}", path.display()))?;
        for f in &findings {
            if !imported_tools.contains(&f.tool) {
                imported_tools.push(f.tool.clone());
            }
            imported_findings.push(crate::sarif_import::to_inline_comment(f));
        }
    }
    if !imported_findings.is_empty() {
        info!(count = imported_findings.len(), tools = ?imported_tools, "imported SARIF findings");
    }
    let mut review = if raw_diff.trim().is_empty() {
        info!("no changes to review");
        empty_review(if crate::language::is_polish(&resolved.language) {
            "Brak zmian do przeanalizowania."
        } else {
            "No changes to review."
        })
    } else {
        // Repository context: local detection, plus the remote PR description when available.
        let mut repo_ctx = crate::repo_context::RepoContext::detect_from_local_dir(&req.cwd).await;
        if let Some(repo) = &req.repo
            && let Ok((owner, name)) = split_repo(repo)
        {
            repo_ctx.owner = owner.to_string();
            repo_ctx.repo = name.to_string();
        }
        if repo_ctx.i18n_files.is_empty()
            && repo_ctx.reusable_components.is_empty()
            && repo_ctx.detected_patterns.is_empty()
            && let Ok(Some(listing)) = git(&req.cwd, &["ls-files", "-z"]).await
        {
            let paths: Vec<String> = listing
                .split('\0')
                .filter(|p| !p.is_empty())
                .take(5_000)
                .map(str::to_string)
                .collect();
            repo_ctx.populate_conventions_from_paths(&paths);
        }
        if let Some(guidelines) = &resolved.guidelines {
            let block = format!("[File: .altanix.yml guidelines]\n{}", guidelines.trim());
            repo_ctx.custom_guidelines = Some(match repo_ctx.custom_guidelines.take() {
                Some(existing) => format!("{existing}\n\n{block}"),
                None => block,
            });
        }
        if let (Some(repo), Some(pr)) = (&req.repo, req.pr)
            && gh.has_token()
            && let Ok((owner, name)) = split_repo(repo)
            && let Ok((pr_title, pr_body)) = gh.fetch_pr_title_and_body(owner, name, pr).await
        {
            pr_title_seen = pr_title.clone();
            pr_body_seen = pr_body.clone();
            repo_ctx.pr_title = pr_title;
            repo_ctx.pr_description = pr_body;
        }

        let head_sha = git(&req.cwd, &["rev-parse", "HEAD"])
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "HEAD".to_string());
        reviewed_head = (head_sha != "HEAD").then(|| head_sha.clone());

        // Incremental re-review: when an earlier Altanix review recorded the commit it
        // looked at, only files changed since then are sent to the model.
        let mut incremental: Option<crate::orchestrator::IncrementalScope> = None;
        if req.publish
            && !req.no_incremental
            && !req.update_baseline
            && head_sha != "HEAD"
            && env_non_empty("ALTANIX_INCREMENTAL").as_deref() != Some("0")
            && let (Some(repo), Some(pr)) = (&req.repo, req.pr)
            && gh.has_token()
            && let Ok((owner, name)) = split_repo(repo)
            && let Some(previous) = gh.last_review_head(owner, name, pr).await
            && previous != head_sha
        {
            match gh
                .files_changed_between(owner, name, &previous, &head_sha)
                .await
            {
                Ok(files) => {
                    info!(since = %previous, files = files.len(), "incremental re-review");
                    incremental = Some(crate::orchestrator::IncrementalScope {
                        since: previous,
                        changed_files: files.into_iter().collect(),
                    });
                }
                Err(e) => {
                    warn!(error = %e, "could not compute the files changed since the last review; reviewing everything")
                }
            }
        }

        let ignore_globs = crate::review_filters::compile_ignore_globs(&resolved.ignore)
            .map_err(|e| anyhow!(e))?;
        let mut orchestrator = ReviewOrchestrator::with_settings(
            req.prompts_dir
                .clone()
                .or_else(|| env_non_empty("ALTANIX_PROMPTS_DIR").map(PathBuf::from)),
            resolved.llm.clone(),
        );
        orchestrator.set_repo_memory(std::sync::Arc::new(
            crate::repo_memory::RepoMemoryStore::new(Some(crate::paths::repo_memory_file())),
        ));

        let baseline = match (&resolved.baseline_path, req.update_baseline) {
            (_, true) => None,
            (Some(path), false) if path.is_file() => {
                let b = crate::suppressions::Baseline::load(path)?;
                info!(path = %path.display(), findings = b.len(), "baseline loaded");
                Some(b)
            }
            (Some(path), false) => {
                warn!(path = %path.display(), "baseline file not found; nothing is suppressed");
                None
            }
            (None, false) => None,
        };
        let mut opts = PipelineOptions::new(&resolved.language, resolved.min_confidence);
        opts.repo_context = Some(&repo_ctx);
        opts.pull_number = req.pr.unwrap_or(0);
        opts.head_sha = &head_sha;
        opts.project_rules = &resolved.rules;
        opts.ignore_globs = if resolved.ignore.is_empty() {
            None
        } else {
            Some(&ignore_globs)
        };
        opts.stages = resolved.stages;
        opts.max_diff_chars = resolved.max_diff_chars;
        opts.max_comments = resolved.max_comments;
        opts.baseline = baseline.as_ref();
        opts.incremental = incremental.as_ref();
        opts.path_instructions = &resolved.path_instructions;
        opts.imported_findings = &imported_findings;

        // Boxed: the pipeline future is large and must not live on a small stack.
        Box::pin(orchestrator.run(&raw_diff, &opts)).await?
    };

    // Pull request hygiene checks (size, title, description, binaries, changelog).
    let pr_size_label: Option<String> = {
        let files = crate::diff_parser::DiffParser::parse(&raw_diff);
        let mut added_file_sizes = std::collections::HashMap::new();
        for f in files.iter().filter(|f| f.is_new) {
            if let Ok(meta) = std::fs::metadata(req.cwd.join(&f.new_path)) {
                added_file_sizes.insert(f.new_path.clone(), meta.len());
            }
        }
        let facts = crate::pr_checks::PrFacts {
            title: pr_title_seen.as_deref(),
            body: pr_body_seen.as_deref(),
            is_draft: draft_skipped || github_event_is_draft_pull_request(),
            files: &files,
            added_file_sizes: &added_file_sizes,
        };
        let outcome = crate::pr_checks::run_pr_checks(&resolved.pr_checks, &facts);
        review.pr_summary.notices.extend(outcome.notices);
        outcome.labels.into_iter().find(|l| l.starts_with("size/"))
    };
    if !imported_findings.is_empty() {
        review.pr_summary.notices.push(format!(
            "{} finding(s) imported from SARIF report(s) produced by {}.",
            imported_findings.len(),
            imported_tools.join(", ")
        ));
    }

    // Runner-side verification: the checkout and toolchains are right here.
    runner_verification(&mut review, &req.cwd, req.run_generated_tests);

    // Reports.
    write_text(&req.output_json, &serde_json::to_string_pretty(&review)?).await?;
    let html_path = match &req.output_html {
        Some(path) => {
            write_text(
                path,
                &crate::report::generate_html_report(&review, &title, &resolved.language),
            )
            .await?;
            Some(path.clone())
        }
        None => None,
    };
    if let Some(path) = &req.output_code_quality {
        let report = crate::code_quality::review_to_code_quality(&review);
        write_text(path, &serde_json::to_string_pretty(&report)?).await?;
        info!(path = %path.display(), "GitLab Code Quality report written");
    }
    let sarif_path = match &req.output_sarif {
        Some(path) => {
            let sarif = crate::sarif::review_to_sarif(
                &review,
                env!("CARGO_PKG_VERSION"),
                crate::summary::PROJECT_URL,
            );
            write_text(path, &serde_json::to_string_pretty(&sarif)?).await?;
            Some(path.clone())
        }
        None => None,
    };

    // Publication.
    let mut published = None;
    // Set by the pull request checks (size/*); None until they run.
    let size_label: Option<String> = pr_size_label.clone();
    let mut baseline_written: Option<(PathBuf, usize)> = None;
    if req.update_baseline {
        let path = resolved
            .baseline_path
            .clone()
            .unwrap_or_else(|| req.cwd.join(crate::suppressions::DEFAULT_BASELINE_FILE));
        let n = crate::suppressions::Baseline::save(&path, &review.inline_comments)?;
        info!(path = %path.display(), findings = n, "baseline written");
        baseline_written = Some((path, n));
    }

    if req.publish && !req.update_baseline {
        match (&req.repo, req.pr) {
            (Some(repo), Some(pr)) => {
                let (owner, name) = split_repo(repo)?;
                if !gh.has_token() {
                    warn!(
                        "--publish requested but no GitHub token is available (GITHUB_TOKEN); skipping publication"
                    );
                } else {
                    let publish_opts = PublishOptions {
                        language: &resolved.language,
                        min_confidence: resolved.min_confidence,
                        request_changes_on: resolved.request_changes_on.clone(),
                        bot_mention: None,
                        include_tests: resolved.stages.tests,
                        dry_run: false,
                        head_sha: reviewed_head.as_deref(),
                        approve_on_clean: resolved.approve_on_clean,
                    };
                    match gh
                        .publish_review(owner, name, pr, &review, None, &publish_opts)
                        .await
                    {
                        Ok(report) => {
                            if let Some(note) = &report.note {
                                warn!("{note}");
                            }
                            published = Some(report);
                        }
                        Err(e) => {
                            let message = format!("publishing the review failed: {e:#}");
                            warn!("{message}");
                            if crate::ci_output::in_github_actions() {
                                eprintln!("::warning title=Altanix::{message}");
                            }
                        }
                    }

                    if resolved.labels {
                        let mut specs: Vec<crate::github::LabelSpec> = Vec::new();
                        if let Some(size) = &size_label {
                            specs.push(crate::github::LabelSpec::size(size));
                        }
                        let mut categories: Vec<&crate::models::CommentCategory> =
                            review.inline_comments.iter().map(|c| &c.category).collect();
                        categories.sort_by_key(|c| c.as_str());
                        categories.dedup();
                        for category in categories {
                            let spec = crate::github::LabelSpec::category(category);
                            if !specs.iter().any(|s| s.name == spec.name) {
                                specs.push(spec);
                            }
                        }
                        match gh.apply_labels(owner, name, pr, &specs).await {
                            Ok(n) => info!(labels = n, "labels applied"),
                            Err(e) => warn!(error = %e, "could not apply labels"),
                        }
                    }
                    if resolved.update_pr_description {
                        let section = description_section(&review);
                        match gh.update_pr_description(owner, name, pr, &section).await {
                            Ok(()) => info!("pull request description updated"),
                            Err(e) => {
                                warn!(error = %e, "could not update the pull request description")
                            }
                        }
                    }
                }
            }
            _ => warn!("--publish requires --repo owner/name and --pr <number>"),
        }
    }

    // CI integration.
    if crate::ci_output::in_github_actions() {
        crate::ci_output::emit_annotations(&review, req.format == OutputFormat::Json);
        let markdown = crate::summary::render_review_markdown(
            &review,
            &crate::summary::SummaryOptions {
                language: &resolved.language,
                revision: 1,
                bot_mention: None,
                footer: true,
                include_tests: false,
                head_sha: None,
                resolved_since_last: Vec::new(),
            },
        );
        if let Err(e) = crate::ci_output::append_step_summary(&markdown) {
            warn!(error = %e, "could not write the job summary");
        }
        let outputs = [
            ("risk_score", review.pr_summary.risk_score.to_string()),
            (
                "critical_count",
                review.count_at_least(&Severity::Critical).to_string(),
            ),
            (
                "high_count",
                (review.count_at_least(&Severity::High)
                    - review.count_at_least(&Severity::Critical))
                .to_string(),
            ),
            ("findings_count", review.inline_comments.len().to_string()),
            (
                "max_severity",
                review
                    .max_severity()
                    .map(|s| s.as_str().to_ascii_lowercase())
                    .unwrap_or_else(|| "none".to_string()),
            ),
            (
                "security_audit_passed",
                review.security_audit_passed.to_string(),
            ),
            ("report_json", req.output_json.to_string_lossy().to_string()),
            (
                "report_html",
                html_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
            ),
            (
                "sarif_file",
                sarif_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default(),
            ),
            (
                "published",
                published
                    .as_ref()
                    .map(|p| p.posted)
                    .unwrap_or(false)
                    .to_string(),
            ),
            ("summary", markdown.clone()),
        ];
        for (key, value) in outputs {
            let _ = crate::ci_output::set_output(key, &value);
        }
    }

    // Console.
    match req.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&review)?),
        OutputFormat::Text if !req.quiet => {
            print!(
                "{}",
                crate::summary::render_console(&review, &title, &resolved.language)
            );
            println!();
            println!("⏱  {:.1}s", started.elapsed().as_secs_f64());
            if let Some(usage) = &review.pr_summary.usage {
                println!("🧮 {}", usage.summary_line());
            }
            println!("📄 JSON: {}", req.output_json.display());
            if let Some(p) = &html_path {
                println!("🌐 HTML: {}", p.display());
            }
            if let Some(p) = &sarif_path {
                println!("🧾 SARIF: {}", p.display());
            }
            if let Some(report) = &published {
                if report.posted {
                    println!(
                        "✅ Published to GitHub ({}, {} inline comment(s){})",
                        report.event,
                        report.inline_comments,
                        report
                            .review_url
                            .as_deref()
                            .map(|u| format!(", {u}"))
                            .unwrap_or_default()
                    );
                } else if let Some(note) = &report.note {
                    println!("⚠️  Not published: {note}");
                }
                if report.resolved_since_last > 0 {
                    println!(
                        "♻️  {} earlier finding(s) no longer apply and are listed as resolved.",
                        report.resolved_since_last
                    );
                }
            }
        }
        OutputFormat::Text => {}
    }

    if req.open
        && let Some(path) = &html_path
    {
        open_in_browser(path);
    }

    if let Some((path, n)) = &baseline_written
        && !req.quiet
        && req.format == OutputFormat::Text
    {
        println!(
            "📌 Baseline written: {} ({n} finding(s)). Future scans will not report them; the gate is not applied to this run.",
            path.display()
        );
    }
    let failing_findings = if req.update_baseline {
        0
    } else {
        resolved
            .fail_on
            .as_ref()
            .map(|t| review.count_at_least(t))
            .unwrap_or(0)
    };
    if failing_findings > 0
        && let Some(threshold) = &resolved.fail_on
    {
        eprintln!(
            "🚨 {failing_findings} finding(s) at severity {} or above (fail_on = {}); exiting with code 1",
            threshold.as_str(),
            threshold.as_str().to_ascii_lowercase()
        );
    }

    Ok(ScanOutcome {
        review,
        fail_threshold: resolved.fail_on,
        failing_findings,
        published,
        json_path: req.output_json,
        html_path,
        sarif_path,
        diff_description,
        config_path,
    })
}

/// The Altanix-maintained block of a pull request description: walkthrough,
/// key changes and the per-file table from the triage stage.
pub fn description_section(review: &PullRequestReviewOutput) -> String {
    let s = &review.pr_summary;
    let mut md = String::from("## 🤖 Altanix summary\n\n");
    if !s.walkthrough.trim().is_empty() {
        md.push_str(s.walkthrough.trim());
        md.push_str("\n\n");
    }
    if !s.key_changes.is_empty() {
        md.push_str("**Key changes**\n");
        for k in &s.key_changes {
            md.push_str(&format!("- {}\n", k.trim()));
        }
        md.push('\n');
    }
    if !s.changes_table.is_empty() {
        md.push_str("| File | Change |\n| :--- | :--- |\n");
        for row in s.changes_table.iter().take(40) {
            md.push_str(&format!(
                "| `{}` | {} |\n",
                row.file_path,
                row.summary.replace('|', "\\|").trim()
            ));
        }
        md.push('\n');
    }
    md.push_str("_Refreshed by Altanix on every review; edit anything above this section freely._");
    md
}

/// Checks code suggestions against the real files and, on request, runs the
/// generated tests. Everything happens on the machine running the scan, so no
/// code leaves it; findings are only downgraded, never invented.
fn runner_verification(review: &mut PullRequestReviewOutput, root: &Path, run_tests: bool) {
    let (checked, withheld, tools) = verify_suggestions(review, root);
    if withheld > 0 {
        review.pr_summary.notices.push(format!(
            "{withheld} of {checked} code suggestion(s) were withheld because the patched file does not parse ({}).",
            tools.join(", ")
        ));
    } else if checked > 0 {
        info!(checked, "code suggestions parse after being applied");
    }
    if run_tests {
        let (passed, failed, not_run) = run_generated_tests(review, root);
        if passed + failed + not_run > 0 {
            review.pr_summary.notices.push(format!(
                "Generated tests were executed on the runner: {passed} passed, {failed} failed (dropped), {not_run} not run."
            ));
        }
    }
}

/// `(checked, withheld, tools used)`; withheld suggestions are removed from
/// the comment and replaced by a short note.
pub(crate) fn verify_suggestions(
    review: &mut PullRequestReviewOutput,
    root: &Path,
) -> (usize, usize, Vec<String>) {
    use crate::suggestion_verifier::{SuggestionVerdict, apply_suggestion, check_suggestion};
    let mut checked = 0usize;
    let mut withheld = 0usize;
    let mut tools: Vec<String> = Vec::new();
    for comment in &mut review.inline_comments {
        let Some(suggestion) = comment.suggested_code_replacement.clone() else {
            continue;
        };
        if suggestion.trim().is_empty() || suggestion.trim() == "null" {
            comment.suggested_code_replacement = None;
            continue;
        }
        let mut check = check_suggestion(
            root,
            &comment.file_path,
            comment.start_line,
            comment.end_line,
            &suggestion,
        );
        if check.verdict == SuggestionVerdict::NotChecked
            && let Some(lang) = crate::syntax::language_for_path(&comment.file_path)
            && let Ok(original) = std::fs::read_to_string(root.join(&comment.file_path))
        {
            let patched = apply_suggestion(
                original.trim_start_matches('\u{feff}'),
                comment.start_line,
                comment.end_line,
                &suggestion,
            );
            if let Some(issues) = crate::syntax::syntax_errors(lang, &patched) {
                check = crate::suggestion_verifier::SuggestionCheck {
                    verdict: if issues.is_empty() {
                        SuggestionVerdict::Valid
                    } else {
                        SuggestionVerdict::Invalid
                    },
                    tool: Some("tree-sitter".to_string()),
                    detail: issues
                        .first()
                        .map(|i| format!("line {}: {}", i.line, i.message)),
                };
            }
        }
        match check.verdict {
            SuggestionVerdict::NotChecked => {}
            SuggestionVerdict::Valid => {
                checked += 1;
                if let Some(tool) = check.tool
                    && !tools.contains(&tool)
                {
                    tools.push(tool);
                }
            }
            SuggestionVerdict::Invalid => {
                checked += 1;
                withheld += 1;
                let tool = check.tool.unwrap_or_else(|| "syntax check".to_string());
                if !tools.contains(&tool) {
                    tools.push(tool.clone());
                }
                warn!(file = %comment.file_path, line = comment.end_line, tool, "code suggestion withheld: it does not parse after being applied");
                comment.suggested_code_replacement = None;
                comment.comment_body.push_str(&format!(
                    "\n\n> ⚠️ A proposed code suggestion was withheld: the file does not parse after applying it ({tool}{}).",
                    check
                        .detail
                        .as_deref()
                        .map(|d| format!(": {}", d.lines().next().unwrap_or("").trim()))
                        .unwrap_or_default()
                ));
            }
        }
    }
    (checked, withheld, tools)
}

/// Runs every generated test inside the checkout; `(passed, failed, not run)`.
/// Failing tests are dropped from the review, the others carry their outcome.
pub(crate) fn run_generated_tests(
    review: &mut PullRequestReviewOutput,
    root: &Path,
) -> (usize, usize, usize) {
    use crate::test_runner::{TestRunStatus, run_generated_test};
    let timeout = Duration::from_secs(
        env_non_empty("ALTANIX_TEST_TIMEOUT_SECS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(120),
    );
    let (mut passed, mut failed, mut not_run) = (0usize, 0usize, 0usize);
    let mut kept = Vec::with_capacity(review.generated_tests.len());
    for mut test in std::mem::take(&mut review.generated_tests) {
        let run = run_generated_test(
            root,
            &test.test_framework,
            &test.test_file_path,
            &test.test_code,
            timeout,
        );
        let tail: String = run.output_tail.chars().take(400).collect();
        match run.status {
            TestRunStatus::Passed => {
                passed += 1;
                test.verification = Some("passed".to_string());
                kept.push(test);
            }
            TestRunStatus::Failed => {
                failed += 1;
                warn!(file = %test.test_file_path, "generated test failed on the runner and was dropped: {}", tail.trim());
            }
            TestRunStatus::NotRun => {
                not_run += 1;
                test.verification = Some(format!("not run: {}", tail.trim()));
                kept.push(test);
            }
        }
    }
    review.generated_tests = kept;
    (passed, failed, not_run)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::InlineComment;

    fn comment_with_suggestion(
        file: &str,
        start: usize,
        end: usize,
        suggestion: &str,
    ) -> InlineComment {
        InlineComment {
            file_path: file.to_string(),
            start_line: start,
            end_line: end,
            category: crate::models::CommentCategory::Bug,
            severity: Severity::Medium,
            confidence_score: 0.9,
            cwe_id: None,
            cve_or_ghsa_id: None,
            reasoning_chain: String::new(),
            comment_body: "### Fix".to_string(),
            suggested_code_replacement: Some(suggestion.to_string()),
            source: crate::models::FindingSource::Llm,
        }
    }

    #[test]
    fn suggestions_that_break_the_file_are_withheld() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/app.py"),
            "def total(items):\n    return sum(items)\n\nprint(total([1, 2]))\n",
        )
        .unwrap();
        let mut review = PullRequestReviewOutput {
            inline_comments: vec![
                comment_with_suggestion("src/app.py", 2, 2, "    return sum(i for i in items)"),
                comment_with_suggestion("src/app.py", 2, 2, "    return sum(i for i in items"),
                comment_with_suggestion("src/missing.py", 1, 1, "x = 1"),
            ],
            ..empty_review()
        };
        let (checked, withheld, tools) = verify_suggestions(&mut review, dir.path());
        if checked == 0 {
            eprintln!("no python3 or tree-sitter available; suggestions were left unchecked");
            assert!(
                review
                    .inline_comments
                    .iter()
                    .all(|c| c.suggested_code_replacement.is_some())
            );
            return;
        }
        assert_eq!((checked, withheld), (2, 1), "tools: {tools:?}");
        assert!(
            review.inline_comments[0]
                .suggested_code_replacement
                .is_some()
        );
        assert!(
            review.inline_comments[1]
                .suggested_code_replacement
                .is_none()
        );
        assert!(review.inline_comments[1].comment_body.contains("withheld"));
        assert!(
            review.inline_comments[2]
                .suggested_code_replacement
                .is_some(),
            "a file missing from the checkout cannot be checked"
        );
    }

    #[test]
    fn generated_tests_carry_their_runner_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let mut review = PullRequestReviewOutput {
            generated_tests: vec![crate::models::GeneratedTest {
                target_file: "src/app.py".into(),
                target_symbol: "total".into(),
                test_framework: "unknown-framework".into(),
                test_file_path: "tests/test_total.py".into(),
                test_code: "def test_total():\n    assert 1 == 1\n".into(),
                coverage_focus: String::new(),
                description: String::new(),
                verification: None,
            }],
            ..empty_review()
        };
        let (passed, failed, not_run) = run_generated_tests(&mut review, dir.path());
        assert_eq!((passed, failed, not_run), (0, 0, 1));
        assert!(
            review.generated_tests[0]
                .verification
                .as_deref()
                .unwrap()
                .starts_with("not run")
        );
        assert!(
            !dir.path().join("tests/test_total.py").exists(),
            "nothing is left behind"
        );
    }

    fn empty_review() -> PullRequestReviewOutput {
        serde_json::from_value(serde_json::json!({
            "pr_summary": {"walkthrough": "", "key_changes": [], "modifications": [], "changes_table": [], "risk_score": 1},
            "security_audit_passed": true,
            "inline_comments": [],
            "docstrings_to_add": [],
            "generated_tests": []
        }))
        .unwrap()
    }

    #[test]
    fn diff_files_are_decoded_leniently() {
        let plain = "diff --git a/a.rs b/a.rs\n+caf\u{e9}\n";
        assert_eq!(decode_diff_bytes(plain.as_bytes()), plain);
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(plain.as_bytes());
        assert_eq!(decode_diff_bytes(&bom), plain);
        let mut le = vec![0xFF, 0xFE];
        for unit in plain.encode_utf16() {
            le.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_diff_bytes(&le), plain);
        let mut be = vec![0xFE, 0xFF];
        for unit in plain.encode_utf16() {
            be.extend_from_slice(&unit.to_be_bytes());
        }
        assert_eq!(decode_diff_bytes(&be), plain);
        let latin1 = b"diff --git a/a.rs b/a.rs\n+caf\xe9\n";
        assert_eq!(
            decode_diff_bytes(latin1),
            "diff --git a/a.rs b/a.rs\n+caf\u{fffd}\n"
        );
    }

    fn base_request() -> ScanRequest {
        ScanRequest::new(PathBuf::from("."))
    }

    #[test]
    fn resolve_merges_cli_over_config_and_defaults() {
        let file = config::parse("language: pl\nmin_confidence: 0.7\nfail_on: high\nignore: ['a/**']\nrules: ['never suggest X']\nllm:\n  provider: none\n").unwrap();
        let mut req = base_request();
        req.ignore = vec!["b/**".into()];
        let resolved = resolve(&req, &file).unwrap();
        assert_eq!(resolved.language, "pl");
        assert_eq!(resolved.min_confidence, 0.7);
        assert_eq!(resolved.fail_on, Some(Severity::High));
        assert_eq!(
            resolved.ignore,
            vec!["a/**".to_string(), "b/**".to_string()]
        );
        assert_eq!(resolved.rules, vec!["never suggest X".to_string()]);
        assert!(
            resolved.llm.providers.is_empty(),
            "provider none means static-only"
        );

        req.language = Some("de".into());
        req.fail_on = Some("none".into());
        let resolved = resolve(&req, &file).unwrap();
        assert_eq!(resolved.language, "de");
        assert_eq!(resolved.fail_on, None);
    }

    #[test]
    fn resolve_builds_providers_from_explicit_values() {
        let mut req = base_request();
        req.llm_base_url = Some("http://localhost:11434/v1".into());
        req.model = Some("qwen2.5-coder:7b".into());
        req.gemini_api_key = Some("key".into());
        let resolved = resolve(&req, &FileConfig::default()).unwrap();
        assert_eq!(resolved.llm.providers.len(), 2);
        assert!(
            matches!(&resolved.llm.providers[0], LlmProvider::OpenAiCompatible { model, .. } if model == "qwen2.5-coder:7b")
        );
        assert!(
            matches!(&resolved.llm.providers[1], LlmProvider::Gemini { model, .. } if model == DEFAULT_GEMINI_MODEL)
        );

        let mut req = base_request();
        req.mock = true;
        assert_eq!(
            resolve(&req, &FileConfig::default()).unwrap().llm.providers,
            vec![LlmProvider::Mock]
        );

        let mut req = base_request();
        req.llm_provider = Some("gemini".into());
        req.gemini_api_key = None;
        // Only fails when the environment does not provide a key either.
        if std::env::var("GEMINI_API_KEY").is_err() {
            assert!(resolve(&req, &FileConfig::default()).is_err());
        }
        let mut req = base_request();
        req.fail_on = Some("sometimes".into());
        assert!(resolve(&req, &FileConfig::default()).is_err());
    }

    #[test]
    fn split_repo_validates_slugs() {
        assert_eq!(split_repo("octo/cat").unwrap(), ("octo", "cat"));
        assert_eq!(split_repo("octo/cat.git").unwrap(), ("octo", "cat"));
        assert!(split_repo("octo").is_err());
        assert!(split_repo("a/b/c").is_err());
    }

    #[tokio::test]
    async fn scan_from_diff_file_in_static_mode_writes_reports_and_exit_code() {
        // Keep CI integration side effects (job summary, outputs) out of the unit test.
        // SAFETY: test-local environment manipulation.
        unsafe { std::env::remove_var("GITHUB_ACTIONS") };
        let dir = tempfile::tempdir().unwrap();
        let diff_path = dir.path().join("change.diff");
        std::fs::write(
            &diff_path,
            "diff --git a/src/api.rs b/src/api.rs\n--- a/src/api.rs\n+++ b/src/api.rs\n@@ -1,2 +1,4 @@ pub async fn handle(req: Request) {\n+    let user = req.query(\"u\");\n+    db.query(&format!(\"SELECT * FROM users WHERE name = '{}'\", user)).await;\n }\n",
        )
        .unwrap();
        let mut req = ScanRequest::new(dir.path().to_path_buf());
        req.source = DiffSource::File(diff_path);
        req.llm_provider = Some("none".into());
        req.fail_on = Some("high".into());
        req.quiet = true;
        req.output_json = dir.path().join("out/review.json");
        req.output_html = Some(dir.path().join("out/review.html"));
        req.output_sarif = Some(dir.path().join("out/review.sarif"));
        let outcome = run_scan(req).await.unwrap();
        assert_eq!(
            outcome.exit_code(),
            1,
            "a HIGH taint finding must fail the gate"
        );
        assert!(outcome.json_path.exists());
        assert!(outcome.html_path.as_ref().unwrap().exists());
        let sarif: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(outcome.sarif_path.unwrap()).unwrap())
                .unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert!(
            outcome
                .review
                .pr_summary
                .notices
                .iter()
                .any(|n| n.contains("no model configured"))
        );
    }
}
