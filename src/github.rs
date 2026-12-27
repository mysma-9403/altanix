//! GitHub REST client: pull request diffs, repository context, check runs and
//! one-shot review publication.
//!
//! Publishing is designed to never lose information: a review that GitHub
//! rejects for inline placement is re-posted with the findings folded into the
//! summary, and a token without write access (pull requests from forks) is
//! reported instead of failing the whole run.

use crate::models::CommentCategory;
use crate::models::{GitHubBatchComment, GitHubReviewRequest, PullRequestReviewOutput, Severity};
use crate::summary::{REVIEW_MARKER, SummaryOptions, head_from_body, render_review_markdown};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::{info, warn};

/// Hidden marker embedded in every inline comment Altanix posts.
pub const INLINE_MARKER: &str = "<!-- altanix-inline -->";

#[derive(Debug, Serialize)]
struct CreateCheckRunRequest {
    name: String,
    head_sha: String,
    status: String,
    started_at: String,
}

#[derive(Debug, Deserialize)]
struct CheckRunResponse {
    id: u64,
}

#[derive(Debug, Serialize)]
struct CompleteCheckRunRequest {
    name: String,
    status: String,
    conclusion: String,
    completed_at: String,
    output: CheckRunOutput,
}

#[derive(Debug, Serialize)]
struct CheckRunOutput {
    title: String,
    summary: String,
}

/// How a review should be published.
#[derive(Debug, Clone)]
pub struct PublishOptions<'a> {
    pub language: &'a str,
    pub min_confidence: f64,
    /// Submit as "Request changes" when a finding of at least this severity exists.
    pub request_changes_on: Option<Severity>,
    /// Mention handle of a self-hosted bot that listens for `learn:` / `review` commands.
    pub bot_mention: Option<&'a str>,
    pub include_tests: bool,
    /// Build the payload but do not send it.
    pub dry_run: bool,
    /// Commit being reviewed; recorded in the review body for incremental re-reviews.
    pub head_sha: Option<&'a str>,
    /// Submit APPROVE when no MEDIUM-or-worse finding exists and the security audit passed.
    pub approve_on_clean: bool,
}

impl<'a> PublishOptions<'a> {
    /// Defaults for the self-hosted bot (keeps the historical behaviour).
    pub fn bot(language: &'a str) -> Self {
        Self {
            language,
            min_confidence: 0.80,
            request_changes_on: Some(Severity::Critical),
            bot_mention: Some("@altanix-bot"),
            include_tests: true,
            dry_run: false,
            head_sha: None,
            approve_on_clean: false,
        }
    }
}

/// What happened when publishing.
#[derive(Debug, Clone, Default)]
pub struct PublishReport {
    pub posted: bool,
    pub inline_comments: usize,
    pub skipped_duplicates: usize,
    pub event: String,
    pub updated_in_place: bool,
    /// Earlier inline comments whose finding no longer exists in this review.
    pub resolved_since_last: usize,
    pub review_url: Option<String>,
    /// Human readable note when something non-fatal happened (fallback path, missing permission).
    pub note: Option<String>,
}

/// GitHub API client.
pub struct GitHubClient {
    client: reqwest::Client,
    token: Option<String>,
    api_base: String,
}

impl GitHubClient {
    /// Uses `GITHUB_API_URL` when present (GitHub Enterprise Server runners set it).
    pub fn new(token: Option<String>) -> Self {
        let api_base = std::env::var("GITHUB_API_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.github.com".to_string());
        Self::with_api_base(token, api_base)
    }

    pub fn with_api_base(token: Option<String>, api_base: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("altanix/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self {
            client,
            token: token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            api_base: api_base.into(),
        }
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    fn headers(&self) -> reqwest::header::HeaderMap {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::ACCEPT,
            "application/vnd.github+json".parse().unwrap(),
        );
        headers.insert("X-GitHub-Api-Version", "2022-11-28".parse().unwrap());
        if let Some(tok) = &self.token
            && let Ok(value) = format!("Bearer {tok}").parse()
        {
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
        headers
    }

    /// Raw unified diff of a pull request (computed by GitHub against the merge base).
    pub async fn fetch_pr_diff(&self, owner: &str, repo: &str, pull_number: u64) -> Result<String> {
        let url = format!("{}/repos/{owner}/{repo}/pulls/{pull_number}", self.api_base);
        let mut headers = self.headers();
        headers.insert(
            reqwest::header::ACCEPT,
            "application/vnd.github.v3.diff".parse().unwrap(),
        );
        let response = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .context("request for the pull request diff failed")?;
        if response.status().as_u16() == 406 {
            // GitHub refuses to render the unified diff of very large pull requests
            // (more than 300 files or roughly 20,000 changed lines).
            return self
                .fetch_pr_diff_from_files(owner, repo, pull_number)
                .await;
        }
        if !response.status().is_success() {
            anyhow::bail!(
                "could not fetch the diff of PR #{pull_number}: HTTP {} (is GITHUB_TOKEN set and allowed to read this repository?)",
                response.status()
            );
        }
        Ok(response.text().await?)
    }

    /// Rebuilds a unified diff from the paginated files endpoint, which still
    /// serves every file's patch (up to 3,000 files) when the diff endpoint
    /// answers 406. Files without a patch (binary or too large) are listed as
    /// binary so the review reports them as skipped instead of losing them.
    async fn fetch_pr_diff_from_files(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
    ) -> Result<String> {
        const PER_PAGE: usize = 100;
        const MAX_PAGES: usize = 30;
        let mut diff = String::new();
        for page in 1..=MAX_PAGES {
            let url = format!(
                "{}/repos/{owner}/{repo}/pulls/{pull_number}/files?per_page={PER_PAGE}&page={page}",
                self.api_base
            );
            let response = self
                .client
                .get(&url)
                .headers(self.headers())
                .send()
                .await
                .context("request for the pull request files failed")?;
            if !response.status().is_success() {
                anyhow::bail!(
                    "could not list the files of PR #{pull_number}: HTTP {}",
                    response.status()
                );
            }
            let files: Vec<serde_json::Value> = response
                .json()
                .await
                .context("the pull request files response is not JSON")?;
            for file in &files {
                diff.push_str(&synthesize_file_diff(file));
            }
            if files.len() < PER_PAGE {
                break;
            }
        }
        Ok(diff)
    }

    /// The commit recorded by the most recent earlier Altanix review on the
    /// pull request, if any (see `summary::HEAD_MARKER_PREFIX`).
    pub async fn last_review_head(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
    ) -> Option<String> {
        let url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pull_number}/reviews?per_page=100",
            self.api_base
        );
        let resp = self
            .client
            .get(&url)
            .headers(self.headers())
            .send()
            .await
            .ok()?;
        let reviews = resp.json::<Vec<serde_json::Value>>().await.ok()?;
        reviews
            .iter()
            .filter(|r| {
                r["body"]
                    .as_str()
                    .is_some_and(|b| b.contains(REVIEW_MARKER))
            })
            .filter_map(|r| head_from_body(r["body"].as_str().unwrap_or("")))
            .next_back()
    }

    /// Paths touched between two commits according to the compare endpoint
    /// (new and previous names of renamed files).
    pub async fn files_changed_between(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<Vec<String>> {
        let url = format!(
            "{}/repos/{owner}/{repo}/compare/{base}...{head}?per_page=250",
            self.api_base
        );
        let resp = self
            .client
            .get(&url)
            .headers(self.headers())
            .send()
            .await
            .context("compare request failed")?;
        if !resp.status().is_success() {
            anyhow::bail!("compare {base}...{head} failed: HTTP {}", resp.status());
        }
        let json: serde_json::Value = resp.json().await.context("compare response is not JSON")?;
        let mut files = Vec::new();
        for f in json["files"].as_array().into_iter().flatten() {
            for key in ["filename", "previous_filename"] {
                if let Some(name) = f[key].as_str() {
                    files.push(name.to_string());
                }
            }
        }
        Ok(files)
    }

    /// Creates missing labels and applies them to the pull request. Other
    /// `size/*` labels are removed so a resized pull request carries one size.
    pub async fn apply_labels(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
        labels: &[LabelSpec],
    ) -> Result<usize> {
        if labels.is_empty() {
            return Ok(0);
        }
        for label in labels {
            let create = self
                .client
                .post(format!("{}/repos/{owner}/{repo}/labels", self.api_base))
                .headers(self.headers())
                .json(&serde_json::json!({
                    "name": label.name,
                    "color": label.color,
                    "description": label.description
                }))
                .send()
                .await
                .context("creating a label failed")?;
            // 422 = already exists; anything else fatal only when it is not a permission issue.
            if !create.status().is_success() && create.status().as_u16() != 422 {
                anyhow::bail!(
                    "could not create label `{}`: HTTP {}",
                    label.name,
                    create.status()
                );
            }
        }
        let issue = format!(
            "{}/repos/{owner}/{repo}/issues/{pull_number}/labels",
            self.api_base
        );
        let wanted_size = labels
            .iter()
            .find(|l| l.name.starts_with("size/"))
            .map(|l| l.name.clone());
        if let Some(size) = &wanted_size
            && let Ok(resp) = self.client.get(&issue).headers(self.headers()).send().await
            && let Ok(current) = resp.json::<Vec<serde_json::Value>>().await
        {
            for stale in current
                .iter()
                .filter_map(|l| l["name"].as_str())
                .filter(|n| n.starts_with("size/") && *n != size)
            {
                let _ = self
                    .client
                    .delete(format!("{issue}/{}", urlencode(stale)))
                    .headers(self.headers())
                    .send()
                    .await;
            }
        }
        let names: Vec<&str> = labels.iter().map(|l| l.name.as_str()).collect();
        let resp = self
            .client
            .post(&issue)
            .headers(self.headers())
            .json(&serde_json::json!({ "labels": names }))
            .send()
            .await
            .context("applying labels failed")?;
        if !resp.status().is_success() {
            anyhow::bail!("could not apply labels: HTTP {}", resp.status());
        }
        Ok(names.len())
    }

    /// Replaces (or appends) the Altanix-maintained section of the pull
    /// request description, leaving the author's text untouched.
    pub async fn update_pr_description(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
        section_markdown: &str,
    ) -> Result<()> {
        let url = format!("{}/repos/{owner}/{repo}/pulls/{pull_number}", self.api_base);
        let (_, body) = self
            .fetch_pr_title_and_body(owner, repo, pull_number)
            .await?;
        let new_body = replace_description_section(body.as_deref().unwrap_or(""), section_markdown);
        let resp = self
            .client
            .patch(&url)
            .headers(self.headers())
            .json(&serde_json::json!({ "body": new_body }))
            .send()
            .await
            .context("updating the pull request description failed")?;
        if !resp.status().is_success() {
            anyhow::bail!("could not update the description: HTTP {}", resp.status());
        }
        Ok(())
    }

    /// `(head_sha, base_ref)` of a pull request.
    pub async fn fetch_pr_details(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
    ) -> Result<(String, String)> {
        let url = format!("{}/repos/{owner}/{repo}/pulls/{pull_number}", self.api_base);
        let resp = self
            .client
            .get(&url)
            .headers(self.headers())
            .send()
            .await
            .context("request for pull request details failed")?;
        if !resp.status().is_success() {
            anyhow::bail!(
                "could not fetch details of PR #{pull_number}: HTTP {}",
                resp.status()
            );
        }
        let json: serde_json::Value = resp.json().await?;
        let head_sha = json["head"]["sha"].as_str().unwrap_or("").to_string();
        let base_ref = json["base"]["ref"].as_str().unwrap_or("main").to_string();
        Ok((head_sha, base_ref))
    }

    /// Title and body of a pull request (used as intent context for the review).
    pub async fn fetch_pr_title_and_body(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
    ) -> Result<(Option<String>, Option<String>)> {
        let url = format!("{}/repos/{owner}/{repo}/pulls/{pull_number}", self.api_base);
        let resp = self.client.get(&url).headers(self.headers()).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("HTTP {}", resp.status());
        }
        let json: serde_json::Value = resp.json().await?;
        Ok((
            json["title"].as_str().map(str::to_string),
            json["body"]
                .as_str()
                .map(|b| b.chars().take(4_000).collect()),
        ))
    }

    /// Adds an emoji reaction (`eyes`, `rocket`, `+1`, ...) to an issue or PR comment.
    pub async fn add_comment_reaction(
        &self,
        owner: &str,
        repo: &str,
        comment_id: u64,
        content: &str,
    ) -> Result<()> {
        if self.token.is_none() {
            return Ok(());
        }
        let url = format!(
            "{}/repos/{owner}/{repo}/issues/comments/{comment_id}/reactions",
            self.api_base
        );
        let _ = self
            .client
            .post(&url)
            .headers(self.headers())
            .json(&serde_json::json!({ "content": content }))
            .send()
            .await;
        Ok(())
    }

    /// Posts a plain comment in the pull request conversation.
    pub async fn post_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        body: &str,
    ) -> Result<()> {
        if self.token.is_none() {
            return Ok(());
        }
        let url = format!(
            "{}/repos/{owner}/{repo}/issues/{issue_number}/comments",
            self.api_base
        );
        let _ = self
            .client
            .post(&url)
            .headers(self.headers())
            .json(&serde_json::json!({ "body": body }))
            .send()
            .await;
        Ok(())
    }

    /// Creates an in-progress check run.
    pub async fn create_check_run(
        &self,
        owner: &str,
        repo: &str,
        head_sha: &str,
    ) -> Result<Option<u64>> {
        if self.token.is_none() {
            info!("no GitHub token: skipping check run creation");
            return Ok(None);
        }
        let url = format!("{}/repos/{owner}/{repo}/check-runs", self.api_base);
        let payload = CreateCheckRunRequest {
            name: "Altanix Code Review".to_string(),
            head_sha: head_sha.to_string(),
            status: "in_progress".to_string(),
            started_at: Utc::now().to_rfc3339(),
        };
        let resp = self
            .client
            .post(&url)
            .headers(self.headers())
            .json(&payload)
            .send()
            .await
            .context("creating the check run failed")?;
        if resp.status().is_success() {
            let data: CheckRunResponse = resp.json().await?;
            info!(check_run_id = data.id, "check run created");
            Ok(Some(data.id))
        } else {
            warn!(status = %resp.status(), "could not create the check run");
            Ok(None)
        }
    }

    /// Completes a check run.
    pub async fn complete_check_run(
        &self,
        owner: &str,
        repo: &str,
        check_run_id: u64,
        success: bool,
        title: &str,
        summary: &str,
    ) -> Result<()> {
        if self.token.is_none() {
            return Ok(());
        }
        let url = format!(
            "{}/repos/{owner}/{repo}/check-runs/{check_run_id}",
            self.api_base
        );
        let conclusion = if success { "success" } else { "failure" };
        let payload = CompleteCheckRunRequest {
            name: "Altanix Code Review".to_string(),
            status: "completed".to_string(),
            conclusion: conclusion.to_string(),
            completed_at: Utc::now().to_rfc3339(),
            output: CheckRunOutput {
                title: title.to_string(),
                summary: summary.chars().take(60_000).collect(),
            },
        };
        let resp = self
            .client
            .patch(&url)
            .headers(self.headers())
            .json(&payload)
            .send()
            .await
            .context("completing the check run failed")?;
        if resp.status().is_success() {
            info!(check_run_id, conclusion, "check run completed");
        } else {
            warn!(status = %resp.status(), "could not complete the check run");
        }
        Ok(())
    }

    /// Historical entry point used by the self-hosted bot.
    pub async fn submit_batch_review(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
        review_output: &PullRequestReviewOutput,
        cancel_token: Option<Arc<AtomicBool>>,
        language: &str,
    ) -> Result<()> {
        self.publish_review(
            owner,
            repo,
            pull_number,
            review_output,
            cancel_token,
            &PublishOptions::bot(language),
        )
        .await
        .map(|_| ())
    }

    /// Publishes the summary and all inline findings as one pull request review.
    pub async fn publish_review(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u64,
        review_output: &PullRequestReviewOutput,
        cancel_token: Option<Arc<AtomicBool>>,
        opts: &PublishOptions<'_>,
    ) -> Result<PublishReport> {
        let mut report = PublishReport::default();
        if let Some(cancel) = cancel_token
            && cancel.load(Ordering::Relaxed)
        {
            warn!("review publication cancelled: a newer commit arrived");
            report.note = Some("cancelled: a newer commit arrived".to_string());
            return Ok(report);
        }

        let reviews_url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pull_number}/reviews",
            self.api_base
        );
        let live = self.token.is_some() && !opts.dry_run;

        // Earlier Altanix reviews and inline comments on this pull request.
        let mut existing_bot_reviews: Vec<(u64, String)> = Vec::new();
        let mut existing_inline: Vec<(String, usize, String)> = Vec::new();
        if live {
            if let Ok(resp) = self
                .client
                .get(&reviews_url)
                .headers(self.headers())
                .send()
                .await
                && let Ok(reviews) = resp.json::<Vec<serde_json::Value>>().await
            {
                for rev in reviews {
                    let id = rev["id"].as_u64().unwrap_or(0);
                    let login = rev["user"]["login"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let body = rev["body"].as_str().unwrap_or("").to_string();
                    if id > 0
                        && (body.contains(REVIEW_MARKER)
                            || body.contains("Altanix Code Review")
                            || login.contains("altanix"))
                    {
                        existing_bot_reviews.push((id, body));
                    }
                }
            }
            let comments_url = format!(
                "{}/repos/{owner}/{repo}/pulls/{pull_number}/comments?per_page=100",
                self.api_base
            );
            if let Ok(resp) = self
                .client
                .get(&comments_url)
                .headers(self.headers())
                .send()
                .await
                && let Ok(comments) = resp.json::<Vec<serde_json::Value>>().await
            {
                for c in comments {
                    let login = c["user"]["login"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let body = c["body"].as_str().unwrap_or("");
                    if body.contains(INLINE_MARKER) || login.contains("altanix") {
                        let path = c["path"].as_str().unwrap_or("").to_string();
                        let line = c["line"]
                            .as_u64()
                            .or_else(|| c["original_line"].as_u64())
                            .unwrap_or(0) as usize;
                        existing_inline.push((path, line, signature(body)));
                    }
                }
            }
        }

        // Inline comments.
        let mut comments: Vec<GitHubBatchComment> = Vec::new();
        let mut max_severity: Option<Severity> = None;
        for comment in &review_output.inline_comments {
            if comment.confidence_score < opts.min_confidence || comment.end_line == 0 {
                continue;
            }
            if max_severity
                .as_ref()
                .is_none_or(|s| comment.severity.rank() > s.rank())
            {
                max_severity = Some(comment.severity.clone());
            }
            let sig = signature(&comment.comment_body);
            let already_posted = existing_inline.iter().any(|(p, l, s)| {
                p == &comment.file_path
                    && (*l == comment.end_line && !s.is_empty() && s == &sig || s == &sig)
            });
            if already_posted {
                report.skipped_duplicates += 1;
                continue;
            }
            let mut body = format!("{INLINE_MARKER}\n{}", comment.comment_body.trim());
            if let Some(suggestion) = &comment.suggested_code_replacement {
                let trimmed = suggestion.trim();
                if !trimmed.is_empty() && trimmed != "null" {
                    body.push_str("\n\n```suggestion\n");
                    body.push_str(trimmed);
                    body.push_str("\n```");
                }
            }
            body.push_str(&format!(
                "\n\n<sub>{} · {} · confidence {:.0}% · source: {}</sub>",
                comment.severity.as_str(),
                comment.category.as_str(),
                comment.confidence_score * 100.0,
                comment.source.as_str()
            ));
            let start_line = if comment.start_line != comment.end_line && comment.start_line > 0 {
                Some(comment.start_line)
            } else {
                None
            };
            comments.push(GitHubBatchComment {
                path: comment.file_path.clone(),
                line: comment.end_line,
                start_line,
                side: "RIGHT".to_string(),
                body: cap_body(body, MAX_BODY_CHARS),
            });
        }
        report.inline_comments = comments.len();

        let revision = if comments.is_empty() && !existing_bot_reviews.is_empty() {
            existing_bot_reviews.len()
        } else {
            existing_bot_reviews.len() + 1
        };
        // Earlier inline comments whose finding is gone from this review.
        let current: Vec<(&str, usize, String)> = review_output
            .inline_comments
            .iter()
            .filter(|c| c.confidence_score >= opts.min_confidence)
            .map(|c| (c.file_path.as_str(), c.end_line, signature(&c.comment_body)))
            .collect();
        let mut resolved_since_last: Vec<(String, usize)> = existing_inline
            .iter()
            .filter(|(path, line, sig)| {
                !current
                    .iter()
                    .any(|(p, l, s)| *p == path && (s == sig || *l == *line))
            })
            .map(|(path, line, _)| (path.clone(), *line))
            .collect();
        resolved_since_last.sort();
        resolved_since_last.dedup();
        report.resolved_since_last = resolved_since_last.len();
        let body = render_review_markdown(
            review_output,
            &SummaryOptions {
                language: opts.language,
                revision,
                bot_mention: opts.bot_mention,
                footer: true,
                include_tests: opts.include_tests,
                head_sha: opts.head_sha,
                resolved_since_last,
            },
        );

        let event = match (&opts.request_changes_on, &max_severity) {
            (Some(threshold), Some(max)) if max.at_least(threshold) => "REQUEST_CHANGES",
            _ => {
                // "Clean" means nothing MEDIUM or worse and a passed security audit;
                // LOW findings never block an approval.
                let clean = max_severity
                    .as_ref()
                    .is_none_or(|s| !s.at_least(&Severity::Medium))
                    && review_output.security_audit_passed;
                if opts.approve_on_clean && clean {
                    "APPROVE"
                } else {
                    "COMMENT"
                }
            }
        };
        report.event = event.to_string();

        let payload = GitHubReviewRequest {
            body: cap_body(body, MAX_BODY_CHARS),
            event: event.to_string(),
            comments,
        };
        info!(
            pull_number,
            inline = payload.comments.len(),
            event,
            "publishing review"
        );

        if !live {
            info!("dry run: review payload prepared but not sent");
            report.note = Some(if self.token.is_none() {
                "no GitHub token: review not published".to_string()
            } else {
                "dry run: review not published".to_string()
            });
            return Ok(report);
        }

        // Collapse or update earlier revisions.
        if !existing_bot_reviews.is_empty() {
            let archive_label = match crate::language::normalize(opts.language) {
                "pl" => "📜 Poprzednia rewizja recenzji Altanix (zastąpiona przez nowszy commit)",
                "de" => "📜 Frühere Altanix-Review-Revision (durch neueren Commit ersetzt)",
                _ => "📜 Previous Altanix review revision (superseded by a newer commit)",
            };
            let (keep_last, to_collapse): (Option<u64>, Vec<&(u64, String)>) =
                if payload.comments.is_empty() {
                    let last = existing_bot_reviews.last().map(|(id, _)| *id);
                    (
                        last,
                        existing_bot_reviews
                            .iter()
                            .take(existing_bot_reviews.len().saturating_sub(1))
                            .collect(),
                    )
                } else {
                    (None, existing_bot_reviews.iter().collect())
                };
            for (old_id, old_body) in to_collapse {
                if old_body.contains("<details>") && old_body.contains("📜") {
                    continue;
                }
                let collapsed = cap_body(
                    format!(
                        "<details>\n<summary><b>{archive_label}</b></summary>\n\n{old_body}\n</details>"
                    ),
                    MAX_BODY_CHARS,
                );
                let _ = self
                    .client
                    .put(format!("{reviews_url}/{old_id}"))
                    .headers(self.headers())
                    .json(&serde_json::json!({ "body": collapsed }))
                    .send()
                    .await;
            }
            if let Some(last_id) = keep_last
                && let Ok(put_resp) = self
                    .client
                    .put(format!("{reviews_url}/{last_id}"))
                    .headers(self.headers())
                    .json(&serde_json::json!({ "body": payload.body }))
                    .send()
                    .await
                && put_resp.status().is_success()
            {
                info!(
                    review_id = last_id,
                    "updated the existing review summary in place"
                );
                report.posted = true;
                report.updated_in_place = true;
                return Ok(report);
            }
        }

        let resp = self
            .client
            .post(&reviews_url)
            .headers(self.headers())
            .json(&payload)
            .send()
            .await
            .context("posting the review failed")?;
        let status = resp.status();
        if status.is_success() {
            report.posted = true;
            report.review_url = resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|j| j["html_url"].as_str().map(str::to_string));
            info!(pull_number, "review published in one request");
            return Ok(report);
        }

        let err_text: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(400)
            .collect();
        if status.as_u16() == 403 || status.as_u16() == 401 {
            let note = format!(
                "GitHub refused to publish the review (HTTP {status}). The token has no write access to pull requests; for pull_request events from forks use the job summary or a `pull_request_target` workflow. Details: {err_text}"
            );
            warn!("{note}");
            report.note = Some(note);
            return Ok(report);
        }

        warn!(%status, error = %err_text, inline = payload.comments.len(), "review rejected; retrying with findings folded into the summary");

        // Fallback 1: same review without inline placement, findings listed in the body.
        let mut folded_body = payload.body.clone();
        if !payload.comments.is_empty() {
            folded_body.push_str("\n\n### 📋 Findings (inline placement rejected by GitHub)\n\n| File | Line | Finding |\n| :--- | ---: | :--- |\n");
            for c in &review_output.inline_comments {
                if c.confidence_score < opts.min_confidence {
                    continue;
                }
                folded_body.push_str(&format!(
                    "| `{}` | {} | **{}** {} |\n",
                    c.file_path,
                    c.end_line,
                    c.severity.as_str(),
                    first_line(&c.comment_body).replace('|', "\\|")
                ));
            }
        }
        let folded_body = cap_body(folded_body, MAX_BODY_CHARS);
        let fallback_payload = GitHubReviewRequest {
            body: folded_body.clone(),
            event: payload.event.clone(),
            comments: Vec::new(),
        };
        if let Ok(f_resp) = self
            .client
            .post(&reviews_url)
            .headers(self.headers())
            .json(&fallback_payload)
            .send()
            .await
            && f_resp.status().is_success()
        {
            report.posted = true;
            report.inline_comments = 0;
            report.note = Some(format!(
                "inline placement rejected (HTTP {status}); findings were listed in the summary instead"
            ));
            return Ok(report);
        }

        // Fallback 2: plain conversation comment.
        let issue_url = format!(
            "{}/repos/{owner}/{repo}/issues/{pull_number}/comments",
            self.api_base
        );
        if let Ok(c_resp) = self
            .client
            .post(&issue_url)
            .headers(self.headers())
            .json(&serde_json::json!({ "body": folded_body }))
            .send()
            .await
            && c_resp.status().is_success()
        {
            report.posted = true;
            report.inline_comments = 0;
            report.note = Some(format!(
                "review API rejected the payload (HTTP {status}); posted as a conversation comment instead"
            ));
            return Ok(report);
        }

        anyhow::bail!("GitHub API error while publishing the review: HTTP {status} - {err_text}")
    }

    /// Repository context for the review: metadata, README, engineering guidelines and
    /// the file tree (used to detect i18n, shared components and architecture patterns).
    pub async fn fetch_repo_context(
        &self,
        owner: &str,
        repo: &str,
    ) -> crate::repo_context::RepoContext {
        let mut ctx = crate::repo_context::RepoContext {
            owner: owner.to_string(),
            repo: repo.to_string(),
            ..Default::default()
        };
        if self.token.is_none() {
            return ctx;
        }

        let repo_url = format!("{}/repos/{owner}/{repo}", self.api_base);
        if let Ok(resp) = self
            .client
            .get(&repo_url)
            .headers(self.headers())
            .send()
            .await
            && resp.status().is_success()
            && let Ok(data) = resp.json::<serde_json::Value>().await
        {
            ctx.description = data["description"].as_str().map(str::to_string);
            ctx.primary_language = data["language"].as_str().map(str::to_string);
            if let Some(topics) = data["topics"].as_array() {
                ctx.topics = topics
                    .iter()
                    .filter_map(|t| t.as_str().map(str::to_string))
                    .collect();
            }
        }

        let raw_accept =
            reqwest::header::HeaderValue::from_static("application/vnd.github.raw+json");
        let readme_url = format!("{}/repos/{owner}/{repo}/readme", self.api_base);
        let mut readme_headers = self.headers();
        readme_headers.insert(reqwest::header::ACCEPT, raw_accept.clone());
        if let Ok(resp) = self
            .client
            .get(&readme_url)
            .headers(readme_headers)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(text) = resp.text().await
        {
            ctx.readme_summary = Some(text.chars().take(2_500).collect());
        }

        for candidate in [
            ".altanix.yml",
            "CLAUDE.md",
            "AGENTS.md",
            ".cursorrules",
            "CONTRIBUTING.md",
        ] {
            let guide_url = format!(
                "{}/repos/{owner}/{repo}/contents/{candidate}",
                self.api_base
            );
            let mut guide_headers = self.headers();
            guide_headers.insert(reqwest::header::ACCEPT, raw_accept.clone());
            if let Ok(resp) = self
                .client
                .get(&guide_url)
                .headers(guide_headers)
                .send()
                .await
                && resp.status().is_success()
                && let Ok(text) = resp.text().await
            {
                let trimmed: String = text.chars().take(1_800).collect();
                ctx.custom_guidelines = Some(format!("[File: {candidate}]\n{trimmed}"));
                break;
            }
        }

        let tree_url = format!(
            "{}/repos/{owner}/{repo}/git/trees/HEAD?recursive=1",
            self.api_base
        );
        if let Ok(resp) = self
            .client
            .get(&tree_url)
            .headers(self.headers())
            .send()
            .await
            && resp.status().is_success()
            && let Ok(tree_json) = resp.json::<serde_json::Value>().await
            && let Some(entries) = tree_json["tree"].as_array()
        {
            let paths: Vec<String> = entries
                .iter()
                .filter(|e| e["type"].as_str() == Some("blob"))
                .filter_map(|e| e["path"].as_str().map(str::to_string))
                .take(1_500)
                .collect();
            ctx.populate_conventions_from_paths(&paths);
        }
        ctx
    }
}

/// Stable short signature of a comment body used for duplicate detection.
/// A label to create (if missing) and apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelSpec {
    pub name: String,
    pub color: String,
    pub description: String,
}

impl LabelSpec {
    /// Size labels in the style of `size/S`; colours darken with size.
    pub fn size(name: &str) -> Self {
        let color = match name {
            "size/XS" => "c2e0c6",
            "size/S" => "7fd4a0",
            "size/M" => "fbca04",
            "size/L" => "f0883e",
            _ => "d73a4a",
        };
        Self {
            name: name.to_string(),
            color: color.to_string(),
            description: "Pull request size (changed lines), set by Altanix".to_string(),
        }
    }

    /// One label per finding category, `altanix:security` style.
    pub fn category(category: &CommentCategory) -> Self {
        let (name, color) = match category {
            CommentCategory::Security => ("altanix:security", "b60205"),
            CommentCategory::Concurrency => ("altanix:concurrency", "e36209"),
            CommentCategory::Performance => ("altanix:performance", "0e8a16"),
            CommentCategory::Bug | CommentCategory::LogicError => ("altanix:bug", "fbca04"),
            CommentCategory::DataScaleRisk => ("altanix:data-scale", "1d76db"),
            _ => ("altanix:design", "5319e7"),
        };
        Self {
            name: name.to_string(),
            color: color.to_string(),
            description: format!("Altanix found {} issues", category.as_str().to_lowercase()),
        }
    }
}

pub const DESCRIPTION_START: &str = "<!-- altanix-summary:start -->";
pub const DESCRIPTION_END: &str = "<!-- altanix-summary:end -->";

/// Inserts or replaces the marked Altanix section at the end of a description.
pub fn replace_description_section(body: &str, section_markdown: &str) -> String {
    let block = format!(
        "{DESCRIPTION_START}\n{}\n{DESCRIPTION_END}",
        section_markdown.trim()
    );
    if let (Some(start), Some(end)) = (body.find(DESCRIPTION_START), body.find(DESCRIPTION_END)) {
        let end = end + DESCRIPTION_END.len();
        if start < end {
            return format!("{}{block}{}", &body[..start], &body[end..]);
        }
    }
    if body.trim().is_empty() {
        block
    } else {
        format!("{}\n\n{block}", body.trim_end())
    }
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// GitHub rejects review and comment bodies above 65,536 characters. Bodies are
/// capped below that with a pointer to the full report.
const MAX_BODY_CHARS: usize = 60_000;

fn cap_body(body: String, limit: usize) -> String {
    if body.chars().count() <= limit {
        return body;
    }
    let trailer = "\n\n…\n\n_(truncated: the complete review is in the JSON and SARIF reports)_";
    let keep = limit.saturating_sub(trailer.chars().count());
    let mut cut: String = body.chars().take(keep).collect();
    cut.push_str(trailer);
    cut
}

fn signature(body: &str) -> String {
    body.replace(INLINE_MARKER, "")
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("<sub>"))
        .unwrap_or("")
        .chars()
        .take(60)
        .collect()
}

fn first_line(body: &str) -> String {
    body.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .trim_start_matches('#')
        .trim()
        .to_string()
}

/// One file of the pull request files API as a `git diff` section.
fn synthesize_file_diff(file: &serde_json::Value) -> String {
    let new_path = file["filename"].as_str().unwrap_or_default();
    let status = file["status"].as_str().unwrap_or("modified");
    let old_path = file["previous_filename"].as_str().unwrap_or(new_path);
    let mut out = format!("diff --git a/{old_path} b/{new_path}\n");
    match status {
        "added" => out.push_str("new file mode 100644\n"),
        "removed" => out.push_str("deleted file mode 100644\n"),
        "renamed" => out.push_str(&format!("rename from {old_path}\nrename to {new_path}\n")),
        _ => {}
    }
    match file["patch"].as_str().filter(|p| !p.trim().is_empty()) {
        Some(patch) => {
            let old_header = if status == "added" {
                "/dev/null".to_string()
            } else {
                format!("a/{old_path}")
            };
            let new_header = if status == "removed" {
                "/dev/null".to_string()
            } else {
                format!("b/{new_path}")
            };
            out.push_str(&format!("--- {old_header}\n+++ {new_header}\n"));
            out.push_str(patch);
            if !patch.ends_with('\n') {
                out.push('\n');
            }
        }
        None if status == "renamed" => {}
        None => out.push_str(&format!(
            "Binary files a/{old_path} and b/{new_path} differ\n"
        )),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CommentCategory, FindingSource, InlineComment, PrSummary};

    fn review(severity: Severity) -> PullRequestReviewOutput {
        PullRequestReviewOutput {
            pr_summary: PrSummary {
                walkthrough: "w".into(),
                key_changes: vec![],
                modifications: vec![],
                changes_table: vec![],
                risk_score: 5,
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
            inline_comments: vec![InlineComment {
                file_path: "src/a.rs".into(),
                start_line: 3,
                end_line: 3,
                category: CommentCategory::Bug,
                severity,
                confidence_score: 0.9,
                cwe_id: None,
                cve_or_ghsa_id: None,
                reasoning_chain: "r".into(),
                comment_body: "### Title\nbody".into(),
                suggested_code_replacement: Some("fixed();".into()),
                source: FindingSource::Llm,
            }],
            docstrings_to_add: vec![],
            generated_tests: vec![],
        }
    }

    #[tokio::test]
    async fn dry_run_without_token_prepares_payload_and_event() {
        let client = GitHubClient::with_api_base(None, "http://127.0.0.1:9");
        let opts = PublishOptions {
            language: "en",
            min_confidence: 0.8,
            request_changes_on: Some(Severity::High),
            bot_mention: None,
            include_tests: false,
            dry_run: true,
            head_sha: None,
            approve_on_clean: false,
        };
        let report = client
            .publish_review("o", "r", 1, &review(Severity::Critical), None, &opts)
            .await
            .unwrap();
        assert!(!report.posted);
        assert_eq!(report.inline_comments, 1);
        assert_eq!(report.event, "REQUEST_CHANGES");

        let report = client
            .publish_review("o", "r", 1, &review(Severity::Medium), None, &opts)
            .await
            .unwrap();
        assert_eq!(report.event, "COMMENT");
        let mut no_rc = opts.clone();
        no_rc.request_changes_on = None;
        let report = client
            .publish_review("o", "r", 1, &review(Severity::Critical), None, &no_rc)
            .await
            .unwrap();
        assert_eq!(report.event, "COMMENT");
    }

    fn opts() -> PublishOptions<'static> {
        PublishOptions {
            language: "en",
            min_confidence: 0.8,
            request_changes_on: Some(Severity::High),
            bot_mention: None,
            include_tests: false,
            dry_run: false,
            head_sha: None,
            approve_on_clean: false,
        }
    }

    fn route_defaults(
        req: &crate::test_support::RecordedRequest,
    ) -> Option<crate::test_support::MockResponse> {
        use crate::test_support::MockResponse;
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/pulls/1/reviews") => Some(MockResponse::json(200, "[]")),
            ("GET", p) if p.contains("/pulls/1/comments") => Some(MockResponse::json(200, "[]")),
            _ => None,
        }
    }

    #[tokio::test]
    async fn publishes_one_review_with_inline_comments_and_marker() {
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| {
            route_defaults(req).unwrap_or_else(|| match (req.method.as_str(), req.path.as_str()) {
                ("POST", p) if p.ends_with("/pulls/1/reviews") => MockResponse::json(
                    200,
                    r#"{"id": 1, "html_url": "https://github.com/o/r/pull/1#pullrequestreview-1"}"#,
                ),
                _ => MockResponse::json(404, "{}"),
            })
        })
        .await;
        let client = GitHubClient::with_api_base(Some("tok".into()), server.base_url.clone());
        let report = client
            .publish_review("o", "r", 1, &review(Severity::Critical), None, &opts())
            .await
            .unwrap();
        assert!(report.posted);
        assert_eq!(report.inline_comments, 1);
        assert_eq!(report.event, "REQUEST_CHANGES");
        assert_eq!(
            report.review_url.as_deref(),
            Some("https://github.com/o/r/pull/1#pullrequestreview-1")
        );

        let post = server
            .requests()
            .into_iter()
            .find(|r| r.method == "POST")
            .expect("review POST");
        assert_eq!(post.header("authorization"), Some("Bearer tok"));
        let body = post.json();
        assert_eq!(body["event"], "REQUEST_CHANGES");
        assert_eq!(body["comments"][0]["path"], "src/a.rs");
        assert_eq!(body["comments"][0]["line"], 3);
        assert_eq!(body["comments"][0]["side"], "RIGHT");
        let inline = body["comments"][0]["body"].as_str().unwrap();
        assert!(inline.contains(INLINE_MARKER) && inline.contains("```suggestion"));
        assert!(body["body"].as_str().unwrap().contains(REVIEW_MARKER));
    }

    #[tokio::test]
    async fn rejected_inline_placement_falls_back_to_a_folded_summary() {
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| {
            route_defaults(req).unwrap_or_else(|| {
                let has_inline = req.json()["comments"].as_array().is_some_and(|c| !c.is_empty());
                match (req.method.as_str(), req.path.as_str()) {
                    ("POST", p) if p.ends_with("/pulls/1/reviews") && has_inline => MockResponse::json(
                        422,
                        r#"{"message":"Unprocessable Entity","errors":["Pull request review thread line must be part of the diff"]}"#,
                    ),
                    ("POST", p) if p.ends_with("/pulls/1/reviews") => MockResponse::json(200, r#"{"id": 2}"#),
                    _ => MockResponse::json(404, "{}"),
                }
            })
        })
        .await;
        let client = GitHubClient::with_api_base(Some("tok".into()), server.base_url.clone());
        let report = client
            .publish_review("o", "r", 1, &review(Severity::High), None, &opts())
            .await
            .unwrap();
        assert!(report.posted);
        assert_eq!(report.inline_comments, 0);
        assert!(
            report
                .note
                .as_deref()
                .unwrap()
                .contains("inline placement rejected")
        );
        let posts: Vec<_> = server
            .requests()
            .into_iter()
            .filter(|r| r.method == "POST")
            .collect();
        assert_eq!(posts.len(), 2);
        let folded = posts[1].json();
        assert!(folded["comments"].as_array().unwrap().is_empty());
        assert!(
            folded["body"]
                .as_str()
                .unwrap()
                .contains("inline placement rejected by GitHub")
        );
        assert!(
            folded["body"]
                .as_str()
                .unwrap()
                .contains("| `src/a.rs` | 3 |")
        );
    }

    #[tokio::test]
    async fn read_only_token_is_reported_not_fatal() {
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| {
            route_defaults(req).unwrap_or_else(|| {
                MockResponse::json(
                    403,
                    r#"{"message":"Resource not accessible by integration"}"#,
                )
            })
        })
        .await;
        let client = GitHubClient::with_api_base(Some("tok".into()), server.base_url.clone());
        let report = client
            .publish_review("o", "r", 1, &review(Severity::High), None, &opts())
            .await
            .unwrap();
        assert!(!report.posted);
        assert!(report.note.as_deref().unwrap().contains("write access"));
    }

    #[tokio::test]
    async fn existing_review_is_updated_in_place_and_duplicates_skipped() {
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| match (req.method.as_str(), req.path.as_str()) {
            ("GET", p) if p.ends_with("/pulls/1/reviews") => MockResponse::json(
                200,
                r#"[{"id": 77, "user": {"login": "github-actions[bot]"}, "body": "<!-- altanix-review -->\n## old"}]"#,
            ),
            ("GET", p) if p.contains("/pulls/1/comments") => MockResponse::json(
                200,
                r#"[{"user": {"login": "github-actions[bot]"}, "path": "src/a.rs", "line": 3, "body": "<!-- altanix-inline -->\n### Title\nbody\n<sub>HIGH</sub>"}]"#,
            ),
            ("PUT", p) if p.ends_with("/pulls/1/reviews/77") => MockResponse::json(200, r#"{"id": 77}"#),
            _ => MockResponse::json(500, r#"{"error":"unexpected call"}"#),
        })
        .await;
        let client = GitHubClient::with_api_base(Some("tok".into()), server.base_url.clone());
        let report = match client
            .publish_review("o", "r", 1, &review(Severity::High), None, &opts())
            .await
        {
            Ok(report) => report,
            Err(e) => panic!(
                "{e}; requests: {:?}",
                server
                    .requests()
                    .iter()
                    .map(|r| format!("{} {}", r.method, r.path))
                    .collect::<Vec<_>>()
            ),
        };
        assert!(report.posted);
        assert!(report.updated_in_place);
        assert_eq!(report.skipped_duplicates, 1);
        assert_eq!(report.inline_comments, 0);
        assert!(
            server
                .requests()
                .iter()
                .any(|r| r.method == "PUT" && r.path.ends_with("/reviews/77"))
        );
        assert!(
            !server.requests().iter().any(|r| r.method == "POST"),
            "nothing new to post"
        );
    }

    #[test]
    fn signature_ignores_marker_and_footer() {
        assert_eq!(
            signature("<!-- altanix-inline -->\n### Title\nbody\n<sub>x</sub>"),
            "### Title"
        );
        assert_eq!(signature("<sub>only footer</sub>"), "");
    }

    #[tokio::test]
    async fn incremental_helpers_read_the_previous_head_and_the_changed_files() {
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| {
            if req.path.starts_with("/repos/o/r/pulls/5/reviews") {
                return MockResponse::json(
                    200,
                    r#"[{"id":1,"user":{"login":"github-actions[bot]"},"body":"<!-- altanix-review -->\n<!-- altanix-head: 1111111aaaaaaa -->\n## old"},{"id":2,"user":{"login":"human"},"body":"LGTM"},{"id":3,"user":{"login":"github-actions[bot]"},"body":"<!-- altanix-review -->\n<!-- altanix-head: 2222222bbbbbbb -->\n## newer"}]"#,
                );
            }
            if req.path.starts_with("/repos/o/r/compare/2222222bbbbbbb...3333333ccccccc") {
                return MockResponse::json(
                    200,
                    r#"{"files":[{"filename":"src/a.rs","status":"modified"},{"filename":"src/new.rs","previous_filename":"src/old.rs","status":"renamed"}]}"#,
                );
            }
            MockResponse::json(404, "{}")
        })
        .await;
        let client = GitHubClient::with_api_base(Some("t".into()), server.base_url.clone());
        assert_eq!(
            client.last_review_head("o", "r", 5).await.as_deref(),
            Some("2222222bbbbbbb")
        );
        let files = client
            .files_changed_between("o", "r", "2222222bbbbbbb", "3333333ccccccc")
            .await
            .unwrap();
        assert_eq!(files, vec!["src/a.rs", "src/new.rs", "src/old.rs"]);
    }

    #[tokio::test]
    async fn resolved_earlier_comments_are_listed_and_the_head_is_recorded() {
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", p) if p.starts_with("/repos/o/r/pulls/5/reviews") => MockResponse::json(200, "[]"),
                ("GET", p) if p.starts_with("/repos/o/r/pulls/5/comments") => MockResponse::json(
                    200,
                    r#"[{"user":{"login":"github-actions[bot]"},"path":"src/gone.rs","line":9,"body":"<!-- altanix-inline -->\n### Old problem\nfixed now\n<sub>HIGH</sub>"},{"user":{"login":"github-actions[bot]"},"path":"src/a.rs","line":3,"body":"<!-- altanix-inline -->\n### Title\nbody\n<sub>HIGH</sub>"}]"#,
                ),
                ("POST", "/repos/o/r/pulls/5/reviews") => MockResponse::json(200, r#"{"id": 90, "html_url": "https://x/review/90"}"#),
                _ => MockResponse::json(404, r#"{"message":"not mocked"}"#),
            }
        })
        .await;
        let client = GitHubClient::with_api_base(Some("t".into()), server.base_url.clone());
        let mut opts = opts();
        opts.head_sha = Some("3333333ccccccc");
        let report = client
            .publish_review("o", "r", 5, &review(Severity::High), None, &opts)
            .await
            .unwrap();
        assert_eq!(
            report.resolved_since_last, 1,
            "src/gone.rs:9 has no finding any more"
        );
        assert_eq!(
            report.skipped_duplicates, 1,
            "src/a.rs:3 is still reported and already posted"
        );
        let posted = server
            .requests()
            .into_iter()
            .find(|r| r.method == "POST")
            .expect("review posted");
        let body = posted.json()["body"].as_str().unwrap().to_string();
        assert!(
            body.contains("<!-- altanix-head: 3333333ccccccc -->"),
            "{body}"
        );
        assert!(
            body.contains("Resolved since the previous review (1)"),
            "{body}"
        );
        assert!(body.contains("`src/gone.rs:9`"), "{body}");
    }

    #[test]
    fn description_section_is_inserted_once_and_replaced_in_place() {
        let first = replace_description_section("Author text", "## Summary\nv1");
        assert!(first.starts_with("Author text\n\n<!-- altanix-summary:start -->"));
        assert!(first.ends_with(DESCRIPTION_END));
        let second =
            replace_description_section(&format!("{first}\n\nTrailing note"), "## Summary\nv2");
        assert_eq!(second.matches(DESCRIPTION_START).count(), 1);
        assert!(second.contains("v2") && !second.contains("v1"));
        assert!(second.contains("Trailing note"), "{second}");
        assert_eq!(
            replace_description_section("", "x"),
            "<!-- altanix-summary:start -->\nx\n<!-- altanix-summary:end -->"
        );
        assert_eq!(urlencode("size/XS"), "size%2FXS");
    }

    #[tokio::test]
    async fn clean_reviews_can_approve_and_labels_are_applied() {
        use crate::test_support::{MockResponse, MockServer};
        let server =
            MockServer::with_responder(|req, _| match (req.method.as_str(), req.path.as_str()) {
                ("GET", p) if p.starts_with("/repos/o/r/pulls/5/reviews") => {
                    MockResponse::json(200, "[]")
                }
                ("GET", p) if p.starts_with("/repos/o/r/pulls/5/comments") => {
                    MockResponse::json(200, "[]")
                }
                ("POST", "/repos/o/r/pulls/5/reviews") => {
                    MockResponse::json(200, r#"{"id": 91, "html_url": "https://x/review/91"}"#)
                }
                ("POST", "/repos/o/r/labels") => {
                    MockResponse::json(422, r#"{"errors":[{"code":"already_exists"}]}"#)
                }
                ("GET", "/repos/o/r/issues/5/labels") => {
                    MockResponse::json(200, r#"[{"name":"size/XL"},{"name":"bug"}]"#)
                }
                ("DELETE", p) if p.starts_with("/repos/o/r/issues/5/labels/") => {
                    MockResponse::json(200, "[]")
                }
                ("POST", "/repos/o/r/issues/5/labels") => MockResponse::json(200, "[]"),
                _ => MockResponse::json(404, r#"{"message":"not mocked"}"#),
            })
            .await;
        let client = GitHubClient::with_api_base(Some("t".into()), server.base_url.clone());
        let mut opts = opts();
        opts.approve_on_clean = true;
        let report = client
            .publish_review("o", "r", 5, &review(Severity::Low), None, &opts)
            .await
            .unwrap();
        assert_eq!(
            report.event, "APPROVE",
            "a LOW finding does not block approval"
        );
        let report = client
            .publish_review("o", "r", 5, &review(Severity::Medium), None, &opts)
            .await
            .unwrap();
        assert_eq!(report.event, "COMMENT", "a MEDIUM finding blocks approval");
        let report = client
            .publish_review("o", "r", 5, &review(Severity::High), None, &opts)
            .await
            .unwrap();
        assert_eq!(
            report.event, "REQUEST_CHANGES",
            "HIGH meets the request-changes threshold"
        );

        let n = client
            .apply_labels(
                "o",
                "r",
                5,
                &[
                    LabelSpec::size("size/S"),
                    LabelSpec::category(&CommentCategory::Security),
                ],
            )
            .await
            .unwrap();
        assert_eq!(n, 2);
        let deleted: Vec<String> = server
            .requests()
            .into_iter()
            .filter(|r| r.method == "DELETE")
            .map(|r| r.path)
            .collect();
        assert_eq!(
            deleted,
            vec!["/repos/o/r/issues/5/labels/size%2FXL"],
            "only the stale size label goes"
        );
        let applied = server
            .requests()
            .into_iter()
            .find(|r| r.method == "POST" && r.path == "/repos/o/r/issues/5/labels")
            .unwrap();
        assert_eq!(
            applied.json()["labels"],
            serde_json::json!(["size/S", "altanix:security"])
        );
    }

    #[test]
    fn bodies_are_capped_below_the_github_limit() {
        assert_eq!(cap_body("short".to_string(), 100), "short");
        let long = "é".repeat(70_000);
        let capped = cap_body(long, MAX_BODY_CHARS);
        assert!(capped.chars().count() <= MAX_BODY_CHARS);
        assert!(capped.ends_with("JSON and SARIF reports)_"));
        assert!(capped.starts_with("ééé"));
    }

    #[tokio::test]
    async fn oversized_pull_request_diff_is_rebuilt_from_the_files_api() {
        use crate::diff_parser::DiffParser;
        use crate::test_support::{MockResponse, MockServer};

        let server = MockServer::with_responder(|req, _| {
            if req.path == "/repos/o/r/pulls/5" {
                assert_eq!(req.header("accept"), Some("application/vnd.github.v3.diff"));
                return MockResponse::json(
                    406,
                    r#"{"message":"Sorry, the diff exceeded the maximum number of files (300)."}"#,
                );
            }
            if req.path.starts_with("/repos/o/r/pulls/5/files?per_page=100&page=1") {
                return MockResponse::json(
                    200,
                    serde_json::json!([
                        {"filename": "src/a.rs", "status": "modified",
                         "patch": "@@ -1,2 +1,3 @@\n fn main() {\n+    let x = 1;\n }"},
                        {"filename": "docs/new.md", "status": "added",
                         "patch": "@@ -0,0 +1 @@\n+# New"},
                        {"filename": "assets/logo.png", "status": "modified"},
                        {"filename": "src/new_name.rs", "previous_filename": "src/old_name.rs", "status": "renamed"},
                        {"filename": "src/gone.rs", "status": "removed",
                         "patch": "@@ -1 +0,0 @@\n-old"}
                    ])
                    .to_string(),
                );
            }
            panic!("unexpected request {} {}", req.method, req.path);
        })
        .await;

        let client = GitHubClient::with_api_base(Some("t".into()), server.base_url.clone());
        let diff = client.fetch_pr_diff("o", "r", 5).await.unwrap();
        let files = DiffParser::parse(&diff);
        let paths: Vec<&str> = files.iter().map(|f| f.new_path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "src/a.rs",
                "docs/new.md",
                "assets/logo.png",
                "src/new_name.rs",
                "src/gone.rs"
            ],
            "{diff}"
        );
        assert_eq!(files[0].added_lines(), 1);
        assert!(files[1].is_new);
        assert_eq!(files[1].added_lines(), 1);
        assert!(diff.contains("Binary files a/assets/logo.png and b/assets/logo.png differ"));
        assert_eq!(files[3].old_path, "src/old_name.rs");
        assert!(files[4].is_deleted);
        assert_eq!(
            server.request_count(),
            2,
            "one diff attempt, one files page"
        );
    }
}
