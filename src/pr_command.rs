//! `/altanix …` commands typed in pull request comments. GitHub Actions
//! delivers them as `issue_comment` events; the action runs `altanix
//! pr-command`, which reads the event payload and answers in the thread.
//!
//! Supported: `/altanix review [--no-verify] [--no-incremental] [--profile X]`,
//! `/altanix ask <question>`, `/altanix describe`, `/altanix help`.
//! `@altanix` works as a prefix too.

use crate::github::GitHubClient;
use crate::orchestrator::{LlmSettings, ReviewOrchestrator};
use crate::scan::{DiffSource, ScanRequest, description_section, run_scan, split_repo};
use anyhow::{Context, Result, anyhow, bail};
use std::path::PathBuf;
use tracing::{info, warn};

pub const ANSWER_MARKER: &str = "<!-- altanix-answer -->";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Review(Vec<String>),
    Ask(String),
    Describe,
    Help,
}

/// The command in a comment body, if its first non-empty line addresses Altanix.
pub fn parse_command(body: &str) -> Option<Command> {
    let line = body.lines().map(str::trim).find(|l| !l.is_empty())?;
    let lower = line.to_ascii_lowercase();
    let rest = ["/altanix", "@altanix-bot", "@altanix"]
        .iter()
        .find_map(|p| lower.strip_prefix(p).map(|_| line[p.len()..].trim()))?;
    let mut words = rest.split_whitespace();
    let verb = words.next().unwrap_or("").to_ascii_lowercase();
    Some(match verb.as_str() {
        "review" | "rereview" | "re-review" => Command::Review(words.map(str::to_string).collect()),
        "ask" | "explain" | "question" => {
            let question = rest[verb.len()..].trim().trim_start_matches(':').trim();
            if question.is_empty() {
                Command::Help
            } else {
                Command::Ask(question.to_string())
            }
        }
        "describe" | "summary" | "summarize" | "summarise" => Command::Describe,
        _ => Command::Help,
    })
}

/// What the `issue_comment` event payload tells us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentEvent {
    pub repo: String,
    pub pr: u64,
    pub comment_id: u64,
    pub body: String,
    pub author: String,
}

pub fn parse_event(event: &serde_json::Value) -> Result<CommentEvent> {
    if event["issue"]["pull_request"].is_null() {
        bail!("the comment is on an issue, not a pull request");
    }
    let repo = event["repository"]["full_name"]
        .as_str()
        .ok_or_else(|| anyhow!("event has no repository.full_name"))?
        .to_string();
    let pr = event["issue"]["number"]
        .as_u64()
        .ok_or_else(|| anyhow!("event has no issue.number"))?;
    Ok(CommentEvent {
        repo,
        pr,
        comment_id: event["comment"]["id"].as_u64().unwrap_or(0),
        body: event["comment"]["body"].as_str().unwrap_or("").to_string(),
        author: event["comment"]["user"]["login"]
            .as_str()
            .unwrap_or("someone")
            .to_string(),
    })
}

pub const HELP: &str = "**Altanix commands** (type one as a comment):\n\n\
- `/altanix review` — review the pull request again (`--no-verify`, `--no-incremental`, `--profile strict|balanced|relaxed`)\n\
- `/altanix ask <question>` — answer a question about this change, with file:line citations\n\
- `/altanix describe` — refresh the Altanix summary section of the description\n\
- `/altanix help` — this message";

/// Runs a command from `GITHUB_EVENT_PATH` (or `event_file`); returns the exit code.
pub async fn run(
    cwd: PathBuf,
    event_file: Option<PathBuf>,
    token: Option<String>,
    quiet: bool,
) -> Result<i32> {
    let path = event_file
        .or_else(|| std::env::var_os("GITHUB_EVENT_PATH").map(PathBuf::from))
        .ok_or_else(|| {
            anyhow!("no event payload: pass --event-file or run inside GitHub Actions")
        })?;
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("cannot read event payload {}", path.display()))?;
    let event: serde_json::Value =
        serde_json::from_str(&text).context("event payload is not JSON")?;
    let ev = parse_event(&event)?;
    let Some(command) = parse_command(&ev.body) else {
        info!("comment does not address Altanix; nothing to do");
        return Ok(0);
    };
    let gh = GitHubClient::new(token.clone());
    if !gh.has_token() {
        bail!("a GitHub token is required to answer in the pull request (GITHUB_TOKEN)");
    }
    let (owner, name) = split_repo(&ev.repo)?;
    let _ = gh
        .add_comment_reaction(owner, name, ev.comment_id, "eyes")
        .await;
    let language = std::env::var("ALTANIX_LANGUAGE")
        .ok()
        .filter(|l| !l.trim().is_empty())
        .unwrap_or_else(|| "en".to_string());

    match command {
        Command::Help => {
            gh.post_pr_comment(owner, name, ev.pr, HELP).await?;
            Ok(0)
        }
        Command::Review(args) => {
            let mut req = ScanRequest::new(cwd);
            req.source = DiffSource::GitHub;
            req.repo = Some(ev.repo.clone());
            req.pr = Some(ev.pr);
            req.github_token = token;
            req.publish = true;
            req.quiet = quiet;
            req.title = Some(format!("{}#{}", ev.repo, ev.pr));
            apply_safe_args(&mut req, &args);
            let outcome = Box::pin(run_scan(req)).await?;
            let _ = gh
                .add_comment_reaction(owner, name, ev.comment_id, "rocket")
                .await;
            Ok(outcome.exit_code())
        }
        Command::Ask(question) => {
            let orchestrator = orchestrator_from_env();
            match answer(&gh, &orchestrator, &ev, &question, &language).await {
                Ok(()) => {
                    let _ = gh
                        .add_comment_reaction(owner, name, ev.comment_id, "rocket")
                        .await;
                    Ok(0)
                }
                Err(e) => {
                    warn!(error = %e, "could not answer the question");
                    let _ = gh
                        .post_pr_comment(
                            owner,
                            name,
                            ev.pr,
                            &format!("{ANSWER_MARKER}\n⚠️ Altanix could not answer: {e}"),
                        )
                        .await;
                    let _ = gh
                        .add_comment_reaction(owner, name, ev.comment_id, "confused")
                        .await;
                    Ok(0)
                }
            }
        }
        Command::Describe => {
            let mut req = ScanRequest::new(cwd);
            req.source = DiffSource::GitHub;
            req.repo = Some(ev.repo.clone());
            req.pr = Some(ev.pr);
            req.github_token = token;
            req.publish = false;
            req.quiet = true;
            req.triage_only = true;
            let out_dir = std::env::temp_dir().join(format!("altanix-describe-{}", ev.pr));
            req.output_json = out_dir.join("review.json");
            req.title = Some(format!("{}#{}", ev.repo, ev.pr));
            let outcome = Box::pin(run_scan(req)).await?;
            let section = description_section(&outcome.review);
            gh.update_pr_description(owner, name, ev.pr, &section)
                .await?;
            let _ = std::fs::remove_dir_all(out_dir);
            let _ = gh
                .add_comment_reaction(owner, name, ev.comment_id, "rocket")
                .await;
            Ok(0)
        }
    }
}

/// Only harmless review switches may come from a comment; anything else is ignored.
fn apply_safe_args(req: &mut ScanRequest, args: &[String]) {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--no-verify" => req.no_verify = true,
            "--no-incremental" | "--full" => req.no_incremental = true,
            "--no-cache" => req.no_cache = true,
            "--profile" => req.profile = iter.next().cloned(),
            other if other.starts_with("--profile=") => {
                req.profile = Some(other["--profile=".len()..].to_string())
            }
            other => warn!(arg = other, "ignoring argument from the comment"),
        }
    }
}

fn orchestrator_from_env() -> ReviewOrchestrator {
    let gemini = std::env::var("GEMINI_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    let mock = std::env::var("ALTANIX_MOCK").is_ok_and(|v| v == "1" || v == "true");
    let prompts_dir = std::env::var("ALTANIX_PROMPTS_DIR")
        .ok()
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from);
    ReviewOrchestrator::with_settings(prompts_dir, LlmSettings::from_env(gemini, mock))
}

/// Fetches the diff, asks the model and posts the answer as a comment.
pub async fn answer(
    gh: &GitHubClient,
    orchestrator: &ReviewOrchestrator,
    ev: &CommentEvent,
    question: &str,
    language: &str,
) -> Result<()> {
    let (owner, name) = split_repo(&ev.repo)?;
    let diff = gh.fetch_pr_diff(owner, name, ev.pr).await?;
    let answer = orchestrator
        .answer_question(&diff, question, language)
        .await?;
    let body = format!(
        "{ANSWER_MARKER}\n> **@{} asked:** {}\n\n{}\n\n<sub>Answered by Altanix from the pull request diff.</sub>",
        ev.author,
        question.trim(),
        answer.trim()
    );
    gh.post_pr_comment(owner, name, ev.pr, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_parsed_from_the_first_line() {
        assert_eq!(
            parse_command("/altanix ask What does the retry loop do?"),
            Some(Command::Ask("What does the retry loop do?".into()))
        );
        assert_eq!(
            parse_command("\n\n@altanix review --no-verify --profile strict\nthanks"),
            Some(Command::Review(vec![
                "--no-verify".into(),
                "--profile".into(),
                "strict".into()
            ]))
        );
        assert_eq!(parse_command("/ALTANIX describe"), Some(Command::Describe));
        assert_eq!(parse_command("/altanix"), Some(Command::Help));
        assert_eq!(parse_command("/altanix ask"), Some(Command::Help));
        assert_eq!(parse_command("/altanix dance"), Some(Command::Help));
        assert_eq!(parse_command("LGTM, merging"), None);
        assert_eq!(
            parse_command("see /altanix later"),
            None,
            "must be a prefix"
        );
    }

    #[test]
    fn events_are_parsed_and_issues_are_rejected() {
        let ev = parse_event(&serde_json::json!({
            "issue": {"number": 7, "pull_request": {"url": "x"}},
            "comment": {"id": 99, "body": "/altanix help", "user": {"login": "maciej"}},
            "repository": {"full_name": "o/r"}
        }))
        .unwrap();
        assert_eq!(
            (ev.repo.as_str(), ev.pr, ev.comment_id, ev.author.as_str()),
            ("o/r", 7, 99, "maciej")
        );
        assert!(
            parse_event(
                &serde_json::json!({"issue": {"number": 1}, "repository": {"full_name": "o/r"}})
            )
            .is_err()
        );
    }

    #[test]
    fn only_safe_arguments_are_taken_from_comments() {
        let mut req = ScanRequest::new(PathBuf::from("."));
        apply_safe_args(
            &mut req,
            &[
                "--no-verify".into(),
                "--profile=relaxed".into(),
                "--prompts-dir".into(),
                "/etc".into(),
            ],
        );
        assert!(req.no_verify);
        assert_eq!(req.profile.as_deref(), Some("relaxed"));
        assert!(req.prompts_dir.is_none(), "unknown switches are ignored");
    }

    #[tokio::test]
    async fn ask_posts_a_cited_answer_in_the_thread() {
        use crate::orchestrator::LlmProvider;
        use crate::test_support::{MockResponse, MockServer};
        let server = MockServer::with_responder(|req, _| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/repos/o/r/pulls/7") => MockResponse::json(
                200,
                "diff --git a/src/api.rs b/src/api.rs\n--- a/src/api.rs\n+++ b/src/api.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() { a() }\n",
            ),
            ("POST", "/repos/o/r/issues/7/comments") => MockResponse::json(201, r#"{"id": 1}"#),
            _ => MockResponse::json(404, r#"{"message":"not mocked"}"#),
        })
        .await;
        let gh = GitHubClient::with_api_base(Some("t".into()), server.base_url.clone());
        let settings = LlmSettings {
            providers: vec![LlmProvider::Mock],
            ..LlmSettings::default()
        };
        let orchestrator =
            ReviewOrchestrator::with_settings(None, settings).with_graph_storage(None);
        let ev = CommentEvent {
            repo: "o/r".into(),
            pr: 7,
            comment_id: 5,
            body: "/altanix ask what changed?".into(),
            author: "maciej".into(),
        };
        answer(&gh, &orchestrator, &ev, "what changed?", "en")
            .await
            .unwrap();
        let posted = server
            .requests()
            .into_iter()
            .find(|r| r.method == "POST")
            .expect("comment posted");
        let body = posted.json()["body"].as_str().unwrap().to_string();
        assert!(body.starts_with(ANSWER_MARKER), "{body}");
        assert!(body.contains("@maciej asked:** what changed?"));
        assert!(body.contains("(mock)"), "{body}");
    }
}
