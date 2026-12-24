use anyhow::Result;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitLabWebhookPayload {
    pub object_kind: Option<String>,
    pub project: Option<GitLabProject>,
    pub object_attributes: Option<GitLabMrAttributes>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitLabProject {
    pub id: u64,
    pub path_with_namespace: Option<String>,
    pub web_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitLabMrAttributes {
    pub iid: u64,
    pub action: Option<String>,
    pub title: Option<String>,
    pub source_branch: Option<String>,
    pub target_branch: Option<String>,
    pub last_commit: Option<GitLabCommit>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct GitLabCommit {
    pub id: String,
}

/// Stałoczasowe porównanie tokenu `X-Gitlab-Token`
pub fn verify_gitlab_token(expected: &str, provided: Option<&str>) -> bool {
    let Some(token) = provided else {
        return false;
    };
    if expected.len() != token.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (a, b) in expected.as_bytes().iter().zip(token.as_bytes().iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Wyznacza bazowy URL instancji GitLab (wspiera gitlab.com oraz instancje Self-Hosted)
pub fn derive_gitlab_base_url(project_web_url: Option<&str>) -> String {
    if let Some(url) = project_web_url {
        if let Some(scheme_end) = url.find("://") {
            let after = &url[scheme_end + 3..];
            let host_end = after.find('/').unwrap_or(after.len());
            let host = &after[..host_end];
            if !host.is_empty() {
                return format!("{}://{}", &url[..scheme_end], host);
            }
        }
    }
    "https://gitlab.com".to_string()
}

/// Konwertuje odpowiedź GitLab `/merge_requests/:iid/changes` do standardowego unified diffu
pub fn gitlab_changes_to_unified_diff(changes: &[serde_json::Value]) -> String {
    let mut out = String::new();
    for ch in changes {
        let old_path = ch
            .get("old_path")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let new_path = ch
            .get("new_path")
            .and_then(|v| v.as_str())
            .unwrap_or(old_path);
        let diff_body = ch.get("diff").and_then(|v| v.as_str()).unwrap_or("");
        if diff_body.trim().is_empty() {
            continue;
        }
        out.push_str(&format!("diff --git a/{} b/{}\n", old_path, new_path));
        out.push_str(&format!("--- a/{}\n", old_path));
        out.push_str(&format!("+++ b/{}\n", new_path));
        out.push_str(diff_body);
        if !diff_body.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

pub struct GitLabClient {
    base_url: String,
    token: String,
    client: reqwest::Client,
}

impl GitLabClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        let raw = base_url.into();
        let clean = raw.trim_end_matches('/').trim_end_matches("/api/v4");
        Self {
            base_url: clean.to_string(),
            token: token.into(),
            client: reqwest::Client::new(),
        }
    }

    pub async fn fetch_mr_diff(&self, project_id: &str, mr_iid: u64) -> Result<String> {
        let encoded_project = project_id.replace('/', "%2F");
        let url = format!(
            "{}/api/v4/projects/{}/merge_requests/{}/changes",
            self.base_url, encoded_project, mr_iid
        );
        let resp = self
            .client
            .get(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let txt = resp.text().await.unwrap_or_default();
            anyhow::bail!("GitLab API error ({}): {}", status, txt);
        }
        let body: serde_json::Value = resp.json().await?;
        let changes = body
            .get("changes")
            .and_then(|v| v.as_array())
            .map(|a| a.as_slice())
            .unwrap_or(&[]);
        Ok(gitlab_changes_to_unified_diff(changes))
    }

    pub async fn post_mr_note(
        &self,
        project_id: &str,
        mr_iid: u64,
        body_markdown: &str,
    ) -> Result<()> {
        let encoded_project = project_id.replace('/', "%2F");
        let url = format!(
            "{}/api/v4/projects/{}/merge_requests/{}/notes",
            self.base_url, encoded_project, mr_iid
        );
        let resp = self
            .client
            .post(&url)
            .header("PRIVATE-TOKEN", &self.token)
            .json(&serde_json::json!({ "body": body_markdown }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            anyhow::bail!("GitLab post note error: {}", txt);
        }
        Ok(())
    }
}

pub fn generate_gitlab_ci_template() -> &'static str {
    r#"# .gitlab-ci.yml — Altanix Architectural Code Review, AI-Slop Guard & EU CRA/NIS2/DORA Gate
# Mode A: Altanix Cloud (set ALTANIX_API_KEY in GitLab CI/CD Variables)
# Mode B: 100% Air-Gapped / Self-Hosted LLM via Ollama or vLLM (set LLM_BASE_URL=http://ollama:11434/v1)

stages:
  - altanix_review

altanix_mr_gate:
  stage: altanix_review
  image: debian:bookworm-slim
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  before_script:
    - apt-get update -qq && apt-get install -y -qq curl git ca-certificates >/dev/null
    - curl -fsSL https://raw.githubusercontent.com/mysma-9403/altanix/main/install.sh | bash
    - export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  script:
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - altanix ai-guard --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - altanix compliance-report --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --html-output eu_compliance.html --output eu_compliance.json
    - |
      if [ -n "$GITLAB_TOKEN" ]; then
        altanix review-mr \
          --project-id "$CI_PROJECT_ID" \
          --mr "$CI_MERGE_REQUEST_IID" \
          --base-url "$CI_SERVER_URL" \
          --gitlab-token "$GITLAB_TOKEN" \
          --language "${ALTANIX_LANGUAGE:-en}" \
          --publish
      else
        altanix scan \
          --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" \
          --language "${ALTANIX_LANGUAGE:-en}" \
          --html-output altanix_review.html \
          --output altanix_review.json \
          --fail-on-critical
      fi
  artifacts:
    when: always
    paths:
      - eu_compliance.html
      - eu_compliance.json
      - altanix_review.html
      - altanix_review.json
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gitlab_token_verification_and_base_url() {
        assert!(verify_gitlab_token(
            "super-secret-token",
            Some("super-secret-token")
        ));
        assert!(!verify_gitlab_token(
            "super-secret-token",
            Some("wrong-secret-token")
        ));
        assert!(!verify_gitlab_token("super-secret-token", None));

        assert_eq!(
            derive_gitlab_base_url(Some(
                "https://gitlab.tecbakery.com/TecBakery/eJourney_mobile"
            )),
            "https://gitlab.tecbakery.com"
        );
        assert_eq!(derive_gitlab_base_url(None), "https://gitlab.com");
    }

    #[test]
    fn test_gitlab_changes_to_unified_diff() {
        let changes = vec![serde_json::json!({
            "old_path": "src/main.rs",
            "new_path": "src/main.rs",
            "diff": "@@ -1,1 +1,2 @@\n fn main() {}\n+let x = 1;"
        })];
        let diff = gitlab_changes_to_unified_diff(&changes);
        assert!(diff.contains("diff --git a/src/main.rs b/src/main.rs"));
        assert!(diff.contains("+let x = 1;"));
        let parsed = crate::diff_parser::DiffParser::parse(&diff);
        assert_eq!(parsed.len(), 1);
    }
}
