use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AiGuardKind {
    SlopsquattingTyposquat,
    SlopsquattingPhantomPackage,
    VacuousTest,
    SwallowedError,
    PlaceholderStub,
    HardcodedSecret,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiGuardFinding {
    pub file_path: String,
    pub line: usize,
    pub kind: AiGuardKind,
    pub severity: String,
    pub title: String,
    pub details: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiGuardReport {
    pub findings: Vec<AiGuardFinding>,
    pub checked_packages: usize,
    pub slopsquatting_alerts: usize,
    pub vacuous_tests: usize,
    pub risk_score: u8,
}

static CARGO_DEP_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*([a-zA-Z0-9_-]{2,})\s*=\s*(?:"|\{)"#).unwrap());
static NPM_DEP_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*"(@?[a-zA-Z0-9_./-]{2,})"\s*:\s*"[\^~0-9x*]"#).unwrap());
static PYPI_DEP_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*([a-zA-Z0-9_-]{2,})\s*(?:==|>=|<=|~=|!=|>|<|$)"#).unwrap());

/// Credential formats with a recognisable prefix or structure. Only `live`
/// Stripe keys count: test keys are routinely committed on purpose.
static SECRET_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
        ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{32,}\b"),
        ("OpenAI key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
        ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        ("Slack webhook", r"hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{20,}"),
        ("Stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b|\bwhsec_[A-Za-z0-9]{24,}\b"),
        ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36,}\b"),
        ("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
        ("private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
        ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        ("password or secret literal", r#"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']([^"'\s]{12,})["']"#),
    ]
    .into_iter()
    .map(|(name, re)| (name, Regex::new(re).unwrap()))
    .collect()
});

/// Lines that only look like credentials: placeholders, environment lookups
/// and the pattern definitions of secret scanners themselves.
static SECRET_PLACEHOLDER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)xxx|example|placeholder|your[_-]?(?:key|token|secret|password)|<[^<>]+>|changeme|change-me|dummy|redacted|\$\{|\{\{|process\.env|os\.environ|getenv|secrets\.|Regex::new|re\.compile|new RegExp|LazyLock",
    )
    .unwrap()
});

/// Masks every credential-looking value in `text` (see [`detect_secret`]) so the
/// text can be sent to a third-party model. For `password = "..."` style literals
/// only the quoted value is masked and the key name stays visible. Returns the
/// redacted text and the number of values masked.
pub fn redact_secrets(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if detect_secret(line).is_none() {
            out.push_str(line);
            continue;
        }
        let mut redacted = line.to_string();
        for (kind, re) in SECRET_PATTERNS.iter() {
            // Replace from the end so earlier byte offsets stay valid.
            let spans: Vec<(usize, usize)> = re
                .captures_iter(&redacted)
                .filter_map(|c| c.get(1).or_else(|| c.get(0)).map(|m| (m.start(), m.end())))
                .collect();
            for (start, end) in spans.into_iter().rev() {
                redacted.replace_range(start..end, &format!("[REDACTED:{kind}]"));
                count += 1;
            }
        }
        out.push_str(&redacted);
    }
    (out, count)
}

/// The kind of credential an added line appears to contain, if any.
pub fn detect_secret(text: &str) -> Option<&'static str> {
    if SECRET_PLACEHOLDER_REGEX.is_match(text) {
        return None;
    }
    SECRET_PATTERNS
        .iter()
        .find(|(_, re)| re.is_match(text))
        .map(|(name, _)| *name)
}
static VACUOUS_TEST_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(assert!\(\s*true\s*\)|assert_eq!\(\s*1\s*,\s*1\s*\)|expect\(\s*true\s*\)\.toBe\(\s*true\s*\)|expect\(\s*1\s*\)\.toBe\(\s*1\s*\)|\bassert\s+True\b|assertEqual\(\s*1\s*,\s*1\s*\))").unwrap()
});
static SWALLOWED_ERR_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(catch\s*\(\s*[a-zA-Z0-9_]*\s*\)\s*\{\s*\}|except(?:\s+[A-Za-z0-9_.,\s]+)?\s*:\s*pass\b)",
    )
    .unwrap()
});

const POPULAR_CRATES: &[&str] = &[
    "serde",
    "tokio",
    "reqwest",
    "axum",
    "clap",
    "anyhow",
    "tracing",
    "chrono",
    "sqlx",
    "uuid",
    "rand",
    "regex",
    "hyper",
    "serde_json",
    "thiserror",
    "futures",
    "tower",
    "tonic",
];

const POPULAR_NPM: &[&str] = &[
    "react",
    "express",
    "lodash",
    "axios",
    "typescript",
    "next",
    "tailwindcss",
    "zod",
    "prisma",
    "vite",
    "eslint",
    "jest",
];

const POPULAR_PYPI: &[&str] = &[
    "requests", "numpy", "pandas", "fastapi", "pydantic", "django", "flask", "torch", "scipy",
    "boto3", "pytest", "uvicorn",
];

pub struct AiCodeGuard;

impl AiCodeGuard {
    /// Classic Levenshtein distance for typosquatting detection
    pub fn levenshtein(a: &str, b: &str) -> usize {
        let a_chars: Vec<char> = a.chars().collect();
        let b_chars: Vec<char> = b.chars().collect();
        let n = a_chars.len();
        let m = b_chars.len();
        if n == 0 {
            return m;
        }
        if m == 0 {
            return n;
        }
        let mut prev: Vec<usize> = (0..=m).collect();
        let mut curr = vec![0usize; m + 1];
        for i in 1..=n {
            curr[0] = i;
            for j in 1..=m {
                let cost = if a_chars[i - 1] == b_chars[j - 1] {
                    0
                } else {
                    1
                };
                curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            }
            std::mem::swap(&mut prev, &mut curr);
        }
        prev[m]
    }

    /// Extracts newly added dependencies from package manifests in the diff: (ecosystem, pkg, file_path, line)
    pub fn extract_added_packages(files: &[FileDiff]) -> Vec<(String, String, String, usize)> {
        let mut pkgs = Vec::new();
        let mut seen = HashSet::new();

        for file in files {
            let p_lower = file.new_path.to_lowercase();
            let eco = if p_lower.ends_with("cargo.toml") {
                Some("crates.io")
            } else if p_lower.ends_with("package.json") {
                Some("npm")
            } else if p_lower.ends_with("requirements.txt") {
                Some("pypi")
            } else {
                None
            };

            let Some(ecosystem) = eco else {
                continue;
            };

            let mut in_deps_section = true;
            for hunk in &file.hunks {
                if ecosystem == "crates.io" && hunk.header_comment.trim_start().starts_with('[') {
                    in_deps_section = hunk.header_comment.contains("dependencies");
                }
                for line in &hunk.lines {
                    let trimmed = line.content.trim();
                    if ecosystem == "crates.io" && trimmed.starts_with('[') {
                        in_deps_section = trimmed.contains("dependencies");
                        continue;
                    }
                    if line.origin != '+' || !in_deps_section {
                        continue;
                    }
                    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                        continue;
                    }
                    let extracted = match ecosystem {
                        "crates.io" => CARGO_DEP_REGEX
                            .captures(&line.content)
                            .and_then(|c| c.get(1))
                            .map(|m| m.as_str().to_string())
                            .filter(|name| {
                                !matches!(
                                    name.as_str(),
                                    "name"
                                        | "version"
                                        | "edition"
                                        | "authors"
                                        | "description"
                                        | "license"
                                        | "path"
                                        | "git"
                                        | "branch"
                                        | "features"
                                        | "default-features"
                                        | "resolver"
                                        | "rust-version"
                                        | "readme"
                                        | "repository"
                                        | "homepage"
                                        | "documentation"
                                        | "default-run"
                                        | "publish"
                                        | "lto"
                                        | "opt-level"
                                )
                            }),
                        "npm" => NPM_DEP_REGEX
                            .captures(&line.content)
                            .and_then(|c| c.get(1))
                            .map(|m| m.as_str().to_string()),
                        "pypi" => PYPI_DEP_REGEX
                            .captures(&line.content)
                            .and_then(|c| c.get(1))
                            .map(|m| m.as_str().to_string()),
                        _ => None,
                    };

                    if let Some(pkg) = extracted {
                        let key = format!("{}:{}", ecosystem, pkg.to_lowercase());
                        if seen.insert(key) {
                            pkgs.push((
                                ecosystem.to_string(),
                                pkg,
                                file.new_path.clone(),
                                line.new_lineno.unwrap_or(1),
                            ));
                        }
                    }
                }
            }
        }

        pkgs
    }

    fn popular_list_for(ecosystem: &str) -> &'static [&'static str] {
        match ecosystem {
            "crates.io" => POPULAR_CRATES,
            "npm" => POPULAR_NPM,
            "pypi" => POPULAR_PYPI,
            _ => &[],
        }
    }

    /// Deterministic diff analysis for AI slop, vacuous tests and typosquatting
    pub fn analyze_diff(files: &[FileDiff]) -> AiGuardReport {
        let mut findings = Vec::new();
        let added_pkgs = Self::extract_added_packages(files);

        for (eco, pkg, file_path, line_no) in &added_pkgs {
            let pkg_lower = pkg.to_lowercase();
            if pkg_lower.len() >= 4 {
                let candidates = Self::popular_list_for(eco);
                if !candidates.contains(&pkg_lower.as_str()) {
                    for &popular in candidates {
                        let dist = Self::levenshtein(&pkg_lower, popular);
                        let max_dist = if popular.len() >= 6 { 2 } else { 1 };
                        if dist >= 1 && dist <= max_dist {
                            findings.push(AiGuardFinding {
                                file_path: file_path.clone(),
                                line: *line_no,
                                kind: AiGuardKind::SlopsquattingTyposquat,
                                severity: "CRITICAL".to_string(),
                                title: format!(
                                    "Potential Slopsquatting / Typosquat: `{}` (similar to `{}`)",
                                    pkg, popular
                                ),
                                details: format!(
                                    "Added dependency `{}` in ecosystem `{}` is within edit distance {} of popular package `{}` — classic LLM package hallucination / slopsquatting vector.",
                                    pkg, eco, dist, popular
                                ),
                                remediation: format!(
                                    "Verify the exact package name in the official {} registry or replace `{}` with `{}`.",
                                    eco, pkg, popular
                                ),
                                package_name: Some(pkg.clone()),
                            });
                            break;
                        }
                    }
                }
            }
        }

        for file in files {
            // Avoid false positives on the scanner's own test files / documentation
            let is_doc = file.new_path.ends_with(".md") || file.new_path.ends_with(".txt");
            if is_doc {
                continue;
            }
            for hunk in &file.hunks {
                for line in &hunk.lines {
                    if line.origin != '+' {
                        continue;
                    }
                    let text = &line.content;
                    let line_no = line.new_lineno.unwrap_or(1);

                    if let Some(kind) = detect_secret(text) {
                        findings.push(AiGuardFinding {
                            file_path: file.new_path.clone(),
                            line: line_no,
                            kind: AiGuardKind::HardcodedSecret,
                            severity: "CRITICAL".to_string(),
                            title: "Hardcoded Credential / API Key Detected in Diff".to_string(),
                            details: format!(
                                "The added line contains what looks like a {kind}. Even a short-lived or revoked credential in version history is harvested by scanners within minutes."
                            ),
                            remediation: "Revoke the credential immediately and inject secrets via environment variables or a secret manager.".to_string(),
                            package_name: None,
                        });
                    }

                    if VACUOUS_TEST_REGEX.is_match(text) {
                        findings.push(AiGuardFinding {
                            file_path: file.new_path.clone(),
                            line: line_no,
                            kind: AiGuardKind::VacuousTest,
                            severity: "HIGH".to_string(),
                            title: "Vacuous / Tautological Test Assertion".to_string(),
                            details: "Assertion checks a tautology (`assert!(true)`, `expect(true).toBe(true)`, `1 == 1`) and provides zero regression protection.".to_string(),
                            remediation: "Assert concrete domain outputs, error states, and boundary invariants against the function under test.".to_string(),
                            package_name: None,
                        });
                    }

                    if SWALLOWED_ERR_REGEX.is_match(text) {
                        findings.push(AiGuardFinding {
                            file_path: file.new_path.clone(),
                            line: line_no,
                            kind: AiGuardKind::SwallowedError,
                            severity: "MEDIUM".to_string(),
                            title: "Silent Error Suppression (`catch {}` / `except: pass`)".to_string(),
                            details: "Swallowing errors hides production failures and breaks operational observability.".to_string(),
                            remediation: "Propagate, log with structured context, or explicitly handle the failure mode.".to_string(),
                            package_name: None,
                        });
                    }

                    let lower = text.to_lowercase();
                    if text.contains("todo!()")
                        || text.contains("unimplemented!()")
                        || lower.contains("// ... rest of")
                        || lower.contains("// todo: implement")
                    {
                        findings.push(AiGuardFinding {
                            file_path: file.new_path.clone(),
                            line: line_no,
                            kind: AiGuardKind::PlaceholderStub,
                            severity: "MEDIUM".to_string(),
                            title: "Incomplete AI Stub / `todo!()` Placeholder".to_string(),
                            details: "Added code leaves unimplemented runtime panics or LLM ellipsis placeholders in the diff.".to_string(),
                            remediation: "Complete the implementation or return a typed error before merging.".to_string(),
                            package_name: None,
                        });
                    }
                }
            }
        }

        Self::finalize_report(findings, added_pkgs.len())
    }

    /// Runs the deterministic analysis plus a live existence check of new packages (crates.io / npm / PyPI)
    pub async fn analyze_diff_with_registry_check(
        files: &[FileDiff],
        client: &reqwest::Client,
    ) -> AiGuardReport {
        let mut report = Self::analyze_diff(files);
        let added_pkgs = Self::extract_added_packages(files);

        for (eco, pkg, file_path, line_no) in added_pkgs.into_iter().take(5) {
            // Do not duplicate if already flagged as a typosquat
            let already_flagged = report.findings.iter().any(|f| {
                f.kind == AiGuardKind::SlopsquattingTyposquat
                    && f.package_name.as_deref() == Some(pkg.as_str())
            });
            if already_flagged {
                continue;
            }

            let url = match eco.as_str() {
                "crates.io" => format!("https://crates.io/api/v1/crates/{}", pkg),
                "npm" => format!("https://registry.npmjs.org/{}", pkg),
                "pypi" => format!("https://pypi.org/pypi/{}/json", pkg),
                _ => continue,
            };

            let resp = client
                .get(&url)
                .header(
                    "User-Agent",
                    "altanix-ai-guard/0.1 (https://github.com/mysma-9403/altanix)",
                )
                .timeout(std::time::Duration::from_secs(3))
                .send()
                .await;

            if let Ok(r) = resp
                && r.status().as_u16() == 404
            {
                report.findings.push(AiGuardFinding {
                        file_path,
                        line: line_no,
                        kind: AiGuardKind::SlopsquattingPhantomPackage,
                        severity: "CRITICAL".to_string(),
                        title: format!(
                            "Hallucinated / Non-Existent Package `{}` in {}",
                            pkg, eco
                        ),
                        details: format!(
                            "Registry {} returned HTTP 404 for `{}`. Attackers register hallucinated AI package names (slopsquatting) to inject RCE in CI/developer machines.",
                            eco, pkg
                        ),
                        remediation: format!(
                            "Remove `{}` immediately and verify the genuine dependency name.",
                            pkg
                        ),
                        package_name: Some(pkg),
                    });
            }
        }

        Self::finalize_report(report.findings, report.checked_packages)
    }

    fn finalize_report(findings: Vec<AiGuardFinding>, checked_packages: usize) -> AiGuardReport {
        let slopsquatting_alerts = findings
            .iter()
            .filter(|f| {
                matches!(
                    f.kind,
                    AiGuardKind::SlopsquattingTyposquat | AiGuardKind::SlopsquattingPhantomPackage
                )
            })
            .count();
        let vacuous_tests = findings
            .iter()
            .filter(|f| f.kind == AiGuardKind::VacuousTest)
            .count();

        let score: usize = findings
            .iter()
            .map(|f| match f.severity.as_str() {
                "CRITICAL" => 4,
                "HIGH" => 2,
                _ => 1,
            })
            .sum();

        AiGuardReport {
            findings,
            checked_packages,
            slopsquatting_alerts,
            vacuous_tests,
            risk_score: score.min(10) as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    #[test]
    fn test_slopsquatting_typosquat_and_ai_slop() {
        let raw_diff = r#"diff --git a/Cargo.toml b/Cargo.toml
index 1111111..2222222 100644
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -4,1 +4,3 @@
 [dependencies]
+tokiio = "1.0"
+serdee = "1.0"
diff --git a/src/handler.rs b/src/handler.rs
index 1111111..2222222 100644
--- a/src/handler.rs
+++ b/src/handler.rs
@@ -10,0 +11,4 @@
+pub fn validate() {
+    assert!(true);
+    todo!()
+}
"#;
        let files = DiffParser::parse(raw_diff);
        let report = AiCodeGuard::analyze_diff(&files);
        assert_eq!(report.checked_packages, 2);
        assert_eq!(report.slopsquatting_alerts, 2);
        assert_eq!(report.vacuous_tests, 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == AiGuardKind::PlaceholderStub)
        );
        assert!(report.risk_score >= 8);
    }

    #[test]
    fn test_clean_diff_zero_false_positives() {
        let raw_diff = r#"diff --git a/Cargo.toml b/Cargo.toml
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -4,1 +4,2 @@
 [dependencies]
+tokio = { version = "1.40", features = ["full"] }
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,0 +1,4 @@
+pub fn add(a: i32, b: i32) -> i32 {
+    a + b
+}
"#;
        let files = DiffParser::parse(raw_diff);
        let report = AiCodeGuard::analyze_diff(&files);
        assert_eq!(report.checked_packages, 1);
        assert_eq!(report.slopsquatting_alerts, 0);
        assert!(report.findings.is_empty());
        assert_eq!(report.risk_score, 0);
    }

    #[test]
    fn secret_detection_covers_common_formats_and_ignores_placeholders() {
        // Fake values are assembled at runtime so no real-looking key is stored in the repository.
        let cases = [
            (
                format!("token = \"{}{}\"", "ghp_", "a".repeat(36)),
                "GitHub token",
            ),
            (
                format!("OPENAI_KEY={}{}", "sk-proj-", "b".repeat(40)),
                "OpenAI key",
            ),
            (
                format!("key: {}{}", "sk-ant-", "c".repeat(40)),
                "Anthropic key",
            ),
            (
                format!("aws = \"{}{}\"", "AKIA", "ABCDEFGHIJKLMNOP"),
                "AWS access key",
            ),
            (
                format!("slack = \"{}{}\"", "xoxb-", "1234567890-abcdefghij"),
                "Slack token",
            ),
            (
                format!("stripe = \"{}{}\"", "sk_live_", "d".repeat(24)),
                "Stripe live key",
            ),
            (
                format!("google = \"{}{}\"", "AIza", "e".repeat(35)),
                "Google API key",
            ),
            (
                format!("gl = \"{}{}\"", "glpat-", "f".repeat(20)),
                "GitLab token",
            ),
            (
                format!("-----BEGIN {}PRIVATE KEY-----", "EC "),
                "private key",
            ),
            (
                format!(
                    "jwt = \"eyJ{}.eyJ{}.{}\"",
                    "g".repeat(20),
                    "h".repeat(20),
                    "i".repeat(20)
                ),
                "JSON Web Token",
            ),
            (
                format!("password = \"{}\"", "Tr0ub4dor&3-horse-staple"),
                "password or secret literal",
            ),
        ];
        for (line, expected) in &cases {
            assert_eq!(detect_secret(line), Some(*expected), "{line}");
        }

        let clean = [
            "password = os.environ[\"DB_PASSWORD\"]".to_string(),
            "token = process.env.GITHUB_TOKEN".to_string(),
            "api_key = \"<your-api-key-here>\"".to_string(),
            "secret: ${{ secrets.STRIPE_KEY }}".to_string(),
            format!("stripe_test = \"{}{}\"", "sk_test_", "x".repeat(24)),
            "static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r\"ghp_[A-Za-z0-9]{36}\").unwrap());".to_string(),
            "let short = \"ghp_abc\";".to_string(),
            "password = \"\"".to_string(),
        ];
        for line in &clean {
            assert_eq!(detect_secret(line), None, "{line}");
        }
    }

    #[test]
    fn redaction_masks_values_and_keeps_the_rest_of_the_line() {
        let token = format!("{}{}", "ghp_", "a".repeat(36));
        let text = format!(
            "+  12 | let token = \"{token}\";\n+  13 | password = \"{}\"\n+  14 | let ok = 1;",
            "correct-horse-battery"
        );
        let (redacted, count) = redact_secrets(&text);
        assert_eq!(count, 2, "{redacted}");
        assert!(!redacted.contains(&token));
        assert!(redacted.contains("let token = \"[REDACTED:GitHub token]\";"));
        assert!(
            redacted.contains("password = \"[REDACTED:password or secret literal]\""),
            "{redacted}"
        );
        assert!(redacted.contains("+  14 | let ok = 1;"));
        assert_eq!(redacted.lines().count(), 3);

        let clean = "+ 1 | let x = 1;\n+ 2 | // nothing here";
        assert_eq!(redact_secrets(clean), (clean.to_string(), 0));
    }
}
