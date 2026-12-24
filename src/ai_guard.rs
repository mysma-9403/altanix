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
static SECRET_AWS_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"AKIA[0-9A-Z]{16}").unwrap());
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
    /// Klasyczna odległość Levenshteina do detekcji typosquattingu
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

    /// Wyciąga nowo dodane zależności z manifestów pakietów w diffie: (ecosystem, pkg, file_path, line)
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

    /// Deterministyczna analiza diffa pod kątem AI slopu, pustych testów i typosquattingu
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
            // Unikaj false positives na plikach testowych samego skanera/dokumentacji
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

                    if text.contains("ghp_")
                        || text.contains("sk-proj-")
                        || text.contains("BEGIN RSA PRIVATE KEY")
                        || SECRET_AWS_REGEX.is_match(text)
                    {
                        findings.push(AiGuardFinding {
                            file_path: file.new_path.clone(),
                            line: line_no,
                            kind: AiGuardKind::HardcodedSecret,
                            severity: "CRITICAL".to_string(),
                            title: "Hardcoded Credential / API Key Detected in Diff".to_string(),
                            details: "Added line matches a high-entropy credential prefix (GitHub PAT, OpenAI key, AWS AKIA, or RSA private key).".to_string(),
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

    /// Uruchamia analizę deterministyczną + weryfikację istnienia nowych paczek na żywo (crates.io / npm / PyPI)
    pub async fn analyze_diff_with_registry_check(
        files: &[FileDiff],
        client: &reqwest::Client,
    ) -> AiGuardReport {
        let mut report = Self::analyze_diff(files);
        let added_pkgs = Self::extract_added_packages(files);

        for (eco, pkg, file_path, line_no) in added_pkgs.into_iter().take(5) {
            // Nie dubluj jeśli już oflagowane jako typosquat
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

            if let Ok(r) = resp {
                if r.status().as_u16() == 404 {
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
}
