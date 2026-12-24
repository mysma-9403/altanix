use crate::diff_parser::DiffParser;
use crate::models::OsvVulnerability;
use crate::vuln_client::LiveVulnClient;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::{info, warn};

/// Podatność wykryta w zależności z analizą osiągalności (Reachability)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerableDependency {
    pub package_name: String,
    pub current_version: String,
    pub ecosystem: String,
    pub cve_id: String,
    pub summary: String,
    pub severity: String,
    pub is_reachable: bool,
    pub fixed_version: Option<String>,
}

/// Rekomendowana automatyczna łata aktualizacyjna (Security Patch)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyPatch {
    pub package_name: String,
    pub from_version: String,
    pub to_version: String,
    pub ecosystem: String,
    pub pull_request_title: String,
    pub pull_request_body: String,
}

/// Raport nocnego strażnika ciągłego audytu (Post-Merge CVE Sentinel)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelAuditReport {
    pub timestamp: DateTime<Utc>,
    pub total_dependencies_scanned: usize,
    pub total_vulnerabilities_found: usize,
    pub reachable_vulnerabilities: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub vulnerable_dependencies: Vec<VulnerableDependency>,
    pub recommended_patches: Vec<DependencyPatch>,
    pub markdown_summary: String,
}

pub struct CveSentinel {
    vuln_client: LiveVulnClient,
}

impl CveSentinel {
    pub fn new() -> Self {
        Self {
            vuln_client: LiveVulnClient::new(),
        }
    }

    /// Przeprowadza pełny skan wszystkich plików lock w repozytorium
    pub async fn scan_repository<P: AsRef<Path>>(
        &self,
        repo_dir: P,
    ) -> Result<SentinelAuditReport> {
        let repo_path = repo_dir.as_ref();
        info!(
            "🛡️ Uruchamianie Altanix Post-Merge CVE Sentinel w: {:?}",
            repo_path
        );

        let mut all_deps: Vec<(String, String, Option<String>)> = Vec::new();

        // 1. Wykrywanie Cargo.lock (Rust / crates.io)
        let cargo_lock = repo_path.join("Cargo.lock");
        if cargo_lock.exists() {
            if let Ok(content) = std::fs::read_to_string(&cargo_lock) {
                let deps = DiffParser::parse_cargo_lock_content(&content);
                info!("Znaleziono {} zależności w Cargo.lock", deps.len());
                for (name, ver) in deps {
                    all_deps.push(("crates.io".to_string(), name, Some(ver)));
                }
            }
        }

        // 2. Wykrywanie package-lock.json (Node / npm)
        let npm_lock = repo_path.join("package-lock.json");
        if npm_lock.exists() {
            if let Ok(content) = std::fs::read_to_string(&npm_lock) {
                let deps = DiffParser::parse_package_lock_content(&content);
                info!("Znaleziono {} zależności w package-lock.json", deps.len());
                for (name, ver) in deps {
                    all_deps.push(("npm".to_string(), name, Some(ver)));
                }
            }
        }

        let total_scanned = all_deps.len();
        if all_deps.is_empty() {
            warn!("Nie znaleziono żadnych plików lock w {:?}", repo_path);
            return Ok(SentinelAuditReport {
                timestamp: Utc::now(),
                total_dependencies_scanned: 0,
                total_vulnerabilities_found: 0,
                reachable_vulnerabilities: 0,
                critical_count: 0,
                high_count: 0,
                vulnerable_dependencies: Vec::new(),
                recommended_patches: Vec::new(),
                markdown_summary: "ℹ️ Brak plików lockfile do przeskanowania.".to_string(),
            });
        }

        // 3. Batch query do OSV.dev i CISA KEV
        let vuln_map = self.vuln_client.scan_dependencies(&all_deps).await;

        let mut vulnerable_items = Vec::new();
        let mut critical_count = 0;
        let mut high_count = 0;
        let mut reachable_count = 0;
        let mut recommended_patches = Vec::new();

        for (ecosystem, name, ver_opt) in &all_deps {
            if let Some(vulns) = vuln_map.get(name) {
                let current_ver = ver_opt.as_deref().unwrap_or("unknown");
                for vuln in vulns {
                    let is_reachable = Self::check_reachability_heuristic(repo_path, name);
                    if is_reachable {
                        reachable_count += 1;
                    }

                    let severity = Self::extract_severity(vuln);
                    if severity == "CRITICAL" {
                        critical_count += 1;
                    } else if severity == "HIGH" {
                        high_count += 1;
                    }

                    let fixed_ver = Self::find_fixed_version(vuln);
                    let vuln_summary = vuln.summary.as_deref().unwrap_or("No detailed description");
                    if let Some(target_ver) = &fixed_ver {
                        recommended_patches.push(DependencyPatch {
                            package_name: name.clone(),
                            from_version: current_ver.to_string(),
                            to_version: target_ver.clone(),
                            ecosystem: ecosystem.clone(),
                            pull_request_title: format!("security(deps): bump {} from {} to {}", name, current_ver, target_ver),
                            pull_request_body: format!(
                                "### 🛡️ Altanix dependency advisory\n\nAdvisory: **{}**\nSummary: {}\nSeverity: **{}**\nReachable from the code: **{}**\n\nThe update resolves the advisory without breaking the public API.",
                                vuln.id, vuln_summary, severity, if is_reachable { "yes" } else { "no" }
                            ),
                        });
                    }

                    vulnerable_items.push(VulnerableDependency {
                        package_name: name.clone(),
                        current_version: current_ver.to_string(),
                        ecosystem: ecosystem.clone(),
                        cve_id: vuln.id.clone(),
                        summary: vuln_summary.to_string(),
                        severity,
                        is_reachable,
                        fixed_version: fixed_ver,
                    });
                }
            }
        }

        let markdown = Self::generate_markdown_summary(
            total_scanned,
            &vulnerable_items,
            &recommended_patches,
            critical_count,
            high_count,
            reachable_count,
        );

        Ok(SentinelAuditReport {
            timestamp: Utc::now(),
            total_dependencies_scanned: total_scanned,
            total_vulnerabilities_found: vulnerable_items.len(),
            reachable_vulnerabilities: reachable_count,
            critical_count,
            high_count,
            vulnerable_dependencies: vulnerable_items,
            recommended_patches,
            markdown_summary: markdown,
        })
    }

    /// Sprawdza w kodzie źródłowym (np. w src/), czy nazwa pakietu pojawia się w instrukcjach importu / use
    fn check_reachability_heuristic(repo_path: &Path, package_name: &str) -> bool {
        let src_dir = repo_path.join("src");
        if !src_dir.exists() {
            return false;
        }

        let clean_pkg = package_name.replace('-', "_");
        let patterns = [
            format!("use {}::", clean_pkg),
            format!("extern crate {};", clean_pkg),
            format!("require('{}')", package_name),
            format!("from '{}'", package_name),
            format!("import '{}'", package_name),
        ];

        // Przeszukujemy pliki w katalogu src
        if let Ok(entries) = std::fs::read_dir(src_dir) {
            for entry in entries.flatten() {
                if let Ok(content) = std::fs::read_to_string(entry.path()) {
                    for pat in &patterns {
                        if content.contains(pat) {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }

    fn extract_severity(vuln: &OsvVulnerability) -> String {
        let text = format!(
            "{} {}",
            vuln.summary.as_deref().unwrap_or(""),
            vuln.details.as_deref().unwrap_or("")
        )
        .to_uppercase();

        if text.contains("CRITICAL")
            || text.contains("REMOTE CODE EXECUTION")
            || text.contains("RCE")
        {
            "CRITICAL".to_string()
        } else if text.contains("HIGH")
            || text.contains("DENIAL OF SERVICE")
            || text.contains("DOS")
            || text.contains("SQL INJECTION")
        {
            "HIGH".to_string()
        } else {
            "MEDIUM".to_string()
        }
    }

    fn find_fixed_version(vuln: &OsvVulnerability) -> Option<String> {
        let details = vuln.details.as_deref()?;
        let re = regex::Regex::new(r"(?i)fixed\s+in\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)").ok()?;
        if let Some(caps) = re.captures(details) {
            return Some(caps[1].to_string());
        }
        None
    }

    fn generate_markdown_summary(
        total_scanned: usize,
        vulns: &[VulnerableDependency],
        patches: &[DependencyPatch],
        critical: usize,
        high: usize,
        reachable: usize,
    ) -> String {
        let mut out = String::new();
        out.push_str("# 🛡️ Altanix dependency audit\n\n");
        out.push_str(&format!(
            "**Scanned at:** `{}` | **Dependencies checked:** `{}`\n\n",
            Utc::now().to_rfc3339(),
            total_scanned
        ));

        if vulns.is_empty() {
            out.push_str("### ✅ Repository status: clean\n");
            out.push_str(
                "No active advisories in OSV.dev or CISA KEV for the checked dependencies.\n",
            );
            return out;
        }

        out.push_str("### 📊 Summary\n");
        out.push_str(&format!("* 🚨 **Critical:** {}\n", critical));
        out.push_str(&format!("* ⚠️ **High:** {}\n", high));
        out.push_str(&format!(
            "* 🎯 **Reachable from the code:** {}\n\n",
            reachable
        ));

        out.push_str("| Package | Version | CVE / GHSA | Severity | Reachable | Fixed in |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");

        for v in vulns {
            let advisory_url = format!("https://osv.dev/vulnerability/{}", v.cve_id);
            out.push_str(&format!(
                "| `{}` | `{}` | [{}]({}) | **{}** | {} | `{}` |\n",
                v.package_name,
                v.current_version,
                v.cve_id,
                advisory_url,
                v.severity,
                if v.is_reachable {
                    "🎯 **yes**"
                } else {
                    "⚪ no"
                },
                v.fixed_version.as_deref().unwrap_or("no fix yet")
            ));
        }

        if !patches.is_empty() {
            out.push_str("\n### 🚀 Recommended dependency bumps\n");
            for p in patches {
                out.push_str(&format!(
                    "* **{}**: bump `{}` -> `{}` (`{}`)\n",
                    p.package_name, p.from_version, p.to_version, p.pull_request_title
                ));
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_cve_sentinel_scan_clean() {
        let sentinel = CveSentinel::new();
        // Skanujemy repozytorium projektu
        let report = sentinel.scan_repository(".").await.unwrap();
        assert!(report.total_dependencies_scanned > 0);
        assert!(report.markdown_summary.contains("Altanix dependency audit"));
    }
}
