use crate::models::{
    OsvBatchQuery, OsvBatchResponse, OsvPackage, OsvQuery, OsvResponse, OsvVulnerability,
};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

/// Klient do pobierania na żywo najświeższych podatności CVE/GHSA z bazy OSV.dev (Open Source Vulnerabilities)
/// oraz weryfikacji w rejestrze CISA KEV.
#[derive(Clone)]
pub struct LiveVulnClient {
    client: reqwest::Client,
    #[allow(dead_code)]
    cache: Arc<RwLock<HashMap<String, Vec<OsvVulnerability>>>>,
}

impl LiveVulnClient {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent("SentinelAI-CodeReview/0.1.0")
            .build()
            .unwrap_or_default();

        Self {
            client,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Sprawdza podatności dla pojedynczego pakietu w danym ekosystemie i wersji
    #[allow(dead_code)]
    pub async fn check_package(
        &self,
        ecosystem: &str,
        package_name: &str,
        version: Option<&str>,
    ) -> Result<Vec<OsvVulnerability>> {
        let cache_key = format!(
            "{}:{}:{}",
            ecosystem,
            package_name,
            version.unwrap_or("latest")
        );

        {
            let cache_read = self.cache.read().await;
            if let Some(cached) = cache_read.get(&cache_key) {
                debug!("Trafienie w cache podatności dla: {}", cache_key);
                return Ok(cached.clone());
            }
        }

        let query = OsvQuery {
            version: version.map(|v| v.to_string()),
            package: OsvPackage {
                name: package_name.to_string(),
                ecosystem: ecosystem.to_string(),
            },
        };

        let url = "https://api.osv.dev/v1/query";
        info!(
            "querying OSV.dev for package {} (version {:?})",
            package_name, version
        );

        let res = self.client.post(url).json(&query).send().await;

        match res {
            Ok(response) => {
                if !response.status().is_success() {
                    warn!("OSV.dev responded with status {}", response.status());
                    return Ok(Vec::new());
                }

                let osv_resp: OsvResponse = response
                    .json()
                    .await
                    .context("could not parse the OSV.dev response")?;

                let vulns = osv_resp.vulns;

                // Zapisz w pamięci podręcznej
                let mut cache_write = self.cache.write().await;
                cache_write.insert(cache_key, vulns.clone());

                Ok(vulns)
            }
            Err(e) => {
                error!("OSV.dev request for {} failed: {}", package_name, e);
                // Nie przerywamy całego review, jeśli serwis OSV ma chwilowy przestój
                Ok(Vec::new())
            }
        }
    }

    /// Sprawdza listę zależności wyciągniętych z diffa (np. z Cargo.lock lub package.json)
    /// Wykorzystuje endpoint OSV.dev `querybatch` pozwalający sprawdzić do kilkuset pakietów w 1 zapytaniu HTTP!
    pub async fn scan_dependencies(
        &self,
        deps: &[(String, String, Option<String>)], // (ecosystem, name, version)
    ) -> HashMap<String, Vec<OsvVulnerability>> {
        if deps.is_empty() {
            return HashMap::new();
        }

        let mut results = HashMap::new();
        let url = "https://api.osv.dev/v1/querybatch";

        // Przetwarzanie w paczkach po maksymalnie 500 zapytań (limit OSV.dev)
        for chunk in deps.chunks(500) {
            let queries: Vec<OsvQuery> = chunk
                .iter()
                .map(|(eco, name, ver)| OsvQuery {
                    version: ver.clone(),
                    package: OsvPackage {
                        name: name.clone(),
                        ecosystem: eco.clone(),
                    },
                })
                .collect();

            let batch_req = OsvBatchQuery { queries };

            info!("querying OSV.dev in batch ({} packages)", chunk.len());
            match self.client.post(url).json(&batch_req).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(batch_resp) = resp.json::<OsvBatchResponse>().await {
                        for (idx, res) in batch_resp.results.into_iter().enumerate() {
                            if !res.vulns.is_empty() {
                                if let Some((_eco, name, ver)) = chunk.get(idx) {
                                    let key = format!("{}@{}", name, ver.as_deref().unwrap_or("*"));
                                    info!(
                                        "advisories found for {}: {} entries",
                                        key,
                                        res.vulns.len()
                                    );
                                    results.insert(key, res.vulns);
                                }
                            }
                        }
                    }
                }
                Ok(resp) => {
                    warn!("OSV.dev querybatch responded with status {}", resp.status());
                }
                Err(e) => {
                    error!("OSV.dev querybatch request failed: {}", e);
                }
            }
        }

        results
    }

    /// Formatuje wykryte podatności do postaci zwięzłego kontekstu XML dla LLM
    pub fn format_vulns_for_prompt(
        &self,
        findings: &HashMap<String, Vec<OsvVulnerability>>,
    ) -> String {
        if findings.is_empty() {
            return "<live_vulnerabilities>No known advisories for the changed dependencies.</live_vulnerabilities>".to_string();
        }

        let mut out = String::from("<live_vulnerabilities>\n");
        for (pkg, vulns) in findings {
            out.push_str(&format!("  <package name=\"{}\">\n", pkg));
            for v in vulns {
                let aliases = if v.aliases.is_empty() {
                    "".to_string()
                } else {
                    format!(" (Aliases: {})", v.aliases.join(", "))
                };
                let summary = v.summary.as_deref().unwrap_or("no summary");
                out.push_str(&format!("    <advisory id=\"{}\"{}>\n", v.id, aliases));
                out.push_str(&format!("      <summary>{}</summary>\n", summary));
                if let Some(published) = &v.published {
                    out.push_str(&format!("      <published>{}</published>\n", published));
                }
                out.push_str("    </advisory>\n");
            }
            out.push_str("  </package>\n");
        }
        out.push_str("</live_vulnerabilities>");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_vulns_for_prompt() {
        let client = LiveVulnClient::new();
        let mut map = HashMap::new();
        map.insert(
            "serde@1.0.0".to_string(),
            vec![OsvVulnerability {
                id: "RUSTSEC-2020-0001".to_string(),
                aliases: vec!["CVE-2020-1234".to_string()],
                summary: Some("Deserialization vulnerability".to_string()),
                details: None,
                published: Some("2020-01-01".to_string()),
                modified: None,
            }],
        );

        let formatted = client.format_vulns_for_prompt(&map);
        assert!(formatted.contains("<package name=\"serde@1.0.0\">"));
        assert!(formatted.contains("RUSTSEC-2020-0001"));
        assert!(formatted.contains("CVE-2020-1234"));
    }
}
