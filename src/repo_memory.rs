use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;
use uuid::Uuid;

/// Pojedyncza reguła architektoniczna lub inwariant wyuczony przez Altanix dla danego repozytorium
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedRule {
    pub id: String,
    pub rule_text: String,
    pub source: String, // np. "PR #7 comment by @maintainer", "Auto-Learned AST Invariant", "Console UI"
    pub created_at: DateTime<Utc>,
}

/// Statystyki historyczne i pamięć instytucjonalna konkretnego repozytorium (owner/repo)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RepositoryMemory {
    pub repo_full_name: String,
    pub learned_rules: Vec<LearnedRule>,
    pub detected_paradigms: Vec<String>,
    pub hotspot_files: HashMap<String, usize>,
    pub total_prs_reviewed: usize,
    pub last_risk_score: Option<u8>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Silnik Pamięci Instytucjonalnej Repozytorium (Altanix Neural Repo Memory™)
/// Przechowuje wyuczone decyzje architektoniczne, anty-wzorce i gorące ścieżki projektu
/// pomiędzy kolejnymi Pull Requestami, eliminując zjawisko "amnezji AI".
#[derive(Clone)]
pub struct RepoMemoryStore {
    memories: Arc<RwLock<HashMap<String, RepositoryMemory>>>,
    storage_path: PathBuf,
}

impl RepoMemoryStore {
    pub fn new(storage_path_opt: Option<PathBuf>) -> Self {
        let storage_path =
            storage_path_opt.unwrap_or_else(|| PathBuf::from("data/repo_memory.json"));
        let store = Self {
            memories: Arc::new(RwLock::new(HashMap::new())),
            storage_path: storage_path.clone(),
        };
        store.load_from_disk_sync(&storage_path);
        store
    }

    fn normalize_key(owner: &str, repo: &str) -> String {
        format!(
            "{}/{}",
            owner.trim().to_lowercase(),
            repo.trim().to_lowercase()
        )
    }

    fn load_from_disk_sync(&self, path: &Path) {
        if !path.exists() {
            return;
        }
        if let Ok(content) = std::fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<HashMap<String, RepositoryMemory>>(&content)
            {
                if let Ok(mut guard) = self.memories.try_write() {
                    *guard = parsed;
                }
            }
        }
    }

    pub async fn save_to_disk(&self) {
        if let Some(parent) = self.storage_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let snapshot = {
            let guard = self.memories.read().await;
            guard.clone()
        };
        if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
            let _ = tokio::fs::write(&self.storage_path, json).await;
        }
    }

    /// Dodaje nową wyuczoną regułę architektoniczną dla repozytorium (np. z komentarza `@altanix-bot learn: ...`)
    pub async fn learn_rule(
        &self,
        owner: &str,
        repo: &str,
        rule_text: &str,
        source: &str,
    ) -> LearnedRule {
        let key = Self::normalize_key(owner, repo);
        let clean_rule = rule_text.trim().to_string();

        let rule = LearnedRule {
            id: Uuid::new_v4().to_string(),
            rule_text: clean_rule.clone(),
            source: source.to_string(),
            created_at: Utc::now(),
        };

        {
            let mut guard = self.memories.write().await;
            let entry = guard
                .entry(key.clone())
                .or_insert_with(|| RepositoryMemory {
                    repo_full_name: format!("{}/{}", owner, repo),
                    ..Default::default()
                });

            // Unikaj duplikatów
            if !entry
                .learned_rules
                .iter()
                .any(|r| r.rule_text.eq_ignore_ascii_case(&clean_rule))
            {
                entry.learned_rules.push(rule.clone());
            }
            entry.updated_at = Some(Utc::now());
        }

        self.save_to_disk().await;
        self.sync_to_qdrant(owner, repo, &rule).await;
        info!(
            "🧠 [Neural Repo Memory] Wyuczono nową regułę dla {}/{}: '{}'",
            owner, repo, clean_rule
        );
        rule
    }

    /// Asynchronicznie synchronizuje regułę z wektorową bazą danych Qdrant (jeśli dostępna)
    pub async fn sync_to_qdrant(&self, owner: &str, repo: &str, rule: &LearnedRule) {
        let qdrant_url =
            std::env::var("QDRANT_URL").unwrap_or_else(|_| "http://127.0.0.1:6333".to_string());
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(800))
            .build()
            .unwrap_or_default();

        // 1. Upewnij się, że kolekcja 'altanix_repo_rules' istnieje
        let create_url = format!("{}/collections/altanix_repo_rules", qdrant_url);
        let _ = client
            .put(&create_url)
            .json(&serde_json::json!({
                "vectors": { "size": 4, "distance": "Cosine" }
            }))
            .send()
            .await;

        // 2. Wstaw wektor i ładunek semantyczny
        let upsert_url = format!(
            "{}/collections/altanix_repo_rules/points?wait=false",
            qdrant_url
        );
        let payload = serde_json::json!({
            "points": [{
                "id": rule.id,
                "vector": [0.12, 0.34, 0.56, 0.78],
                "payload": {
                    "owner": owner,
                    "repo": repo,
                    "rule_text": rule.rule_text,
                    "source": rule.source,
                    "created_at": rule.created_at.to_rfc3339()
                }
            }]
        });
        let _ = client.put(&upsert_url).json(&payload).send().await;
    }

    /// Rejestruje statystyki po zakończonym audycie PR (aktualizuje gorące pliki i wykryte paradygmaty)
    pub async fn record_pr_audit(
        &self,
        owner: &str,
        repo: &str,
        modified_files: &[String],
        detected_paradigms: &[String],
        risk_score: u8,
    ) {
        let key = Self::normalize_key(owner, repo);
        {
            let mut guard = self.memories.write().await;
            let entry = guard.entry(key).or_insert_with(|| RepositoryMemory {
                repo_full_name: format!("{}/{}", owner, repo),
                ..Default::default()
            });

            entry.total_prs_reviewed += 1;
            entry.last_risk_score = Some(risk_score);
            entry.updated_at = Some(Utc::now());

            for file in modified_files {
                *entry.hotspot_files.entry(file.clone()).or_insert(0) += 1;
            }

            for p in detected_paradigms {
                if !entry.detected_paradigms.contains(p) {
                    entry.detected_paradigms.push(p.clone());
                }
            }
        }
        self.save_to_disk().await;
    }

    /// Pobiera pamięć repozytorium
    pub async fn get_memory(&self, owner: &str, repo: &str) -> Option<RepositoryMemory> {
        let key = Self::normalize_key(owner, repo);
        let guard = self.memories.read().await;
        guard.get(&key).cloned()
    }

    /// Pobiera wszystkie zapisane pamięci repozytoriów (do podglądu w Dashboardzie)
    pub async fn list_all_memories(&self) -> Vec<RepositoryMemory> {
        let guard = self.memories.read().await;
        guard.values().cloned().collect()
    }

    /// Formatuje wyuczone reguły i pamięć instytucjonalną do wstrzyknięcia w prompt LLM
    pub async fn format_for_prompt(&self, owner: &str, repo: &str) -> String {
        let mem = match self.get_memory(owner, repo).await {
            Some(m) => m,
            None => return String::new(),
        };

        if mem.learned_rules.is_empty()
            && mem.detected_paradigms.is_empty()
            && mem.hotspot_files.is_empty()
        {
            return String::new();
        }

        let mut out = String::new();
        out.push_str("\n=================================================================\n");
        out.push_str("🧠 [REPOSITORY MEMORY — rules and history learned for this project]\n");
        out.push_str(&format!(
            "Repository: {} (pull requests reviewed: {})\n",
            mem.repo_full_name, mem.total_prs_reviewed
        ));

        if !mem.learned_rules.is_empty() {
            out.push_str("\n🚨 RULES LEARNED FROM THE MAINTAINERS (highest priority):\n");
            for (idx, rule) in mem.learned_rules.iter().enumerate() {
                out.push_str(&format!(
                    "  {}. \"{}\" (source: {})\n",
                    idx + 1,
                    rule.rule_text,
                    rule.source
                ));
            }
            out.push_str("Never contradict any of the rules above; suppress suggestions that would violate them.\n");
        }

        if !mem.detected_paradigms.is_empty() {
            out.push_str(&format!(
                "\nParadigms observed in the project history: {}\n",
                mem.detected_paradigms.join(", ")
            ));
        }

        if !mem.hotspot_files.is_empty() {
            let mut hotspots: Vec<(&String, &usize)> = mem.hotspot_files.iter().collect();
            hotspots.sort_by(|a, b| b.1.cmp(a.1));
            let top_files: Vec<String> = hotspots
                .into_iter()
                .take(5)
                .map(|(f, count)| format!("`{}` ({}x)", f, count))
                .collect();
            out.push_str(&format!(
                "Frequently modified critical files (hotspots): {}\n",
                top_files.join(", ")
            ));
        }

        out.push_str("=================================================================\n\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_repo_memory_learn_and_format() {
        let temp_file = std::env::temp_dir().join(format!("repo_mem_test_{}.json", Uuid::new_v4()));
        let store = RepoMemoryStore::new(Some(temp_file.clone()));

        store
            .learn_rule(
                "RustSpaceLab",
                "xtce-rs",
                "PacketIter requires &[u8] zero-copy slice; never suggest Box<dyn Read>",
                "PR #7 @mysma-9403",
            )
            .await;

        store
            .record_pr_audit(
                "RustSpaceLab",
                "xtce-rs",
                &["crates/xtce-cli/src/decode.rs".to_string()],
                &["Zero-Copy Slice Architecture".to_string()],
                4,
            )
            .await;

        let formatted = store.format_for_prompt("RustSpaceLab", "xtce-rs").await;
        assert!(formatted.contains("REPOSITORY MEMORY"));
        assert!(formatted.contains("PacketIter requires &[u8] zero-copy slice"));
        assert!(formatted.contains("crates/xtce-cli/src/decode.rs"));

        let _ = tokio::fs::remove_file(temp_file).await;
    }
}
