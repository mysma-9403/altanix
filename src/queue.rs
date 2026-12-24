use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Identyfikator zadania w kolejce: pr:{owner}/{repo}#{pull_number}
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct PrJobKey {
    pub owner: String,
    pub repo: String,
    pub pull_number: u64,
}

impl PrJobKey {
    pub fn to_string_key(&self) -> String {
        format!("pr:{}/{}#{}", self.owner, self.repo, self.pull_number)
    }
}

/// Dane zadania analizy PR
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PrJob {
    pub key: PrJobKey,
    pub head_sha: String,
    pub base_ref: String,
    pub installation_id: u64,
    pub pr_title: Option<String>,
    pub pr_description: Option<String>,
}

struct ActiveJobEntry {
    cancellation_token: CancellationToken,
    current_head_sha: String,
}

/// Menedżer kolejki z mechanizmem Debounce (15s opóźnienia) oraz Preemption (wywłaszczanie starych commitów)
#[derive(Clone)]
pub struct QueueManager {
    debounce_duration: Duration,
    active_jobs: Arc<RwLock<HashMap<PrJobKey, ActiveJobEntry>>>,
}

impl QueueManager {
    pub fn new(debounce_secs: u64) -> Self {
        Self {
            debounce_duration: Duration::from_secs(debounce_secs),
            active_jobs: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Rejestruje nowe zdarzenie z webhooka GitHuba (np. synchronize lub opened)
    /// z automatycznym debouncingiem i wywłaszczaniem trwającej analizy
    pub async fn enqueue<F, Fut>(&self, job: PrJob, processor: F) -> Result<()>
    where
        F: FnOnce(PrJob, CancellationToken) -> Fut + Send + 'static + Clone,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let job_key = job.key.clone();
        let key_str = job_key.to_string_key();

        // 1. Sprawdź, czy dla tego PR trwa już analiza lub oczekiwanie
        {
            let mut jobs = self.active_jobs.write().await;
            if let Some(existing) = jobs.get(&job_key) {
                info!(
                    "⚡ Preemption (Wywłaszczanie): Anulowanie trwającej analizy dla commita {} na rzecz nowego commita {} ({})",
                    existing.current_head_sha, job.head_sha, key_str
                );
                // Anuluj natychmiast zadanie potomne (przerywa zapytania do LLM)
                existing.cancellation_token.cancel();
            }

            // Utwórz nowy token anulowania dla bieżącego commita
            let new_token = CancellationToken::new();
            jobs.insert(
                job_key.clone(),
                ActiveJobEntry {
                    cancellation_token: new_token.clone(),
                    current_head_sha: job.head_sha.clone(),
                },
            );
        }

        // 2. Uruchom zadanie z oknem debounce (np. 15 sekund)
        let active_map = self.active_jobs.clone();
        let debounce = self.debounce_duration;
        let job_clone = job.clone();

        tokio::spawn(async move {
            info!(
                "⏳ Rozpoczęto okno Debounce ({}s) dla zadania {}",
                debounce.as_secs(),
                key_str
            );

            let token = {
                let jobs = active_map.read().await;
                jobs.get(&job_key).map(|e| e.cancellation_token.clone())
            };

            let token = match token {
                Some(t) => t,
                None => return,
            };

            tokio::select! {
                _ = sleep(debounce) => {
                    info!("🚀 Okno Debounce upłynęło bez nowych commitów. Rozpoczynanie analizy: {}", key_str);
                    processor(job_clone, token.clone()).await;

                    // Posprzątaj po zakończeniu
                    let mut jobs = active_map.write().await;
                    jobs.remove(&job_key);
                }
                _ = token.cancelled() => {
                    warn!("🛑 Zadanie {} anulowane w trakcie okna debounce (nadszedł nowszy push)!", key_str);
                }
            }
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_queue_debounce_and_preemption() {
        let queue = QueueManager::new(1); // 1 sekunda debounce na potrzeby testu
        let job1 = PrJob {
            key: PrJobKey {
                owner: "acme".to_string(),
                repo: "service".to_string(),
                pull_number: 42,
            },
            head_sha: "commit_aaa".to_string(),
            base_ref: "main".to_string(),
            installation_id: 101,
            pr_title: None,
            pr_description: None,
        };

        let job2 = PrJob {
            key: PrJobKey {
                owner: "acme".to_string(),
                repo: "service".to_string(),
                pull_number: 42,
            },
            head_sha: "commit_bbb".to_string(),
            base_ref: "main".to_string(),
            installation_id: 101,
            pr_title: None,
            pr_description: None,
        };

        let processed1 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p1_clone = processed1.clone();

        queue
            .enqueue(job1, move |_j, _t| async move {
                p1_clone.store(true, std::sync::atomic::Ordering::Relaxed);
            })
            .await
            .unwrap();

        // Symulacja szybkiego force-pusha po 200ms
        tokio::time::sleep(Duration::from_millis(200)).await;

        let processed2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p2_clone = processed2.clone();

        queue
            .enqueue(job2, move |_j, _t| async move {
                p2_clone.store(true, std::sync::atomic::Ordering::Relaxed);
            })
            .await
            .unwrap();

        // Czekamy na upłynięcie okna debounce (1 sekunda + margines)
        tokio::time::sleep(Duration::from_millis(1500)).await;

        // Pierwszy commit został wywłaszczony i anulowany, drugi został wykonany
        assert!(!processed1.load(std::sync::atomic::Ordering::Relaxed));
        assert!(processed2.load(std::sync::atomic::Ordering::Relaxed));
    }
}
