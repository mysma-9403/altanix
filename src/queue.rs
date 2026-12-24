use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Queue job identifier: pr:{owner}/{repo}#{pull_number}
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

/// Payload of a PR analysis job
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

/// Queue manager with debouncing (15s delay) and preemption (cancelling analysis of superseded commits)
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

    /// Registers a new GitHub webhook event (e.g. synchronize or opened)
    /// with automatic debouncing and preemption of any in-flight analysis
    pub async fn enqueue<F, Fut>(&self, job: PrJob, processor: F) -> Result<()>
    where
        F: FnOnce(PrJob, CancellationToken) -> Fut + Send + 'static + Clone,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let job_key = job.key.clone();
        let key_str = job_key.to_string_key();

        // 1. Check whether an analysis or debounce wait is already in progress for this PR
        {
            let mut jobs = self.active_jobs.write().await;
            if let Some(existing) = jobs.get(&job_key) {
                info!(
                    "⚡ Preemption: cancelling in-flight analysis of commit {} in favour of new commit {} ({})",
                    existing.current_head_sha, job.head_sha, key_str
                );
                // Cancel the child task immediately (aborts in-flight LLM requests)
                existing.cancellation_token.cancel();
            }

            // Create a new cancellation token for the current commit
            let new_token = CancellationToken::new();
            jobs.insert(
                job_key.clone(),
                ActiveJobEntry {
                    cancellation_token: new_token.clone(),
                    current_head_sha: job.head_sha.clone(),
                },
            );
        }

        // 2. Spawn the job with a debounce window (e.g. 15 seconds)
        let active_map = self.active_jobs.clone();
        let debounce = self.debounce_duration;
        let job_clone = job.clone();

        tokio::spawn(async move {
            info!(
                "⏳ Debounce window ({}s) started for job {}",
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
                    info!("🚀 Debounce window elapsed with no new commits. Starting analysis: {}", key_str);
                    processor(job_clone, token.clone()).await;

                    // Clean up once finished
                    let mut jobs = active_map.write().await;
                    jobs.remove(&job_key);
                }
                _ = token.cancelled() => {
                    warn!("🛑 Job {} cancelled during the debounce window (a newer push arrived)!", key_str);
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
        let queue = QueueManager::new(1); // 1 second debounce for the test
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

        // Simulate a quick force-push after 200ms
        tokio::time::sleep(Duration::from_millis(200)).await;

        let processed2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p2_clone = processed2.clone();

        queue
            .enqueue(job2, move |_j, _t| async move {
                p2_clone.store(true, std::sync::atomic::Ordering::Relaxed);
            })
            .await
            .unwrap();

        // Wait for the debounce window to elapse (1 second + margin)
        tokio::time::sleep(Duration::from_millis(1500)).await;

        // The first commit was preempted and cancelled, the second one was processed
        assert!(!processed1.load(std::sync::atomic::Ordering::Relaxed));
        assert!(processed2.load(std::sync::atomic::Ordering::Relaxed));
    }
}
