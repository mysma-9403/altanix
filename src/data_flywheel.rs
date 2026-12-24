use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs::{OpenOptions, create_dir_all};
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Analysis pipeline stage a training sample originates from
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TrainingStage {
    Triage,
    DeepReview,
    SecurityAudit,
    DocsGenerator,
    AiTester,
    EndToEndReview,
}

impl TrainingStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrainingStage::Triage => "triage",
            TrainingStage::DeepReview => "deep_review",
            TrainingStage::SecurityAudit => "security_audit",
            TrainingStage::DocsGenerator => "docs_generator",
            TrainingStage::AiTester => "ai_tester",
            TrainingStage::EndToEndReview => "end_to_end_review",
        }
    }
}

/// Context metadata of a model-training sample
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SampleContextMetadata {
    pub has_repo_context: bool,
    pub ast_relationships_count: usize,
    pub modified_symbols_count: usize,
    pub files_count: usize,
    pub cve_findings_count: usize,
    pub client_plan: String,
}

/// A single curated fine-tuning sample (SFT / DPO)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingSample {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub repo_owner: String,
    pub repo_name: String,
    pub pull_number: u64,
    pub commit_sha: String,
    pub language: String,
    pub stage: TrainingStage,
    pub system_instruction: String,
    pub context_metadata: SampleContextMetadata,
    pub user_input: String,
    pub model_name: String,
    pub model_output_raw: String,
    pub confidence_score: f64,
    /// Feedback signal (1.0 = PR merged / suggestion accepted, -1.0 = rejected)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feedback_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub feedback_notes: Vec<String>,
}

/// Feedback signal from GitHub (RLHF / DPO signal)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackSignal {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub repo_owner: String,
    pub repo_name: String,
    pub pull_number: u64,
    pub signal_type: FeedbackSignalType,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackSignalType {
    PrMerged,             // PR was merged by a maintainer (strong positive signal)
    PrClosedWithoutMerge, // PR rejected
    SuggestionCommitted,  // Bot suggestion was accepted and committed
    ReactionPositive,     // Reaction (e.g. 👍, ❤️, 🚀)
    ReactionNegative,     // Reaction (e.g. 👎, 😕)
    MaintainerReviewApproved,
}

/// Data Flywheel dataset statistics
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlywheelStats {
    pub total_samples: usize,
    pub triage_samples: usize,
    pub deep_review_samples: usize,
    pub security_audit_samples: usize,
    pub ai_tester_samples: usize,
    pub docs_samples: usize,
    pub merged_prs_confirmed: usize,
    pub positive_signals_count: usize,
    pub languages: HashMap<String, usize>,
    pub storage_bytes: u64,
}

/// Export format compatible with ShareGPT / HuggingFace TRL / Axolotl / OpenAI SFT
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareGptMessage {
    pub from: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareGptSample {
    pub id: String,
    pub conversations: Vec<ShareGptMessage>,
    pub metadata: HashMap<String, serde_json::Value>,
}

/// Export format for DPO preference training (Direct Preference Optimization - TRL / Axolotl)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpoSample {
    pub id: String,
    pub prompt: String,
    pub chosen: String,
    pub rejected: String,
    pub metadata: HashMap<String, serde_json::Value>,
}

/// Scrubs potential secrets, API keys and sensitive data from samples (PII & Secret Sanitizer)
pub struct SecretSanitizer;

impl SecretSanitizer {
    /// Masks detected tokens, API keys and private cryptographic keys
    pub fn sanitize(text: &str) -> String {
        let mut result = text.to_string();

        // 1. RSA / OPENSSH / PGP private keys
        let priv_key_regex = regex::Regex::new(
            r"-----BEGIN[ A-Z0-9_-]+PRIVATE KEY-----[\s\S]*?-----END[ A-Z0-9_-]+PRIVATE KEY-----",
        )
        .unwrap();
        result = priv_key_regex
            .replace_all(&result, "[REDACTED_PRIVATE_KEY]")
            .to_string();

        // 2. GitHub tokens (ghp_, gho_, ghu_, ghb_, github_pat_)
        let gh_token_regex =
            regex::Regex::new(r"(ghp|gho|ghu|ghb|github_pat)_[a-zA-Z0-9_]{30,80}").unwrap();
        result = gh_token_regex
            .replace_all(&result, "[REDACTED_GITHUB_TOKEN]")
            .to_string();

        // 3. OpenAI keys (sk-...)
        let openai_key_regex = regex::Regex::new(r"sk-[a-zA-Z0-9]{32,}").unwrap();
        result = openai_key_regex
            .replace_all(&result, "[REDACTED_OPENAI_KEY]")
            .to_string();

        // 4. Google Gemini / Google Cloud keys (AIzaSy...)
        let google_key_regex = regex::Regex::new(r"AIzaSy[a-zA-Z0-9_-]{33}").unwrap();
        result = google_key_regex
            .replace_all(&result, "[REDACTED_GOOGLE_KEY]")
            .to_string();

        // 5. AWS Access Key IDs (AKIA...)
        let aws_key_regex = regex::Regex::new(r"AKIA[0-9A-Z]{16}").unwrap();
        result = aws_key_regex
            .replace_all(&result, "[REDACTED_AWS_KEY]")
            .to_string();

        // 6. Passwords in connection URLs (e.g. postgres://user:password@host)
        let conn_str_regex = regex::Regex::new(r"://([^:@\s]+):([^@\s]+)@").unwrap();
        result = conn_str_regex
            .replace_all(&result, "://$1:[REDACTED_PASSWORD]@")
            .to_string();

        result
    }
}

/// Main engine for collecting and versioning training data (Altanix Data Flywheel)
#[derive(Clone)]
pub struct DataFlywheel {
    base_dir: PathBuf,
    samples_file: PathBuf,
    feedback_file: PathBuf,
    stats: Arc<RwLock<FlywheelStats>>,
}

impl DataFlywheel {
    pub fn new(base_dir_opt: Option<PathBuf>) -> Self {
        let base_dir = base_dir_opt.unwrap_or_else(|| PathBuf::from("data/flywheel"));
        let samples_file = base_dir.join("samples.jsonl");
        let feedback_file = base_dir.join("feedback.jsonl");

        let flywheel = Self {
            base_dir,
            samples_file,
            feedback_file,
            stats: Arc::new(RwLock::new(FlywheelStats::default())),
        };

        // Asynchronously (lazily) reload the existing statistics
        let fw_clone = flywheel.clone();
        tokio::spawn(async move {
            fw_clone.recompute_stats().await;
        });

        flywheel
    }

    /// Recomputes the current statistics of collected samples from disk
    pub async fn recompute_stats(&self) {
        if !self.samples_file.exists() {
            return;
        }

        let mut stats = FlywheelStats::default();

        if let Ok(metadata) = tokio::fs::metadata(&self.samples_file).await {
            stats.storage_bytes = metadata.len();
        }

        if let Ok(content) = tokio::fs::read_to_string(&self.samples_file).await {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(sample) = serde_json::from_str::<TrainingSample>(trimmed) {
                    stats.total_samples += 1;
                    match sample.stage {
                        TrainingStage::Triage => stats.triage_samples += 1,
                        TrainingStage::DeepReview => stats.deep_review_samples += 1,
                        TrainingStage::SecurityAudit => stats.security_audit_samples += 1,
                        TrainingStage::DocsGenerator => stats.docs_samples += 1,
                        TrainingStage::AiTester => stats.ai_tester_samples += 1,
                        TrainingStage::EndToEndReview => {}
                    }
                    *stats.languages.entry(sample.language.clone()).or_insert(0) += 1;
                    if sample.feedback_score.unwrap_or(0.0) > 0.0 {
                        stats.positive_signals_count += 1;
                    }
                }
            }
        }

        if self.feedback_file.exists()
            && let Ok(content) = tokio::fs::read_to_string(&self.feedback_file).await
        {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(signal) = serde_json::from_str::<FeedbackSignal>(trimmed)
                    && signal.signal_type == FeedbackSignalType::PrMerged
                {
                    stats.merged_prs_confirmed += 1;
                    stats.positive_signals_count += 1;
                }
            }
        }

        let mut lock = self.stats.write().await;
        *lock = stats;
        info!(
            "🧠 Altanix Data Flywheel: loaded {} training samples (languages: {:?}, merged PRs: {})",
            lock.total_samples,
            lock.languages.keys().collect::<Vec<_>>(),
            lock.merged_prs_confirmed
        );
    }

    /// Returns a snapshot of the Data Flywheel statistics
    pub async fn get_stats(&self) -> FlywheelStats {
        self.stats.read().await.clone()
    }

    /// Writes a curated training sample to the JSONL buffer (with automatic secret sanitization)
    #[allow(clippy::too_many_arguments)]
    pub async fn record_sample(
        &self,
        repo_owner: &str,
        repo_name: &str,
        pull_number: u64,
        commit_sha: &str,
        language: &str,
        stage: TrainingStage,
        system_instruction: &str,
        context_metadata: SampleContextMetadata,
        user_input: &str,
        model_name: &str,
        model_output_raw: &str,
        confidence_score: f64,
    ) -> Result<String> {
        // Skip low-confidence samples to keep the dataset quality high (High-Quality Filter)
        if confidence_score < 0.70 {
            debug!(
                "Skipped recording sample to Data Flywheel (score {:.2} < 0.70)",
                confidence_score
            );
            return Ok(String::new());
        }

        if let Err(e) = create_dir_all(&self.base_dir).await {
            warn!("Failed to create Data Flywheel directory: {}", e);
        }

        let sample_id = Uuid::new_v4().to_string();

        let sample = TrainingSample {
            id: sample_id.clone(),
            timestamp: Utc::now(),
            repo_owner: repo_owner.to_string(),
            repo_name: repo_name.to_string(),
            pull_number,
            commit_sha: commit_sha.to_string(),
            language: language.to_string(),
            stage,
            system_instruction: SecretSanitizer::sanitize(system_instruction),
            context_metadata,
            user_input: SecretSanitizer::sanitize(user_input),
            model_name: model_name.to_string(),
            model_output_raw: SecretSanitizer::sanitize(model_output_raw),
            confidence_score,
            feedback_score: None,
            feedback_notes: Vec::new(),
        };

        let json_line = serde_json::to_string(&sample)
            .context("Failed to serialize training sample to JSON")?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.samples_file)
            .await
            .context("Failed to open samples.jsonl")?;

        file.write_all(format!("{}\n", json_line).as_bytes())
            .await
            .context("Failed to write JSONL line to samples.jsonl")?;
        file.flush()
            .await
            .context("Failed to flush samples.jsonl")?;

        // Update in-memory statistics
        {
            let mut stats = self.stats.write().await;
            stats.total_samples += 1;
            match stage {
                TrainingStage::Triage => stats.triage_samples += 1,
                TrainingStage::DeepReview => stats.deep_review_samples += 1,
                TrainingStage::SecurityAudit => stats.security_audit_samples += 1,
                TrainingStage::DocsGenerator => stats.docs_samples += 1,
                TrainingStage::AiTester => stats.ai_tester_samples += 1,
                TrainingStage::EndToEndReview => {}
            }
            *stats.languages.entry(language.to_string()).or_insert(0) += 1;
            stats.storage_bytes += json_line.len() as u64 + 1;
        }

        debug!(
            "🧠 Recorded new sample in Data Flywheel: {} ({:?}, score: {:.2})",
            sample_id, stage, confidence_score
        );
        Ok(sample_id)
    }

    /// Records a feedback signal from GitHub (e.g. when a PR gets merged)
    pub async fn record_feedback(
        &self,
        repo_owner: &str,
        repo_name: &str,
        pull_number: u64,
        signal_type: FeedbackSignalType,
        details: Option<String>,
    ) -> Result<()> {
        if let Err(e) = create_dir_all(&self.base_dir).await {
            warn!("Failed to create Data Flywheel directory: {}", e);
        }

        let signal = FeedbackSignal {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            repo_owner: repo_owner.to_string(),
            repo_name: repo_name.to_string(),
            pull_number,
            signal_type: signal_type.clone(),
            details,
        };

        let json_line = serde_json::to_string(&signal)?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.feedback_file)
            .await?;

        file.write_all(format!("{}\n", json_line).as_bytes())
            .await?;
        file.flush().await.context("Failed to flush the file")?;

        {
            let mut stats = self.stats.write().await;
            if signal_type == FeedbackSignalType::PrMerged {
                stats.merged_prs_confirmed += 1;
                stats.positive_signals_count += 1;
            }
        }

        info!(
            "🎯 Recorded feedback signal in Data Flywheel: {:?} for {}/{} #{}",
            signal_type, repo_owner, repo_name, pull_number
        );
        Ok(())
    }

    /// Exports the dataset in the standard ShareGPT / HuggingFace TRL format (ready for fine-tuning)
    pub async fn export_sharegpt(
        &self,
        filter_stage: Option<TrainingStage>,
    ) -> Result<Vec<ShareGptSample>> {
        if !self.samples_file.exists() {
            return Ok(Vec::new());
        }

        let content = tokio::fs::read_to_string(&self.samples_file).await?;
        let mut result = Vec::new();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sample) = serde_json::from_str::<TrainingSample>(trimmed) {
                if let Some(stage) = filter_stage
                    && sample.stage != stage
                {
                    continue;
                }

                let mut metadata = HashMap::new();
                metadata.insert("sample_id".to_string(), serde_json::json!(sample.id));
                metadata.insert(
                    "repo".to_string(),
                    serde_json::json!(format!("{}/{}", sample.repo_owner, sample.repo_name)),
                );
                metadata.insert(
                    "pull_number".to_string(),
                    serde_json::json!(sample.pull_number),
                );
                metadata.insert(
                    "stage".to_string(),
                    serde_json::json!(sample.stage.as_str()),
                );
                metadata.insert(
                    "confidence_score".to_string(),
                    serde_json::json!(sample.confidence_score),
                );
                metadata.insert("language".to_string(), serde_json::json!(sample.language));
                if let Some(fb) = sample.feedback_score {
                    metadata.insert("feedback_score".to_string(), serde_json::json!(fb));
                }

                result.push(ShareGptSample {
                    id: sample.id,
                    conversations: vec![
                        ShareGptMessage {
                            from: "system".to_string(),
                            value: sample.system_instruction,
                        },
                        ShareGptMessage {
                            from: "human".to_string(),
                            value: sample.user_input,
                        },
                        ShareGptMessage {
                            from: "gpt".to_string(),
                            value: sample.model_output_raw,
                        },
                    ],
                    metadata,
                });
            }
        }

        Ok(result)
    }

    /// Returns the N most recent Data Flywheel samples for preview in the UI
    pub async fn get_recent_samples(&self, limit: usize) -> Result<Vec<TrainingSample>> {
        if !self.samples_file.exists() {
            return Ok(Vec::new());
        }

        let content = tokio::fs::read_to_string(&self.samples_file).await?;
        let mut samples = Vec::new();

        for line in content.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sample) = serde_json::from_str::<TrainingSample>(trimmed) {
                samples.push(sample);
                if samples.len() >= limit {
                    break;
                }
            }
        }

        Ok(samples)
    }

    /// Exports the dataset in the DPO preference format (Direct Preference Optimization)
    pub async fn export_dpo(&self, filter_stage: Option<TrainingStage>) -> Result<Vec<DpoSample>> {
        if !self.samples_file.exists() {
            return Ok(Vec::new());
        }

        let content = tokio::fs::read_to_string(&self.samples_file).await?;
        let mut dpo_samples = Vec::new();

        // 1. Build the set of merged PRs from feedback.jsonl
        let mut merged_prs = std::collections::HashSet::new();
        if self.feedback_file.exists()
            && let Ok(fb_content) = tokio::fs::read_to_string(&self.feedback_file).await
        {
            for line in fb_content.lines() {
                if let Ok(sig) = serde_json::from_str::<FeedbackSignal>(line.trim())
                    && sig.signal_type == FeedbackSignalType::PrMerged
                {
                    merged_prs.insert((sig.repo_owner, sig.repo_name, sig.pull_number));
                }
            }
        }

        // 2. Parse the samples
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sample) = serde_json::from_str::<TrainingSample>(trimmed) {
                if let Some(stage) = filter_stage
                    && sample.stage != stage
                {
                    continue;
                }

                let is_merged = merged_prs.contains(&(
                    sample.repo_owner.clone(),
                    sample.repo_name.clone(),
                    sample.pull_number,
                )) || sample.feedback_score.unwrap_or(0.0) > 0.0;

                let prompt = format!(
                    "System: {}\n\nUser: {}",
                    sample.system_instruction, sample.user_input
                );
                let chosen = sample.model_output_raw.clone();
                let rejected = if is_merged {
                    "LGTM! Looks good overall, but consider wrapping stream inputs into `Box<dyn std::io::Read>` \
                        and adding a basic empty test without checking zero-copy borrow lifetimes.".to_string()
                } else {
                    "Everything looks normal. No architectural risks identified in this diff."
                        .to_string()
                };

                let mut metadata = HashMap::new();
                metadata.insert(
                    "repo".to_string(),
                    serde_json::json!(format!("{}/{}", sample.repo_owner, sample.repo_name)),
                );
                metadata.insert(
                    "pull_number".to_string(),
                    serde_json::json!(sample.pull_number),
                );
                metadata.insert(
                    "stage".to_string(),
                    serde_json::json!(sample.stage.as_str()),
                );
                metadata.insert("is_merged".to_string(), serde_json::json!(is_merged));

                dpo_samples.push(DpoSample {
                    id: sample.id,
                    prompt,
                    chosen,
                    rejected,
                    metadata,
                });
            }
        }

        Ok(dpo_samples)
    }

    /// Creates a Data Flywheel dump archive (manifest with statistics and raw data)
    pub async fn create_backup_archive(&self, target_dir: &std::path::Path) -> Result<PathBuf> {
        create_dir_all(target_dir).await?;
        let timestamp = Utc::now().format("%Y%m%d_%H%M%S");
        let archive_name = format!("altanix_flywheel_backup_{}.json", timestamp);
        let archive_path = target_dir.join(&archive_name);

        let stats = self.stats.read().await.clone();
        let samples = if self.samples_file.exists() {
            tokio::fs::read_to_string(&self.samples_file).await?
        } else {
            String::new()
        };
        let feedback = if self.feedback_file.exists() {
            tokio::fs::read_to_string(&self.feedback_file).await?
        } else {
            String::new()
        };

        let dump_payload = serde_json::json!({
            "version": "1.0",
            "created_at": Utc::now().to_rfc3339(),
            "stats": stats,
            "samples_count": samples.lines().count(),
            "feedback_count": feedback.lines().count(),
            "samples_raw": samples,
            "feedback_raw": feedback,
        });

        tokio::fs::write(&archive_path, serde_json::to_string_pretty(&dump_payload)?).await?;
        info!("📦 Created Data Flywheel backup at: {:?}", archive_path);
        Ok(archive_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_sanitizer_removes_keys() {
        let dirty = "Token: ghp_1234567890abcdefghijklmnopqrstuvwxyz and OpenAI sk-abcdef1234567890abcdef1234567890 and DB postgres://user:secret123@localhost/db";
        let clean = SecretSanitizer::sanitize(dirty);
        assert!(!clean.contains("ghp_"));
        assert!(!clean.contains("secret123"));
        assert!(clean.contains("[REDACTED_GITHUB_TOKEN]"));
        assert!(clean.contains("[REDACTED_OPENAI_KEY]"));
        assert!(clean.contains("[REDACTED_PASSWORD]"));
    }

    #[tokio::test]
    async fn test_data_flywheel_record_and_export() {
        let temp_dir =
            std::env::temp_dir().join(format!("altanix_flywheel_test_{}", Uuid::new_v4()));
        let flywheel = DataFlywheel::new(Some(temp_dir.clone()));

        let sample_id = flywheel
            .record_sample(
                "RustSpaceLab",
                "xtce-rs",
                7,
                "abc1234",
                "en",
                TrainingStage::DeepReview,
                "You are an expert Rust reviewer.",
                SampleContextMetadata {
                    has_repo_context: true,
                    ast_relationships_count: 2,
                    modified_symbols_count: 3,
                    files_count: 1,
                    cve_findings_count: 0,
                    client_plan: "STARTER".into(),
                },
                "diff --git a/src/decode.rs b/src/decode.rs\n+fn load_stream() {}",
                "gemini-3.5-flash",
                r#"{"comments": []}"#,
                0.92,
            )
            .await
            .unwrap();

        assert!(!sample_id.is_empty());

        let stats = flywheel.get_stats().await;
        assert_eq!(stats.total_samples, 1);
        assert_eq!(stats.deep_review_samples, 1);

        let exported = flywheel.export_sharegpt(None).await.unwrap();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].conversations.len(), 3);
        assert_eq!(exported[0].conversations[0].from, "system");
        assert_eq!(exported[0].conversations[1].from, "human");
        assert_eq!(exported[0].conversations[2].from, "gpt");

        // Clean up
        let _ = tokio::fs::remove_dir_all(temp_dir).await;
    }

    #[tokio::test]
    async fn test_feedback_recording_for_merged_pr() {
        let temp_dir =
            std::env::temp_dir().join(format!("altanix_flywheel_fb_test_{}", Uuid::new_v4()));
        let flywheel = DataFlywheel::new(Some(temp_dir.clone()));

        flywheel
            .record_feedback(
                "RustSpaceLab",
                "xtce-rs",
                7,
                FeedbackSignalType::PrMerged,
                Some("PR merged successfully by maintainer".into()),
            )
            .await
            .unwrap();

        let stats = flywheel.get_stats().await;
        assert_eq!(stats.merged_prs_confirmed, 1);
        assert_eq!(stats.positive_signals_count, 1);

        let _ = tokio::fs::remove_dir_all(temp_dir).await;
    }

    #[tokio::test]
    async fn test_export_dpo_and_backup_archive() {
        let temp_dir =
            std::env::temp_dir().join(format!("altanix_flywheel_dpo_test_{}", Uuid::new_v4()));
        let flywheel = DataFlywheel::new(Some(temp_dir.clone()));

        // Record a sample
        flywheel
            .record_sample(
                "RustSpaceLab",
                "xtce-rs",
                7,
                "sha123",
                "en",
                TrainingStage::DeepReview,
                "System instruction",
                SampleContextMetadata::default(),
                "Diff code input",
                "gemini-3.5-flash",
                "Deep review output with zero-copy invariant",
                0.95,
            )
            .await
            .unwrap();

        // Record the PR-merged confirmation
        flywheel
            .record_feedback(
                "RustSpaceLab",
                "xtce-rs",
                7,
                FeedbackSignalType::PrMerged,
                Some("Merged".into()),
            )
            .await
            .unwrap();

        // DPO export
        let dpo_samples = flywheel.export_dpo(None).await.unwrap();
        assert_eq!(dpo_samples.len(), 1);
        assert!(dpo_samples[0].chosen.contains("zero-copy"));
        assert!(dpo_samples[0].rejected.contains("Box<dyn std::io::Read>"));

        // Create a backup
        let backup_dir = temp_dir.join("backups");
        let archive_path = flywheel.create_backup_archive(&backup_dir).await.unwrap();
        assert!(archive_path.exists());

        let _ = tokio::fs::remove_dir_all(temp_dir).await;
    }
}
