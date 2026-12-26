//! Disk cache of validated model answers. The key is a hash of the exact
//! prompt (which embeds the diff and context), the stage schema and the
//! provider/model identity, so an identical request on the same commit is
//! answered without a network call, for free. Entries expire after a TTL.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::debug;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedAnswer {
    pub json: String,
    pub engine: String,
    pub stored_at: u64,
}

pub struct LlmCache {
    dir: PathBuf,
    ttl: Duration,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl LlmCache {
    pub fn new(dir: PathBuf, ttl: Duration) -> Self {
        Self { dir, ttl }
    }

    /// Hex SHA-256 over the parts, separated so that boundaries cannot collide.
    pub fn key(parts: &[&str]) -> String {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    fn path_for(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    /// A fresh, well-formed entry; missing, expired or corrupt files count as misses.
    pub fn get(&self, key: &str) -> Option<CachedAnswer> {
        let path = self.path_for(key);
        let text = std::fs::read_to_string(&path).ok()?;
        let entry: CachedAnswer = serde_json::from_str(&text).ok()?;
        if now_secs().saturating_sub(entry.stored_at) > self.ttl.as_secs() {
            debug!(path = %path.display(), "cached model answer expired");
            let _ = std::fs::remove_file(&path);
            return None;
        }
        Some(entry)
    }

    /// Best effort: a cache that cannot be written never fails a review.
    pub fn put(&self, key: &str, json: &str, engine: &str) {
        let entry = CachedAnswer {
            json: json.to_string(),
            engine: engine.to_string(),
            stored_at: now_secs(),
        };
        let result = std::fs::create_dir_all(&self.dir).and_then(|_| {
            let tmp = self.dir.join(format!("{key}.{}.tmp", std::process::id()));
            std::fs::write(&tmp, serde_json::to_string(&entry).unwrap_or_default())?;
            std::fs::rename(&tmp, self.path_for(key))
        });
        if let Err(e) = result {
            debug!(error = %e, dir = %self.dir.display(), "could not write the model answer cache");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_round_trip_expire_and_ignore_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let cache = LlmCache::new(dir.path().join("llm"), Duration::from_secs(3600));
        let key = LlmCache::key(&["prompt", "schema", "model"]);
        assert_ne!(
            key,
            LlmCache::key(&["prompt", "schemamodel", ""]),
            "boundaries matter"
        );
        assert!(cache.get(&key).is_none());
        cache.put(&key, r#"{"a":1}"#, "test-model");
        let hit = cache.get(&key).unwrap();
        assert_eq!(hit.json, r#"{"a":1}"#);
        assert_eq!(hit.engine, "test-model");

        std::fs::write(cache.path_for("broken"), "not json").unwrap();
        assert!(cache.get("broken").is_none());

        let expired = LlmCache::new(dir.path().join("llm"), Duration::from_secs(0));
        std::fs::write(
            expired.path_for("old"),
            serde_json::to_string(&CachedAnswer {
                json: "{}".into(),
                engine: "m".into(),
                stored_at: now_secs() - 10,
            })
            .unwrap(),
        )
        .unwrap();
        assert!(expired.get("old").is_none());
        assert!(
            !expired.path_for("old").exists(),
            "expired entries are removed"
        );
    }
}
