use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VisitData {
    pub total_visits: u64,
    pub unique_visitors: usize,
    pub by_path: HashMap<String, u64>,
    pub last_visit: Option<DateTime<Utc>>,
    #[serde(skip)]
    pub known_ips: HashSet<String>,
}

#[derive(Clone)]
pub struct VisitTracker {
    data: Arc<RwLock<VisitData>>,
    storage_path: Option<PathBuf>,
}

impl VisitTracker {
    pub fn new(storage_path: Option<PathBuf>) -> Self {
        let initial_data = if let Some(ref path) = storage_path {
            if path.exists() {
                match std::fs::read_to_string(path) {
                    Ok(content) => match serde_json::from_str::<VisitData>(&content) {
                        Ok(mut data) => {
                            info!(
                                "📊 Załadowano licznik wejść z {:?}: {} wizyt",
                                path, data.total_visits
                            );
                            // Inicjalizuj known_ips rozmiarem z pliku
                            data.known_ips = HashSet::new();
                            data
                        }
                        Err(e) => {
                            warn!(
                                "Niepoprawny format pliku wizyt {:?}: {}. Inicjalizacja od 0.",
                                path, e
                            );
                            VisitData::default()
                        }
                    },
                    Err(e) => {
                        warn!(
                            "Nie udało się odczytać {:?}: {}. Inicjalizacja od 0.",
                            path, e
                        );
                        VisitData::default()
                    }
                }
            } else {
                VisitData::default()
            }
        } else {
            VisitData::default()
        };

        Self {
            data: Arc::new(RwLock::new(initial_data)),
            storage_path,
        }
    }

    /// Rejestruje wejście na daną ścieżkę z opcjonalnym adresem IP
    pub async fn record_visit(&self, path: &str, ip: Option<&str>) -> u64 {
        let mut data = self.data.write().await;
        data.total_visits += 1;
        *data.by_path.entry(path.to_string()).or_insert(0) += 1;
        data.last_visit = Some(Utc::now());

        if let Some(client_ip) = ip {
            let trimmed = client_ip.trim();
            if !trimmed.is_empty() && data.known_ips.insert(trimmed.to_string()) {
                data.unique_visitors = data.known_ips.len();
            }
        }
        if data.unique_visitors == 0 && data.total_visits > 0 {
            data.unique_visitors = 1;
        }

        let total = data.total_visits;
        let clone_data = data.clone();
        drop(data);

        // Zapis asynchroniczny na dysku
        if let Some(storage_path) = self.storage_path.clone() {
            tokio::spawn(async move {
                if let Some(parent) = storage_path.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                if let Ok(json) = serde_json::to_string_pretty(&clone_data) {
                    let _ = tokio::fs::write(&storage_path, json).await;
                }
            });
        }

        total
    }

    /// Pobiera aktualne statystyki wejść
    pub async fn get_stats(&self) -> VisitData {
        self.data.read().await.clone()
    }

    /// Pobiera łączną liczbę wejść
    #[allow(dead_code)]
    pub async fn get_total(&self) -> u64 {
        self.data.read().await.total_visits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_visit_tracker_recording() {
        let tracker = VisitTracker::new(None);
        assert_eq!(tracker.get_total().await, 0);

        let t1 = tracker.record_visit("/", Some("192.168.1.1")).await;
        assert_eq!(t1, 1);

        let t2 = tracker.record_visit("/pl", Some("192.168.1.2")).await;
        assert_eq!(t2, 2);

        // Powtórne wejście z tego samego IP
        let t3 = tracker.record_visit("/", Some("192.168.1.1")).await;
        assert_eq!(t3, 3);

        let stats = tracker.get_stats().await;
        assert_eq!(stats.total_visits, 3);
        assert_eq!(stats.unique_visitors, 2);
        assert_eq!(*stats.by_path.get("/").unwrap(), 2);
        assert_eq!(*stats.by_path.get("/pl").unwrap(), 1);
        assert!(stats.last_visit.is_some());
    }
}
