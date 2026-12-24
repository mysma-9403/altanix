use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info};

#[derive(Debug, Serialize, Deserialize)]
struct GitHubAppClaims {
    iat: i64,
    exp: i64,
    iss: String,
}

#[derive(Debug, Deserialize)]
struct InstallationTokenResponse {
    token: String,
    expires_at: chrono::DateTime<Utc>,
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at: chrono::DateTime<Utc>,
}

/// Zarządca uwierzytelniania GitHub App: generowanie JWT oraz automatyczne
/// pobieranie i odnawianie Installation Access Tokens
#[derive(Clone)]
pub struct GitHubAppAuth {
    app_id: u64,
    encoding_key: Arc<EncodingKey>,
    client: reqwest::Client,
    token_cache: Arc<RwLock<HashMap<u64, CachedToken>>>,
}

impl GitHubAppAuth {
    /// Inicjalizuje uwierzytelnianie GitHub App z kluczem prywatnym RSA (.pem)
    pub fn new(app_id: u64, private_key_pem: &str) -> Result<Self> {
        let encoding_key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
            .context("Niepoprawny klucz prywatny RSA (.pem) dla GitHub App")?;

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .user_agent("SentinelAI-GitHub-App-Auth/0.1.0")
            .build()
            .unwrap_or_default();

        Ok(Self {
            app_id,
            encoding_key: Arc::new(encoding_key),
            client,
            token_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Generuje krótkotrwały JWT (RS256) do autoryzacji żądań na poziomie aplikacji
    pub fn generate_app_jwt(&self) -> Result<String> {
        let now = Utc::now();
        let iat = (now - Duration::seconds(60)).timestamp(); // 60s w przeszłość na wypadek desynchronizacji zegarów
        let exp = (now + Duration::minutes(9)).timestamp(); // Maksimum dozwolone przez GitHub to 10 minut

        let claims = GitHubAppClaims {
            iat,
            exp,
            iss: self.app_id.to_string(),
        };

        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some("JWT".to_string());

        let token = encode(&header, &claims, &self.encoding_key)
            .context("Błąd podczas podpisywania JWT kluczem RSA")?;

        Ok(token)
    }

    /// Pobiera ważny token instalacji (z pamięci podręcznej lub wymieniając JWT w GitHub API)
    pub async fn get_installation_token(&self, installation_id: u64) -> Result<String> {
        // 1. Sprawdź pamięć podręczną (z 5-minutowym marginesem bezpieczeństwa)
        {
            let cache = self.token_cache.read().await;
            if let Some(cached) = cache.get(&installation_id) {
                if cached.expires_at > Utc::now() + Duration::minutes(5) {
                    debug!(
                        "Użyto stokenizowanego tokenu z cache dla instalacji {}",
                        installation_id
                    );
                    return Ok(cached.token.clone());
                }
            }
        }

        // 2. Wymiana JWT na Installation Access Token
        let jwt = self.generate_app_jwt()?;
        let url = format!(
            "https://api.github.com/app/installations/{}/access_tokens",
            installation_id
        );

        info!(
            "Wymiana JWT na Installation Token dla instalacji ID: {}",
            installation_id
        );

        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", jwt))
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .context("Błąd żądania do GitHub API przy pobieraniu tokenu instalacji")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            error!(
                "GitHub API odrzuciło wymianę tokenu {}: {}",
                status, err_body
            );
            anyhow::bail!("GitHub App token error: {} - {}", status, err_body);
        }

        let token_resp: InstallationTokenResponse = resp
            .json()
            .await
            .context("Błąd parsowania odpowiedzi Installation Token z GitHub API")?;

        // 3. Zapisz w pamięci podręcznej
        {
            let mut cache = self.token_cache.write().await;
            cache.insert(
                installation_id,
                CachedToken {
                    token: token_resp.token.clone(),
                    expires_at: token_resp.expires_at,
                },
            );
        }

        info!(
            "✅ Uzyskano nowy token instalacji dla ID: {} (wygasa: {})",
            installation_id, token_resp.expires_at
        );
        Ok(token_resp.token)
    }

    /// Pobiera listę wszystkich aktywnych instalacji aplikacji GitHub
    pub async fn list_installations(&self) -> Result<Vec<serde_json::Value>> {
        let jwt = self.generate_app_jwt()?;
        let resp = self
            .client
            .get("https://api.github.com/app/installations")
            .header("Authorization", format!("Bearer {}", jwt))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "Altanix-Bot")
            .send()
            .await
            .context("Błąd pobierania listy instalacji GitHub App")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err = resp.text().await.unwrap_or_default();
            anyhow::bail!("GitHub App list installations error: {} - {}", status, err);
        }

        let list: Vec<serde_json::Value> = resp.json().await?;
        Ok(list)
    }

    /// Wyszukuje ID instalacji GitHub App dla podanego właściciela repozytorium (użytkownik lub organizacja)
    pub async fn find_installation_id_for_owner(&self, owner: &str) -> Result<Option<u64>> {
        let installs = self.list_installations().await?;
        for inst in installs {
            if let Some(login) = inst
                .get("account")
                .and_then(|a| a.get("login"))
                .and_then(|l| l.as_str())
            {
                if login.eq_ignore_ascii_case(owner) {
                    if let Some(id) = inst.get("id").and_then(|i| i.as_u64()) {
                        return Ok(Some(id));
                    }
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live smoke test; runs only when GitHub App credentials are provided through
    /// `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY_PATH`.
    #[tokio::test]
    async fn test_query_github_installations() {
        let (Ok(app_id), Ok(key_path)) = (
            std::env::var("GITHUB_APP_ID"),
            std::env::var("GITHUB_APP_PRIVATE_KEY_PATH"),
        ) else {
            eprintln!("skipping: GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY_PATH not set");
            return;
        };
        let Ok(app_id) = app_id.trim().parse::<u64>() else {
            eprintln!("skipping: GITHUB_APP_ID is not a number");
            return;
        };
        let Ok(pem) = std::fs::read_to_string(&key_path) else {
            eprintln!("skipping: cannot read {key_path}");
            return;
        };
        let auth = GitHubAppAuth::new(app_id, &pem).expect("valid RSA private key");
        match auth.list_installations().await {
            Ok(installs) => {
                println!("{} installation(s) found", installs.len());
                for inst in &installs {
                    println!(
                        "installation id={} account={} target_type={}",
                        inst["id"].as_u64().unwrap_or(0),
                        inst["account"]["login"],
                        inst["target_type"]
                    );
                }
            }
            Err(e) => println!("listing installations failed: {e}"),
        }
    }
}
