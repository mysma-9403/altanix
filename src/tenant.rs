use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

/// Normalizes an e-mail address (prevents alias tricks and duplicate sign-ups)
pub fn normalize_email(email: &str) -> Result<String, &'static str> {
    let email = email.trim().to_lowercase();
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err("Nieprawidłowy format adresu e-mail");
    }
    let (mut local, mut domain) = (parts[0].to_string(), parts[1].to_string());

    // 1. Strip '+' subaddressing (e.g. 'jan.kowalski+newsletter@gmail.com' -> 'jan.kowalski')
    if let Some(idx) = local.find('+') {
        local = local[..idx].to_string();
    }

    // 2. Unify Google domains (googlemail.com -> gmail.com) and ignore dots
    // In Gmail, 'j.a.n.k.o.w.a.l.s.k.i' and 'jankowalski' are EXACTLY the same mailbox.
    if domain == "googlemail.com" {
        domain = "gmail.com".to_string();
    }
    if domain == "gmail.com" {
        local = local.replace('.', "");
    }

    // 3. Block temporary and disposable domains (disposable / burner emails)
    const BLOCKED_DOMAINS: &[&str] = &[
        "tempmail.com",
        "10minutemail.com",
        "mailinator.com",
        "guerrillamail.com",
        "trashmail.com",
        "throwawaymail.com",
        "yopmail.com",
        "sharklasers.com",
        "getairmail.com",
        "dispostable.com",
        "temp-mail.org",
        "fakeinbox.com",
        "generator.email",
        "mohmal.com",
        "mytemp.email",
        "nada.ltd",
        "burnermail.io",
        "dropmail.me",
        "emailondeck.com",
        "crazymailing.com",
        "inboxkitten.com",
        "tmpmail.net",
        "tmpmail.org",
        "mohmal.im",
        "tempail.com",
        "disposablemail.com",
        "spambog.com",
        "maildrop.cc",
        "armyspy.com",
        "cuvox.de",
        "dayrep.com",
        "fleckens.hu",
        "gustr.com",
        "euploading.com",
        "temp-mail.io",
        "guerrillamailblock.com",
        "grr.la",
        "pokemail.net",
        "spam4.me",
        "mailnesia.com",
        "discard.email",
        "tempmailo.com",
        "emailfake.com",
        "fakemail.net",
        "mailsac.com",
        "getnada.com",
        "inboxbear.com",
        "trashmail.de",
        "wegwerfmail.de",
        "byom.de",
        "muellmail.com",
    ];

    if BLOCKED_DOMAINS
        .iter()
        .any(|&d| domain == d || domain.ends_with(&format!(".{}", d)))
    {
        return Err(
            "Domeny e-mail jednorazowych/tymczasowych są zablokowane. Podaj prawdziwy adres e-mail.",
        );
    }

    if local.is_empty() {
        return Err("Nieprawidłowy adres e-mail");
    }

    Ok(format!("{}@{}", local, domain))
}

/// Validates the organization name against links and spam content submitted by automated bots
pub fn validate_organization_name(org_name: &str) -> Result<(), &'static str> {
    let trimmed = org_name.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.chars().count() > 120 {
        return Err("Nazwa organizacji zawiera niedozwolone znaki lub jest za długa.");
    }

    let lower = trimmed.to_lowercase();
    if lower.contains("http://") || lower.contains("https://") || lower.contains("www.") {
        return Err("Nazwa organizacji zawiera niedozwolone linki lub treści spamowe.");
    }

    if (lower.contains('$') || lower.contains('€') || lower.contains('₽'))
        && lower.chars().any(|c| c.is_ascii_digit())
    {
        return Err("Nazwa organizacji zawiera niedozwolone linki lub treści spamowe.");
    }

    const SPAM_KEYWORDS: &[&str] = &[
        "balans",
        "fartuna",
        "casino",
        "kazino",
        "jackpot",
        "airdrop",
        "giveaway",
        "viagra",
        "porn",
        "withdraw",
        "payout",
        "crypto bonus",
        "free money",
    ];
    if SPAM_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return Err("Nazwa organizacji zawiera niedozwolone linki lub treści spamowe.");
    }

    let words: Vec<&str> = lower.split_whitespace().collect();
    if words.len() >= 2 {
        const SUSPICIOUS_TLDS: &[&str] = &[
            ".com", ".net", ".org", ".ru", ".xyz", ".top", ".site", ".online", ".info", ".biz",
            ".shop", ".cc", ".pw", ".club", ".click", ".link", ".su", ".tk", ".ml", ".ga", ".cf",
            ".gq",
        ];
        for w in words {
            let clean = w.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            if let Some(tld) = SUSPICIOUS_TLDS.iter().find(|&&t| clean.ends_with(t)) {
                let prefix = &clean[..clean.len() - tld.len()];
                if prefix.chars().count() >= 2 {
                    return Err("Nazwa organizacji zawiera niedozwolone linki lub treści spamowe.");
                }
            }
        }
    }

    Ok(())
}

/// Salted password hashing (SHA-256)
pub fn hash_password(password: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{}:{}", salt, password).as_bytes());
    hex::encode(hasher.finalize())
}

/// User account registered through the dashboard (one per organization)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccount {
    pub id: String,
    pub email: String,
    pub canonical_email: String,
    pub password_hash: String,
    pub salt: String,
    pub organization_name: String,
    pub tenant_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Per-installation configuration of the self-hosted bot.
///
/// Records written by older versions may still carry `plan`, `trial_*`, `lifetime`,
/// `gemini_api_key` or `openai_api_key` fields; serde ignores unknown fields, so those
/// records keep loading and the obsolete values are dropped on the next save.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantConfig {
    /// Globally unique, secure UUID v4 identifier (protects against IDOR attacks and ID guessing)
    pub tenant_id: String,
    pub name: String,
    /// Custom GitHub access token (if different from the app's default token)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_github_token: Option<String>,
    /// Organization-specific custom security and compliance rules
    #[serde(default)]
    pub custom_security_rules: Vec<String>,
    /// Minimum confidence threshold for posting a comment (default 0.85)
    #[serde(default = "default_min_confidence")]
    pub min_confidence_score: f64,
    /// Preferred language for comments and reports (e.g. "en", "pl", "de", "es", "fr", "auto"; default "en")
    #[serde(default = "default_language")]
    pub language: String,
    /// Organization registration date
    #[serde(default = "chrono::Utc::now")]
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// E-mail address of the account owner
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    /// Normalized e-mail address (anti-abuse)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_email: Option<String>,
}

fn default_language() -> String {
    "en".to_string()
}

fn default_min_confidence() -> f64 {
    0.85
}

impl TenantConfig {
    /// Builds a precise language directive for LLM models
    #[allow(dead_code)]
    pub fn get_language_directive(&self) -> &'static str {
        Self::resolve_language_directive(&self.language)
    }

    pub fn resolve_language_directive(lang: &str) -> &'static str {
        crate::language::resolve_language_directive(lang)
    }
}

/// Vault and configuration manager for organizations and user accounts (Tenant Store)
#[derive(Clone)]
pub struct TenantStore {
    // Mapping: installation_id -> UUID
    installation_to_uuid: Arc<RwLock<HashMap<u64, Uuid>>>,
    // Map: UUID -> TenantConfig
    tenants: Arc<RwLock<HashMap<Uuid, TenantConfig>>>,
    // User registry: canonical_email -> UserAccount
    users_by_email: Arc<RwLock<HashMap<String, UserAccount>>>,
    // User registry: user_id -> canonical_email
    users_by_id: Arc<RwLock<HashMap<String, String>>>,
    // Active session tokens: session_token -> user_id
    sessions: Arc<RwLock<HashMap<String, String>>>,
    // Path to the persistence file
    storage_path: Option<String>,
}

/// On-disk layout of the store. Snapshots written by older versions also contain a
/// `trials` ledger; serde ignores it when loading.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistentStoreSnapshot {
    tenants: Vec<TenantConfig>,
    users: Vec<UserAccount>,
    #[serde(default)]
    installations: Vec<(u64, String)>,
}

impl Default for TenantStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TenantStore {
    /// Opens the store persisted at `data/tenant_store.json`.
    pub fn new() -> Self {
        Self::new_with_storage(Some("data/tenant_store.json".to_string()))
    }

    /// Opens a store persisted at `storage_path` (`None` keeps everything in memory).
    pub fn new_with_storage(storage_path: Option<String>) -> Self {
        let store = Self {
            installation_to_uuid: Arc::new(RwLock::new(HashMap::new())),
            tenants: Arc::new(RwLock::new(HashMap::new())),
            users_by_email: Arc::new(RwLock::new(HashMap::new())),
            users_by_id: Arc::new(RwLock::new(HashMap::new())),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            storage_path,
        };

        // Load the snapshot from disk if it exists
        if let Some(ref path) = store.storage_path {
            store.load_from_disk_sync(path);
        }

        store
    }

    fn load_from_disk_sync(&self, path_str: &str) {
        let path = Path::new(path_str);
        if !path.exists() {
            return;
        }
        if let Ok(content) = std::fs::read_to_string(path)
            && let Ok(snapshot) = serde_json::from_str::<PersistentStoreSnapshot>(&content)
        {
            // Populate the structures synchronously during initialization
            if let Ok(mut tenants_map) = self.tenants.try_write() {
                for t in snapshot.tenants {
                    if let Ok(uuid) = Uuid::parse_str(&t.tenant_id) {
                        tenants_map.insert(uuid, t);
                    }
                }
            }
            if let Ok(mut users_email) = self.users_by_email.try_write()
                && let Ok(mut users_id) = self.users_by_id.try_write()
            {
                for u in snapshot.users {
                    users_id.insert(u.id.clone(), u.canonical_email.clone());
                    users_email.insert(u.canonical_email.clone(), u);
                }
            }
            if let Ok(mut inst_map) = self.installation_to_uuid.try_write() {
                for (id, uuid_str) in snapshot.installations {
                    if let Ok(uuid) = Uuid::parse_str(&uuid_str) {
                        inst_map.insert(id, uuid);
                    }
                }
            }
        }
    }

    pub async fn save_to_disk(&self) {
        let path_str = match &self.storage_path {
            Some(p) => p.clone(),
            None => return,
        };

        let tenants: Vec<TenantConfig> = {
            let t = self.tenants.read().await;
            t.values().cloned().collect()
        };
        let users: Vec<UserAccount> = {
            let u = self.users_by_email.read().await;
            u.values().cloned().collect()
        };
        let installations: Vec<(u64, String)> = {
            let inst = self.installation_to_uuid.read().await;
            inst.iter().map(|(k, v)| (*k, v.to_string())).collect()
        };

        let snapshot = PersistentStoreSnapshot {
            tenants,
            users,
            installations,
        };

        if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
            if let Some(parent) = Path::new(&path_str).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&path_str, json);
        }
    }

    /// Registers a new dashboard user and creates the organization record for it
    pub async fn register_user(
        &self,
        email: &str,
        password: &str,
        organization_name: &str,
    ) -> Result<(UserAccount, TenantConfig), String> {
        // 1. Validate the format and normalize the e-mail address (strip Gmail dots and '+' aliases)
        let canonical = normalize_email(email)?;
        let original_email = email.trim().to_string();

        if password.len() < 8 {
            return Err("Hasło musi mieć co najmniej 8 znaków".to_string());
        }

        let org_clean = organization_name.trim();
        validate_organization_name(org_clean).map_err(|e| e.to_string())?;
        let org_name = if org_clean.is_empty() {
            format!("Org: {}", original_email)
        } else {
            org_clean.to_string()
        };

        // 2. Check whether an account with this canonical_email already exists
        {
            let users = self.users_by_email.read().await;
            if users.contains_key(&canonical) {
                return Err(format!(
                    "Konto z adresem e-mail {} (lub tożsamym aliasem) już istnieje. Zaloguj się.",
                    original_email
                ));
            }
        }

        // 3. Create the tenant UUID and the organization record
        let tenant_uuid = Uuid::new_v4();
        let tenant_id_str = tenant_uuid.to_string();

        let tenant_config = TenantConfig {
            tenant_id: tenant_id_str.clone(),
            name: org_name.clone(),
            custom_github_token: None,
            custom_security_rules: Vec::new(),
            min_confidence_score: 0.85,
            language: default_language(),
            created_at: chrono::Utc::now(),
            user_email: Some(original_email.clone()),
            canonical_email: Some(canonical.clone()),
        };

        // 4. Hash the password with a unique cryptographic salt
        let salt = Uuid::new_v4().to_string();
        let password_hash = hash_password(password, &salt);
        let user_id = Uuid::new_v4().to_string();

        let user = UserAccount {
            id: user_id.clone(),
            email: original_email,
            canonical_email: canonical.clone(),
            password_hash,
            salt,
            organization_name: org_name,
            tenant_id: tenant_id_str,
            created_at: chrono::Utc::now(),
        };

        // 5. Store in the registries
        {
            let mut tenants_map = self.tenants.write().await;
            tenants_map.insert(tenant_uuid, tenant_config.clone());
        }
        {
            let mut users_map = self.users_by_email.write().await;
            let mut users_id_map = self.users_by_id.write().await;
            users_map.insert(canonical.clone(), user.clone());
            users_id_map.insert(user_id, canonical);
        }

        self.save_to_disk().await;

        Ok((user, tenant_config))
    }

    /// Authenticates a user (login)
    pub async fn authenticate_user(
        &self,
        email: &str,
        password: &str,
    ) -> Result<(UserAccount, TenantConfig), String> {
        let canonical = normalize_email(email)?;

        let user = {
            let users = self.users_by_email.read().await;
            users
                .get(&canonical)
                .cloned()
                .ok_or_else(|| "Nieprawidłowy adres e-mail lub hasło".to_string())?
        };

        let calculated_hash = hash_password(password, &user.salt);
        if calculated_hash != user.password_hash {
            return Err("Nieprawidłowy adres e-mail lub hasło".to_string());
        }

        let tenant = self
            .get_tenant_by_uuid(&user.tenant_id)
            .await
            .ok_or_else(|| {
                "Nie odnaleziono konfiguracji organizacji powiązanej z kontem".to_string()
            })?;

        Ok((user, tenant))
    }

    /// Creates an active session for a logged-in user
    pub async fn create_session(&self, user_id: &str) -> String {
        let token = Uuid::new_v4().to_string();
        let mut sessions = self.sessions.write().await;
        sessions.insert(token.clone(), user_id.to_string());
        token
    }

    /// Looks up a user by session token
    pub async fn get_user_by_session(&self, token: &str) -> Option<UserAccount> {
        let user_id = {
            let sessions = self.sessions.read().await;
            sessions.get(token)?.clone()
        };
        let canonical = {
            let users_id = self.users_by_id.read().await;
            users_id.get(&user_id)?.clone()
        };
        let users = self.users_by_email.read().await;
        users.get(&canonical).cloned()
    }

    /// Returns the existing tenant or creates a new record with a cryptographic UUID v4 for the GitHub App installation
    pub async fn get_or_create_tenant(&self, installation_id: u64) -> TenantConfig {
        {
            let map_inst = self.installation_to_uuid.read().await;
            if let Some(uuid) = map_inst.get(&installation_id) {
                let map_tenants = self.tenants.read().await;
                if let Some(config) = map_tenants.get(uuid) {
                    return config.clone();
                }
            }
        }

        // If it does not exist, create a new one with a random cryptographic UUID v4
        let new_uuid = Uuid::new_v4();
        let new_config = TenantConfig {
            tenant_id: new_uuid.to_string(),
            name: format!("Organization #{}", installation_id),
            custom_github_token: None,
            custom_security_rules: Vec::new(),
            min_confidence_score: 0.85,
            language: default_language(),
            created_at: chrono::Utc::now(),
            user_email: None,
            canonical_email: None,
        };

        {
            let mut map_inst = self.installation_to_uuid.write().await;
            let mut map_tenants = self.tenants.write().await;
            map_inst.insert(installation_id, new_uuid);
            map_tenants.insert(new_uuid, new_config.clone());
        }

        self.save_to_disk().await;

        new_config
    }

    /// Compatibility alias for get_or_create_tenant
    pub async fn get_tenant(&self, installation_id: u64) -> TenantConfig {
        self.get_or_create_tenant(installation_id).await
    }

    /// Fetches a tenant configuration directly by its unique UUID
    pub async fn get_tenant_by_uuid(&self, uuid_str: &str) -> Option<TenantConfig> {
        let uuid = Uuid::parse_str(uuid_str).ok()?;
        let map_tenants = self.tenants.read().await;
        map_tenants.get(&uuid).cloned()
    }

    /// Fetches a tenant configuration by Altanix API token (e.g. `alt_live_<uuid>` or a bare UUID)
    pub async fn get_tenant_by_token(&self, token: &str) -> Option<TenantConfig> {
        let clean = token
            .trim()
            .trim_start_matches("alt_live_")
            .trim_start_matches("alt_test_");
        self.get_tenant_by_uuid(clean).await
    }

    /// Registers or updates a tenant configuration for the given installation
    pub async fn register_tenant(&self, installation_id: u64, mut config: TenantConfig) {
        let mut map_inst = self.installation_to_uuid.write().await;
        let mut map_tenants = self.tenants.write().await;

        let uuid = if let Some(existing_uuid) = map_inst.get(&installation_id) {
            *existing_uuid
        } else if let Ok(parsed_uuid) = Uuid::parse_str(&config.tenant_id) {
            map_inst.insert(installation_id, parsed_uuid);
            parsed_uuid
        } else {
            let new_uuid = Uuid::new_v4();
            map_inst.insert(installation_id, new_uuid);
            new_uuid
        };

        if let Some(existing) = map_tenants.get(&uuid) {
            config.created_at = existing.created_at;
        }

        config.tenant_id = uuid.to_string();
        map_tenants.insert(uuid, config);
        drop(map_inst);
        drop(map_tenants);
        self.save_to_disk().await;
    }

    /// Updates a tenant configuration directly by UUID (the registration date and the owner's e-mail are preserved; the form cannot overwrite them)
    pub async fn update_tenant_by_uuid(
        &self,
        uuid_str: &str,
        mut config: TenantConfig,
    ) -> Result<TenantConfig, &'static str> {
        let uuid = Uuid::parse_str(uuid_str).map_err(|_| "Invalid tenant UUID format")?;
        config.tenant_id = uuid.to_string();
        let mut map_tenants = self.tenants.write().await;
        if let Some(existing) = map_tenants.get(&uuid) {
            config.created_at = existing.created_at;
            config.user_email = existing.user_email.clone();
            config.canonical_email = existing.canonical_email.clone();
        } else {
            return Err("No organization found for the given UUID");
        }
        map_tenants.insert(uuid, config.clone());
        drop(map_tenants);
        self.save_to_disk().await;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_email_normalization_and_alias_stripping() {
        // Plain e-mail
        assert_eq!(
            normalize_email("User@Example.COM").unwrap(),
            "user@example.com"
        );

        // '+' alias
        assert_eq!(
            normalize_email("jan.kowalski+test14@firma.pl").unwrap(),
            "jan.kowalski@firma.pl"
        );

        // Gmail with dots and a plus alias
        assert_eq!(
            normalize_email("J.a.n.K.o.w.a.l.s.k.i+newsletter@gmail.com").unwrap(),
            "jankowalski@gmail.com"
        );

        // Googlemail is mapped to gmail.com with dots removed
        assert_eq!(
            normalize_email("jankowalski@googlemail.com").unwrap(),
            "jankowalski@gmail.com"
        );

        // Invalid format
        assert!(normalize_email("nie-ma-malpy").is_err());
        assert!(normalize_email("@brak-loginu.pl").is_err());
    }

    #[test]
    fn test_disposable_email_blocking() {
        assert!(normalize_email("hacker@10minutemail.com").is_err());
        assert!(normalize_email("abuser@tempmail.com").is_err());
        assert!(normalize_email("test@mailinator.com").is_err());
        assert!(normalize_email("throwaway@guerrillamail.com").is_err());
    }

    #[tokio::test]
    async fn test_register_user_rejects_duplicates_and_aliases() {
        let store = TenantStore::new_with_storage(None);

        // 1. First registration creates the account and its organization record
        let res1 = store
            .register_user("jan.kowalski@gmail.com", "SuperHaslo123!", "Kowalski Dev")
            .await;
        assert!(res1.is_ok());
        let (user1, tenant1) = res1.unwrap();
        assert_eq!(tenant1.name, "Kowalski Dev");
        assert_eq!(
            tenant1.user_email.as_deref(),
            Some("jan.kowalski@gmail.com")
        );
        assert_eq!(user1.tenant_id, tenant1.tenant_id);

        // 2. Registering the same e-mail again -> error, account already exists
        let res_dup = store
            .register_user("jan.kowalski@gmail.com", "InneHaslo123!", "Klon")
            .await;
        assert!(res_dup.is_err());

        // 3. Dots and a '+' alias normalize to the same address and are rejected as well
        let res_alias = store
            .register_user(
                "j.a.n.k.o.w.a.l.s.k.i+nowy@gmail.com",
                "InneHaslo123!",
                "Klon",
            )
            .await;
        assert!(res_alias.is_err());

        // Login authentication
        let auth_res = store
            .authenticate_user("jan.kowalski@gmail.com", "SuperHaslo123!")
            .await;
        assert!(auth_res.is_ok());
        let (auth_user, _) = auth_res.unwrap();
        assert_eq!(auth_user.id, user1.id);
    }

    #[test]
    fn test_language_directives() {
        assert!(TenantConfig::resolve_language_directive("pl").contains("POLISH"));
        assert!(TenantConfig::resolve_language_directive("en").contains("ENGLISH"));
        assert!(TenantConfig::resolve_language_directive("de").contains("GERMAN"));
        assert!(TenantConfig::resolve_language_directive("es").contains("SPANISH"));
        assert!(TenantConfig::resolve_language_directive("fr").contains("FRENCH"));
        assert!(TenantConfig::resolve_language_directive("auto").contains("Detect"));
    }

    #[tokio::test]
    async fn test_tenant_language_defaults_and_override() {
        let store = TenantStore::new_with_storage(None);
        let default_config = store.get_tenant(999).await;
        assert_eq!(default_config.language, "en");

        let mut custom = default_config.clone();
        custom.language = "pl".to_string();
        store.register_tenant(999, custom).await;

        let fetched = store.get_tenant(999).await;
        assert_eq!(fetched.language, "pl");
        assert!(fetched.get_language_directive().contains("POLISH"));
    }

    #[tokio::test]
    async fn test_tenant_uuid_generation_and_lookup() {
        let store = TenantStore::new_with_storage(None);
        let tenant = store.get_or_create_tenant(12345).await;

        let parsed = Uuid::parse_str(&tenant.tenant_id);
        assert!(parsed.is_ok(), "tenant_id musi być poprawnym UUID!");
        let uuid = parsed.unwrap();
        assert_eq!(uuid.get_version_num(), 4);

        let fetched = store.get_tenant_by_uuid(&tenant.tenant_id).await;
        assert!(fetched.is_some());
        assert_eq!(fetched.unwrap().tenant_id, tenant.tenant_id);

        let tenant_again = store.get_or_create_tenant(12345).await;
        assert_eq!(tenant.tenant_id, tenant_again.tenant_id);

        let mut updated = tenant.clone();
        updated.name = "Acme Corp Secure".to_string();
        let res = store
            .update_tenant_by_uuid(&tenant.tenant_id, updated)
            .await;
        assert!(res.is_ok());

        let after_update = store.get_tenant_by_uuid(&tenant.tenant_id).await.unwrap();
        assert_eq!(after_update.name, "Acme Corp Secure");
        assert_eq!(after_update.created_at, tenant.created_at);
    }

    #[test]
    fn test_legacy_tenant_record_with_plan_trial_and_keys_still_parses() {
        // Records written by the former SaaS carried plan, trial and BYOK fields.
        // They must keep loading; the unknown fields are ignored and never written back.
        let legacy_json = r#"{
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "name": "Legacy Org",
            "plan": "ENTERPRISE",
            "gemini_api_key": "AIza-legacy-key",
            "openai_api_key": "sk-legacy-key",
            "custom_security_rules": ["No raw SQL"],
            "min_confidence_score": 0.9,
            "language": "pl",
            "created_at": "2025-01-02T03:04:05Z",
            "user_email": "owner@example.com",
            "trial_used": true,
            "trial_granted": true,
            "trial_ends_at": "2025-01-16T03:04:05Z",
            "lifetime": true
        }"#;
        let cfg: TenantConfig =
            serde_json::from_str(legacy_json).expect("legacy tenant record must deserialize");
        assert_eq!(cfg.tenant_id, "11111111-1111-1111-1111-111111111111");
        assert_eq!(cfg.name, "Legacy Org");
        assert_eq!(cfg.language, "pl");
        assert!((cfg.min_confidence_score - 0.9).abs() < f64::EPSILON);
        assert_eq!(cfg.custom_security_rules, vec!["No raw SQL".to_string()]);
        assert_eq!(cfg.user_email.as_deref(), Some("owner@example.com"));

        let json = serde_json::to_string(&cfg).unwrap();
        for removed in [
            "plan",
            "gemini_api_key",
            "openai_api_key",
            "trial_",
            "lifetime",
        ] {
            assert!(
                !json.contains(removed),
                "{removed} must not be serialised any more"
            );
        }
    }

    #[tokio::test]
    async fn test_legacy_store_snapshot_with_trials_ledger_still_loads() {
        let dir = std::env::temp_dir().join(format!("altanix-tenant-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tenant_store.json");
        std::fs::write(
            &path,
            r#"{
            "tenants": [{
                "tenant_id": "22222222-2222-2222-2222-222222222222",
                "name": "Snapshot Org",
                "plan": "STARTER",
                "gemini_api_key": "AIza-legacy",
                "min_confidence_score": 0.85,
                "language": "de",
                "trial_granted": true,
                "trial_used": false,
                "lifetime": false
            }],
            "users": [{
                "id": "user-1",
                "email": "Owner@Example.com",
                "canonical_email": "owner@example.com",
                "password_hash": "hash",
                "salt": "salt",
                "organization_name": "Snapshot Org",
                "tenant_id": "22222222-2222-2222-2222-222222222222",
                "plan": "STARTER",
                "trial_granted": true,
                "trial_used": false,
                "created_at": "2025-01-02T03:04:05Z",
                "lifetime": false
            }],
            "trials": [{
                "canonical_email": "owner@example.com",
                "original_email": "Owner@Example.com",
                "user_id": "user-1",
                "tenant_id": "22222222-2222-2222-2222-222222222222",
                "plan_granted": "STARTER",
                "trial_started_at": "2025-01-02T03:04:05Z",
                "expires_at": "2025-01-16T03:04:05Z"
            }],
            "installations": [[4242, "22222222-2222-2222-2222-222222222222"]]
        }"#,
        )
        .unwrap();

        let store = TenantStore::new_with_storage(Some(path.to_string_lossy().into_owned()));

        let tenant = store
            .get_tenant_by_uuid("22222222-2222-2222-2222-222222222222")
            .await
            .expect("tenant from the legacy snapshot must load");
        assert_eq!(tenant.name, "Snapshot Org");
        assert_eq!(tenant.language, "de");

        // The installation mapping survives too.
        let by_installation = store.get_tenant(4242).await;
        assert_eq!(by_installation.tenant_id, tenant.tenant_id);

        // The user account is restored: registering the same address again is rejected.
        let dup = store
            .register_user("owner@example.com", "Password123!", "Any")
            .await;
        assert!(dup.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_spam_registration_blocking() {
        assert!(normalize_email("up3ul86e7qh@euploading.com").is_err());
        assert!(normalize_email("bot@temp-mail.io").is_err());
        assert!(validate_organization_name("Balans 5000$ fartuna-mura.com").is_err());
        assert!(validate_organization_name("Check https://spam.example.com now").is_err());
        assert!(validate_organization_name("Promo 500$ offer").is_err());
        assert!(validate_organization_name("Acme Engineering").is_ok());
        assert!(validate_organization_name("codecentric.de").is_ok());
        assert!(validate_organization_name("").is_ok());
    }
}
