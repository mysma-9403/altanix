use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

/// Normalizes an e-mail address (prevents alias tricks and repeated trial sign-ups)
pub fn normalize_email(email: &str) -> Result<String, &'static str> {
    let email = email.trim().to_lowercase();
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err("Nieprawidłowy format adresu e-mail");
    }
    let (mut local, mut domain) = (parts[0].to_string(), parts[1].to_string());

    // 1. Strip '+' subaddressing (e.g. 'jan.kowalski+trial14@gmail.com' -> 'jan.kowalski')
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

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TenantPlan {
    Starter,    // Starter OSS ($10/month)
    Team,       // Pro Team ($20/developer/month)
    Enterprise, // Enterprise Deep AI ($50/developer/month)
    #[serde(alias = "OPEN_SOURCE_FREE")]
    OpenSourceFree, // Backward-compatibility alias
}

impl TenantPlan {
    pub fn display_name(&self) -> &'static str {
        match self {
            TenantPlan::Starter | TenantPlan::OpenSourceFree => "Starter OSS ($10/month)",
            TenantPlan::Team => "Pro Team ($20/developer/month)",
            TenantPlan::Enterprise => "Enterprise Deep AI ($50/developer/month)",
        }
    }

    #[allow(dead_code)]
    pub fn code(&self) -> &'static str {
        match self {
            TenantPlan::Starter | TenantPlan::OpenSourceFree => "starter",
            TenantPlan::Team => "team",
            TenantPlan::Enterprise => "enterprise",
        }
    }

    pub fn from_str_lenient(s: &str) -> Self {
        match s.to_lowercase().trim() {
            "starter" | "oss" | "starter_oss" | "opensourcefree" => TenantPlan::Starter,
            "pro" | "team" | "pro_team" => TenantPlan::Team,
            "enterprise" | "deep" | "deep_ai" => TenantPlan::Enterprise,
            _ => TenantPlan::Starter,
        }
    }
}

/// User account registered in the SaaS system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccount {
    pub id: String,
    pub email: String,
    pub canonical_email: String,
    pub password_hash: String,
    pub salt: String,
    pub organization_name: String,
    pub tenant_id: String,
    pub plan: TenantPlan,
    pub trial_granted: bool,
    pub trial_used: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub lifetime: bool,
}

/// Persistent ledger of granted trial periods (Anti-Abuse Ledger)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialLedgerRecord {
    pub canonical_email: String,
    pub original_email: String,
    pub user_id: String,
    pub tenant_id: String,
    pub plan_granted: TenantPlan,
    pub trial_started_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// Tenant configuration supporting the BYOK (Bring Your Own Key) model
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantConfig {
    /// Globally unique, secure UUID v4 identifier (protects against IDOR attacks and ID guessing)
    pub tenant_id: String,
    pub name: String,
    pub plan: TenantPlan,
    /// Customer's own Google Gemini key (BYOK)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gemini_api_key: Option<String>,
    /// Customer's own OpenAI key (BYOK)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openai_api_key: Option<String>,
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
    /// Organization registration date (used for the 14-day free trial)
    #[serde(default = "chrono::Utc::now")]
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// E-mail address of the account owner
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    /// Normalized e-mail address (anti-abuse)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_email: Option<String>,
    /// Whether the 14-day trial has already been used or has expired
    #[serde(default)]
    pub trial_used: bool,
    /// Whether the free 14-day trial was granted to this account
    #[serde(default = "default_true")]
    pub trial_granted: bool,
    /// Whether the account holds a perpetual lifetime license (e.g. Founder / Lifetime Enterprise)
    #[serde(default)]
    pub lifetime: bool,
}

fn default_true() -> bool {
    true
}

fn default_language() -> String {
    "en".to_string()
}

fn default_min_confidence() -> f64 {
    0.85
}

impl TenantConfig {
    /// Computes the number of days left in the 14-day trial period
    pub fn trial_days_left(&self) -> i64 {
        if !self.trial_granted || self.trial_used {
            return 0;
        }
        let elapsed = chrono::Utc::now()
            .signed_duration_since(self.created_at)
            .num_days();
        (14 - elapsed).max(0)
    }

    pub fn is_trial_active(&self) -> bool {
        self.trial_granted && !self.trial_used && self.trial_days_left() > 0
    }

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
    // Platform-wide default key (for SaaS customers not using BYOK)
    default_gemini_key: Option<String>,
    // User registry: canonical_email -> UserAccount
    users_by_email: Arc<RwLock<HashMap<String, UserAccount>>>,
    // User registry: user_id -> canonical_email
    users_by_id: Arc<RwLock<HashMap<String, String>>>,
    // Global ledger of used trials: canonical_email -> TrialLedgerRecord
    trial_records: Arc<RwLock<HashMap<String, TrialLedgerRecord>>>,
    // Active session tokens: session_token -> user_id
    sessions: Arc<RwLock<HashMap<String, String>>>,
    // Path to the persistence file
    storage_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistentStoreSnapshot {
    tenants: Vec<TenantConfig>,
    users: Vec<UserAccount>,
    trials: Vec<TrialLedgerRecord>,
    #[serde(default)]
    installations: Vec<(u64, String)>,
}

impl TenantStore {
    pub fn new(default_gemini_key: Option<String>) -> Self {
        Self::new_with_storage(
            default_gemini_key,
            Some("data/tenant_store.json".to_string()),
        )
    }

    pub fn new_with_storage(
        default_gemini_key: Option<String>,
        storage_path: Option<String>,
    ) -> Self {
        let store = Self {
            installation_to_uuid: Arc::new(RwLock::new(HashMap::new())),
            tenants: Arc::new(RwLock::new(HashMap::new())),
            default_gemini_key,
            users_by_email: Arc::new(RwLock::new(HashMap::new())),
            users_by_id: Arc::new(RwLock::new(HashMap::new())),
            trial_records: Arc::new(RwLock::new(HashMap::new())),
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
            if let Ok(mut trials) = self.trial_records.try_write() {
                for tr in snapshot.trials {
                    trials.insert(tr.canonical_email.clone(), tr);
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
        let trials: Vec<TrialLedgerRecord> = {
            let tr = self.trial_records.read().await;
            tr.values().cloned().collect()
        };
        let installations: Vec<(u64, String)> = {
            let inst = self.installation_to_uuid.read().await;
            inst.iter().map(|(k, v)| (*k, v.to_string())).collect()
        };

        let snapshot = PersistentStoreSnapshot {
            tenants,
            users,
            trials,
            installations,
        };

        if let Ok(json) = serde_json::to_string_pretty(&snapshot) {
            if let Some(parent) = Path::new(&path_str).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&path_str, json);
        }
    }

    /// Registers a new user with anti-abuse protection against trial farming
    pub async fn register_user(
        &self,
        email: &str,
        password: &str,
        organization_name: &str,
        plan: TenantPlan,
    ) -> Result<(UserAccount, TenantConfig, bool, String), String> {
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

        // 3. Anti-abuse check: has this canonical_email already taken the 14-day trial?
        let (trial_granted, trial_used, message) = {
            let trials = self.trial_records.read().await;
            if let Some(prev) = trials.get(&canonical) {
                // THIS ADDRESS HAS ALREADY USED THE 14-DAY TRIAL!
                (
                    false,
                    true,
                    format!(
                        "Note: the e-mail address {} (or a linked alias) has already used the free 14-day trial (on {}). The account was created in paid mode — a subscription to the {} plan is required to run audits.",
                        original_email,
                        prev.trial_started_at.format("%d.%m.%Y"),
                        plan.display_name()
                    ),
                )
            } else {
                // FIRST REGISTRATION OF THIS ADDRESS: grant the one-time 14-day trial
                (
                    true,
                    false,
                    format!(
                        "Account created successfully! A one-time free 14-day trial has been granted for the {} plan.",
                        plan.display_name()
                    ),
                )
            }
        };

        // 4. Create the tenant UUID
        let tenant_uuid = Uuid::new_v4();
        let tenant_id_str = tenant_uuid.to_string();

        // 5. Create the TenantConfig
        let tenant_config = TenantConfig {
            tenant_id: tenant_id_str.clone(),
            name: org_name.clone(),
            plan,
            gemini_api_key: None,
            openai_api_key: None,
            custom_github_token: None,
            custom_security_rules: Vec::new(),
            min_confidence_score: 0.85,
            language: default_language(),
            created_at: chrono::Utc::now(),
            user_email: Some(original_email.clone()),
            canonical_email: Some(canonical.clone()),
            trial_used,
            trial_granted,
            lifetime: false,
        };

        // 6. Hash the password with a unique cryptographic salt
        let salt = Uuid::new_v4().to_string();
        let password_hash = hash_password(password, &salt);
        let user_id = Uuid::new_v4().to_string();

        let user = UserAccount {
            id: user_id.clone(),
            email: original_email.clone(),
            canonical_email: canonical.clone(),
            password_hash,
            salt,
            organization_name: org_name,
            tenant_id: tenant_id_str,
            plan,
            trial_granted,
            trial_used,
            created_at: chrono::Utc::now(),
            lifetime: false,
        };

        // 7. Store in the registries
        {
            let mut tenants_map = self.tenants.write().await;
            tenants_map.insert(tenant_uuid, tenant_config.clone());
        }
        {
            let mut users_map = self.users_by_email.write().await;
            let mut users_id_map = self.users_by_id.write().await;
            users_map.insert(canonical.clone(), user.clone());
            users_id_map.insert(user_id.clone(), canonical.clone());
        }

        // 8. If a trial was granted, record it in the persistent TrialLedger (so nobody can reset it after 14 days!)
        if trial_granted {
            let mut trials_map = self.trial_records.write().await;
            trials_map.insert(
                canonical.clone(),
                TrialLedgerRecord {
                    canonical_email: canonical.clone(),
                    original_email: original_email.clone(),
                    user_id: user_id.clone(),
                    tenant_id: tenant_config.tenant_id.clone(),
                    plan_granted: plan,
                    trial_started_at: chrono::Utc::now(),
                    expires_at: chrono::Utc::now() + chrono::Duration::days(14),
                },
            );
        }

        self.save_to_disk().await;

        Ok((user, tenant_config, trial_granted, message))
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

    /// Checks whether the given e-mail (or any alias of it) has ever used a trial
    #[allow(dead_code)]
    pub async fn has_email_used_trial(&self, email: &str) -> bool {
        if let Ok(canonical) = normalize_email(email) {
            let trials = self.trial_records.read().await;
            trials.contains_key(&canonical)
        } else {
            false
        }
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
            plan: TenantPlan::Starter,
            gemini_api_key: None,
            openai_api_key: None,
            custom_github_token: None,
            custom_security_rules: Vec::new(),
            min_confidence_score: 0.85,
            language: default_language(),
            created_at: chrono::Utc::now(),
            user_email: None,
            canonical_email: None,
            trial_used: false,
            trial_granted: true,
            lifetime: false,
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
            config.plan = existing.plan;
            config.lifetime = config.lifetime || existing.lifetime;
        }

        config.tenant_id = uuid.to_string();
        map_tenants.insert(uuid, config);
        drop(map_inst);
        drop(map_tenants);
        self.save_to_disk().await;
    }

    /// Updates a tenant configuration directly by UUID (preserving the subscription plan, which is protected against privilege escalation)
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
            config.plan = existing.plan;
            config.user_email = existing.user_email.clone();
            config.canonical_email = existing.canonical_email.clone();
            config.trial_used = existing.trial_used;
            config.trial_granted = existing.trial_granted;
            config.lifetime = existing.lifetime;
        } else {
            return Err("No organization found for the given UUID");
        }
        map_tenants.insert(uuid, config.clone());
        drop(map_tenants);
        self.save_to_disk().await;
        Ok(config)
    }

    /// Resolves the LLM API key for the given installation_id, honouring BYOK
    pub async fn resolve_gemini_key(&self, installation_id: u64) -> Option<String> {
        let tenant = self.get_or_create_tenant(installation_id).await;
        if let Some(byok_key) = tenant.gemini_api_key {
            return Some(byok_key);
        }
        self.default_gemini_key.clone()
    }

    /// Activates or upgrades a tenant's paid subscription after a successful Stripe payment
    pub async fn upgrade_tenant_subscription(&self, identifier: &str, plan: TenantPlan) -> bool {
        let clean = identifier
            .trim()
            .trim_start_matches("alt_live_")
            .trim_start_matches("alt_test_");
        let mut map_tenants = self.tenants.write().await;

        // 1. Look up directly by UUID
        if let Ok(uuid) = Uuid::parse_str(clean)
            && let Some(tenant) = map_tenants.get_mut(&uuid)
        {
            tenant.plan = plan;
            tenant.trial_granted = true;
            drop(map_tenants);
            self.save_to_disk().await;
            return true;
        }

        // 2. If not a UUID, look up by the user's e-mail address
        let clean_lower = clean.to_lowercase();
        for tenant in map_tenants.values_mut() {
            if tenant.user_email.as_deref().map(|e| e.to_lowercase()) == Some(clean_lower.clone())
                || tenant.canonical_email.as_deref().map(|e| e.to_lowercase())
                    == Some(clean_lower.clone())
            {
                tenant.plan = plan;
                tenant.trial_granted = true;
                drop(map_tenants);
                self.save_to_disk().await;
                return true;
            }
        }

        false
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
            normalize_email("J.a.n.K.o.w.a.l.s.k.i+trial@gmail.com").unwrap(),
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
    async fn test_prevent_trial_abuse_on_email_alias() {
        let store = TenantStore::new_with_storage(None, None);

        // 1. First registration: jan.kowalski@gmail.com on the Starter plan
        let res1 = store
            .register_user(
                "jan.kowalski@gmail.com",
                "SuperHaslo123!",
                "Kowalski Dev",
                TenantPlan::Starter,
            )
            .await;
        assert!(res1.is_ok());
        let (user1, tenant1, trial_granted1, _) = res1.unwrap();
        assert!(
            trial_granted1,
            "Pierwsza rejestracja powinna otrzymać 14-dniowy trial"
        );
        assert!(tenant1.is_trial_active());
        assert_eq!(tenant1.trial_days_left(), 14);

        // 2. Registering the same e-mail again -> error, account already exists
        let res_dup = store
            .register_user(
                "jan.kowalski@gmail.com",
                "InneHaslo123!",
                "Klon",
                TenantPlan::Starter,
            )
            .await;
        assert!(res_dup.is_err());

        // 3. Gaming attempt: registration with dots and a '+nowytrial' alias
        // 'j.a.n.k.o.w.a.l.s.k.i+nowytrial@gmail.com'
        // The system must detect that this is the same normalized address 'jankowalski@gmail.com'!
        assert!(
            store
                .has_email_used_trial("j.a.n.k.o.w.a.l.s.k.i+nowytrial@gmail.com")
                .await
        );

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
        let store = TenantStore::new_with_storage(None, None);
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
        let store = TenantStore::new_with_storage(None, None);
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
        assert_eq!(after_update.trial_days_left(), 14);
        assert!(after_update.is_trial_active());

        // Plan upgrade via Stripe
        let upgraded = store
            .upgrade_tenant_subscription(&tenant.tenant_id, TenantPlan::Team)
            .await;
        assert!(upgraded);
        let after_stripe = store.get_tenant_by_uuid(&tenant.tenant_id).await.unwrap();
        assert_eq!(after_stripe.plan, TenantPlan::Team);
        assert!(after_stripe.trial_granted);
    }

    #[tokio::test]
    async fn test_lifetime_enterprise_preserved_across_config_update() {
        let store = TenantStore::new(None);
        // 1. Backward compatibility: JSON without a `lifetime` field should yield `lifetime == false`
        let legacy_json = r#"{
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "name": "Legacy Org",
            "plan": "STARTER",
            "custom_security_rules": [],
            "min_confidence_score": 0.85,
            "language": "pl"
        }"#;
        let legacy_cfg: TenantConfig =
            serde_json::from_str(legacy_json).expect("Should deserialize legacy JSON");
        assert!(!legacy_cfg.lifetime);

        // 2. Deserialize an account with lifetime: true and plan: ENTERPRISE
        let lifetime_json = r#"{
            "tenant_id": "22222222-2222-2222-2222-222222222222",
            "name": "Founder Enterprise",
            "plan": "ENTERPRISE",
            "custom_security_rules": [],
            "min_confidence_score": 0.85,
            "language": "pl",
            "lifetime": true
        }"#;
        let lifetime_cfg: TenantConfig =
            serde_json::from_str(lifetime_json).expect("Should deserialize lifetime JSON");
        assert!(lifetime_cfg.lifetime);
        assert_eq!(lifetime_cfg.plan, TenantPlan::Enterprise);

        // 3. Saving via update_tenant_by_uuid must not clear `lifetime`
        store.register_tenant(99901, lifetime_cfg.clone()).await;
        let mut edited = store
            .get_tenant_by_uuid(&lifetime_cfg.tenant_id)
            .await
            .unwrap();
        edited.name = "Founder Enterprise Updated".to_string();
        edited.lifetime = false; // attempted override via the form
        let saved = store
            .update_tenant_by_uuid(&lifetime_cfg.tenant_id, edited)
            .await
            .unwrap();
        assert!(
            saved.lifetime,
            "Flaga lifetime musi pozostać zachowana przy zapisie konfiguracji"
        );
        assert_eq!(saved.plan, TenantPlan::Enterprise);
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
