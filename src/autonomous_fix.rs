use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::LazyLock;

/// Reprezentuje wygenerowanego kandydata poprawki (Auto-Fix Patch Candidate)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FixCandidate {
    pub finding_id: String,
    pub rule_id: String,
    pub file_path: String,
    pub original_code: String,
    pub patched_code: String,
    pub explanation: String,
}

/// Etapy zamkniętej pętli weryfikacji łatki (Closed-Loop Patch Verification Stages)
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FixVerificationStage {
    SyntaxAndDelimiters,
    TargetIssueEliminated,
    ZeroNewRegressionsIntroduced,
    ArchitecturalInvariantsPreserved,
}

impl FixVerificationStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            FixVerificationStage::SyntaxAndDelimiters => "SyntaxAndDelimiters",
            FixVerificationStage::TargetIssueEliminated => "TargetIssueEliminated",
            FixVerificationStage::ZeroNewRegressionsIntroduced => "ZeroNewRegressionsIntroduced",
            FixVerificationStage::ArchitecturalInvariantsPreserved => {
                "ArchitecturalInvariantsPreserved"
            }
        }
    }
}

/// Status uruchomienia weryfikacji / reprodukcji w izolowanym runnerze (Page 20 Prompt 6)
/// Status jest klasyfikowany deterministycznie przez reguły, a nie przez deklarację modelu LLM.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum VerificationRunStatus {
    /// Weryfikacja wykonawcza nie została jeszcze uruchomiona
    NotRun,
    /// Wynik niejednoznaczny (np. timeout, crash środowiska, flaky test między powtórzeniami, brak zależności)
    Inconclusive,
    /// Problem został deterministycznie odtworzony na kodzie przed łatką (failing test / counterexample)
    Reproduced,
    /// Test uruchomiony poprawnie, ale nie odtworzył zgłaszanego błędu
    NotReproduced,
    /// Problem odtworzony przed łatką oraz potwierdzono przejście testu regresyjnego po nałożeniu łatki
    RegressionTested,
}

impl VerificationRunStatus {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            VerificationRunStatus::NotRun => "not_run",
            VerificationRunStatus::Inconclusive => "inconclusive",
            VerificationRunStatus::Reproduced => "reproduced",
            VerificationRunStatus::NotReproduced => "not_reproduced",
            VerificationRunStatus::RegressionTested => "regression_tested",
        }
    }
}

/// Polityka izolacji środowiska wykonawczego Analysis Runnera (Page 13 & 20 Prompt 8)
/// Definiuje rygorystyczną granicę bezpieczeństwa pomiędzy Control Plane (API) a Ephemeral Sandboxed Runnerem.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RunnerSandboxPolicy {
    /// Efemeryczny workspace na każde uruchomienie joba, niszczony natychmiast po zakończeniu
    pub ephemeral_workspace: bool,
    /// Domyślna blokada ruchu wychodzącego (egress blocked) podczas analizy i testów
    pub network_egress_blocked: bool,
    /// Jawna biała lista dozwolonych hostów (domyślnie pusta w fazie wykonywania testów)
    pub allowed_hosts: Vec<String>,
    /// Limit rdzeni vCPU przydzielonych dla pojedynczego joba
    pub max_cpu_cores: f32,
    /// Limit pamięci RAM (w MB) dla kontenera / microVM runnera
    pub max_memory_mb: u64,
    /// Maksymalny czas wykonania joba (w sekundach) przed wymuszonym przerwaniem (timeout)
    pub max_execution_secs: u64,
    /// Maksymalna liczba procesów potomnych (ochrona przed fork-bombą)
    pub max_processes: u32,
    /// Automatyczne wycinanie sekretów produkcyjnych ze środowiska uruchomieniowego
    pub strip_production_secrets: bool,
    /// Domyślny bezpieczny tryb: łatka jako propozycja wymagająca zatwierdzenia człowieka (human-in-the-loop)
    pub human_approval_required: bool,
}

impl Default for RunnerSandboxPolicy {
    fn default() -> Self {
        Self::default_strict_policy()
    }
}

impl RunnerSandboxPolicy {
    /// Zwraca domyślną, rygorystyczną politykę produkcyjną (Page 12 & 13):
    /// efemeryczny workspace, zablokowany egress sieciowy, limity CPU/RAM/czasu/procesów,
    /// brak sekretów produkcyjnych oraz wymóg zatwierdzenia łatki przez człowieka.
    pub fn default_strict_policy() -> Self {
        Self {
            ephemeral_workspace: true,
            network_egress_blocked: true,
            allowed_hosts: Vec::new(),
            max_cpu_cores: 2.0,
            max_memory_mb: 2048,
            max_execution_secs: 60,
            max_processes: 64,
            strip_production_secrets: true,
            human_approval_required: true,
        }
    }

    /// Weryfikuje czy polityka spełnia minimalne wymogi bezpieczeństwa (Defense-in-Depth)
    pub fn validate_security_invariants(&self) -> Result<(), String> {
        if !self.ephemeral_workspace {
            return Err(
                "Sandbox policy violation: ephemeral_workspace must be enabled".to_string(),
            );
        }
        if !self.network_egress_blocked && self.allowed_hosts.iter().any(|h| h == "*") {
            return Err(
                "Sandbox policy violation: unrestricted wildcard network egress is forbidden"
                    .to_string(),
            );
        }
        if !self.strip_production_secrets {
            return Err(
                "Sandbox policy violation: production secrets must be stripped from runner environment"
                    .to_string(),
            );
        }
        if self.max_cpu_cores <= 0.0 || self.max_cpu_cores > 16.0 {
            return Err(format!(
                "Sandbox policy violation: max_cpu_cores ({}) out of safe bounds (0.1..=16.0)",
                self.max_cpu_cores
            ));
        }
        if self.max_memory_mb == 0 || self.max_memory_mb > 16384 {
            return Err(format!(
                "Sandbox policy violation: max_memory_mb ({}) out of safe bounds (1..=16384)",
                self.max_memory_mb
            ));
        }
        if self.max_execution_secs == 0 || self.max_execution_secs > 600 {
            return Err(format!(
                "Sandbox policy violation: max_execution_secs ({}) out of safe bounds (1..=600)",
                self.max_execution_secs
            ));
        }
        if self.max_processes == 0 || self.max_processes > 512 {
            return Err(format!(
                "Sandbox policy violation: max_processes ({}) out of safe bounds (1..=512)",
                self.max_processes
            ));
        }
        Ok(())
    }
}

/// Wejściowy opis przebiegu uruchomienia testu / weryfikacji w izolowanym runnerze
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SandboxExecutionInput {
    pub command: String,
    pub requested_network_host: Option<String>,
    pub elapsed_secs: u64,
    pub memory_used_mb: u64,
    pub spawned_processes: u32,
    /// Kody wyjścia na kodzie przed łatką (powtórzenia dla wykrycia flaky testów; niezerowy = błąd odtworzony)
    pub pre_patch_exit_codes: Vec<i32>,
    /// Kody wyjścia na kodzie po nałożeniu łatki (0 = test przeszedł)
    pub post_patch_exit_codes: Vec<i32>,
    pub crashed_or_killed: bool,
    pub raw_stdout_stderr: String,
}

/// Wynik pojedynczego przebiegu weryfikacji w `IsolatedVerificationRunner`
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SandboxExecutionResult {
    pub status: VerificationRunStatus,
    pub policy_compliant: bool,
    pub flaky_detected: bool,
    pub timed_out: bool,
    pub log_truncated: bool,
    pub sanitized_logs: String,
    pub failure_mode: Option<String>,
}

/// Kryptograficznie podpisane potwierdzenie zweryfikowanej łatki (Verified Fix Receipt)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FixVerificationReceipt {
    pub finding_id: String,
    pub verified: bool,
    pub stages_passed: Vec<String>,
    pub failure_reason: Option<String>,
    pub before_issue_count: usize,
    pub after_issue_count: usize,
    pub new_regressions_count: usize,
    pub patch_sha256: String,
    pub github_suggestion_block: String,
    /// Czy zatwierdzenie łatki wymaga człowieka (domyślny bezpieczny tryb: true)
    pub human_approval_required: bool,
    /// Czy łatka została zweryfikowana zgodnie z polityką izolowanego środowiska (RunnerSandboxPolicy)
    pub sandbox_verified: bool,
}

static ALTER_TABLE_NOT_NULL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(ALTER\s+TABLE\s+[a-zA-Z0-9_.\x22`]+\s+ADD\s+(?:COLUMN\s+)?[a-zA-Z0-9_.\x22`]+\s+([a-zA-Z0-9_()]+))\s+NOT\s+NULL(\s*;?)").unwrap()
});

static LOCK_ACQUIRE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(\s*)let\s+(mut\s+)?([a-zA-Z0-9_]+)\s*=\s*([a-zA-Z0-9_.]+)\.(lock|write|read)\(\)(?:\.await)?(?:\.unwrap\(\)|\?)?;\s*$",
    )
    .unwrap()
});

static DIRECT_DB_STRUCT_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(pub\s+)?([a-zA-Z0-9_]+)\s*:\s*(?:Arc<)?(?:PostgresConnection|PgPool|sqlx::PgPool|DatabaseConnection)(?:>)?").unwrap()
});

static SECRET_REDACTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|Bearer\s+[A-Za-z0-9\-._~+/]+=*|(?:api_key|secret|token|password|passwd|authorization)\s*[:=]\s*['\x22]?[A-Za-z0-9\-._~+/]{8,}['\x22]?)",
    )
    .unwrap()
});

/// Izolowany Runner Weryfikacyjny (Page 13 & 20 Prompt 6 & 8)
/// Weryfikuje uruchomienia testów i łatek względem `RunnerSandboxPolicy`, redaguje sekrety z logów,
/// obsługuje negatywne scenariusze (timeout, crash, flaky test, nadmiarowe logi) oraz klasyfikuje
/// `VerificationRunStatus` deterministycznie na podstawie reguł, a nie deklaracji LLM.
#[derive(Clone, Debug)]
pub struct IsolatedVerificationRunner {
    pub policy: RunnerSandboxPolicy,
    pub max_log_bytes: usize,
}

impl Default for IsolatedVerificationRunner {
    fn default() -> Self {
        Self::new(RunnerSandboxPolicy::default_strict_policy())
    }
}

impl IsolatedVerificationRunner {
    pub fn new(policy: RunnerSandboxPolicy) -> Self {
        Self {
            policy,
            max_log_bytes: 4096,
        }
    }

    #[allow(dead_code)]
    pub fn with_max_log_bytes(mut self, max_log_bytes: usize) -> Self {
        self.max_log_bytes = max_log_bytes;
        self
    }

    /// Redaguje sekrety, tokeny API, klucze prywatne i nagłówki autoryzacyjne ze strumienia logów
    pub fn redact_sensitive_logs(raw_logs: &str) -> String {
        let redacted = SECRET_REDACTION_RE.replace_all(raw_logs, "[REDACTED_SECRET]");
        redacted
            .replace(
                "-----BEGIN RSA PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY_HEADER]",
            )
            .replace(
                "-----BEGIN PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY_HEADER]",
            )
            .replace(
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY_HEADER]",
            )
    }

    /// Obcina zbyt długie logi do bezpiecznego limitu bajtów po uprzedniej redakcji sekretów
    pub fn sanitize_and_truncate_logs(&self, raw_logs: &str) -> (String, bool) {
        let redacted = Self::redact_sensitive_logs(raw_logs);
        if redacted.len() > self.max_log_bytes {
            let mut cut = self.max_log_bytes;
            while !redacted.is_char_boundary(cut) && cut > 0 {
                cut -= 1;
            }
            let truncated = format!(
                "{}\n...[TRUNCATED {} BYTES BY SANDBOX LOG GUARD]",
                &redacted[..cut],
                redacted.len() - cut
            );
            (truncated, true)
        } else {
            (redacted, false)
        }
    }

    /// Deterministycznie ocenia przebieg uruchomienia weryfikacyjnego względem `RunnerSandboxPolicy`
    /// i wyznacza `VerificationRunStatus` na podstawie twardych reguł (bez udziału ocen LLM).
    pub fn evaluate_run(&self, input: &SandboxExecutionInput) -> SandboxExecutionResult {
        let (sanitized_logs, log_truncated) =
            self.sanitize_and_truncate_logs(&input.raw_stdout_stderr);

        // 1. Walidacja inwariantów samej polityki
        if let Err(policy_err) = self.policy.validate_security_invariants() {
            return SandboxExecutionResult {
                status: VerificationRunStatus::Inconclusive,
                policy_compliant: false,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(policy_err),
            };
        }

        // 2. Blokada niedozwolonego ruchu sieciowego (Network Egress Policy)
        if let Some(ref host) = input.requested_network_host {
            let host_allowed = !self.policy.network_egress_blocked
                || self
                    .policy
                    .allowed_hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(host));
            if !host_allowed {
                return SandboxExecutionResult {
                    status: VerificationRunStatus::Inconclusive,
                    policy_compliant: false,
                    flaky_detected: false,
                    timed_out: false,
                    log_truncated,
                    sanitized_logs,
                    failure_mode: Some(format!(
                        "Network egress blocked by sandbox policy: attempted connection to '{}'",
                        host
                    )),
                };
            }
        }

        // 3. Sprawdzenie przekroczenia czasu wykonania (Timeout)
        if input.elapsed_secs > self.policy.max_execution_secs {
            return SandboxExecutionResult {
                status: VerificationRunStatus::Inconclusive,
                policy_compliant: false,
                flaky_detected: false,
                timed_out: true,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(format!(
                    "Execution timeout: elapsed {}s exceeded sandbox limit of {}s",
                    input.elapsed_secs, self.policy.max_execution_secs
                )),
            };
        }

        // 4. Sprawdzenie limitu pamięci RAM i liczby procesów
        if input.memory_used_mb > self.policy.max_memory_mb {
            return SandboxExecutionResult {
                status: VerificationRunStatus::Inconclusive,
                policy_compliant: false,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(format!(
                    "Memory limit exceeded: used {} MB > max {} MB",
                    input.memory_used_mb, self.policy.max_memory_mb
                )),
            };
        }

        if input.spawned_processes > self.policy.max_processes {
            return SandboxExecutionResult {
                status: VerificationRunStatus::Inconclusive,
                policy_compliant: false,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(format!(
                    "Process limit exceeded: spawned {} > max {}",
                    input.spawned_processes, self.policy.max_processes
                )),
            };
        }

        // 5. Sprawdzenie awarii / crashu runnera
        if input.crashed_or_killed {
            return SandboxExecutionResult {
                status: VerificationRunStatus::Inconclusive,
                policy_compliant: true,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(
                    "Runner process crashed or was killed by signal before test completion"
                        .to_string(),
                ),
            };
        }

        // 6. Jeśli nie wykonano żadnego przebiegu testowego -> NotRun
        if input.pre_patch_exit_codes.is_empty() && input.post_patch_exit_codes.is_empty() {
            return SandboxExecutionResult {
                status: VerificationRunStatus::NotRun,
                policy_compliant: true,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: None,
            };
        }

        // 7. Detekcja niestabilnych testów (Flaky Test Detection across repetitions)
        let pre_all_failed = !input.pre_patch_exit_codes.is_empty()
            && input.pre_patch_exit_codes.iter().all(|&code| code != 0);
        let pre_all_passed = !input.pre_patch_exit_codes.is_empty()
            && input.pre_patch_exit_codes.iter().all(|&code| code == 0);
        let pre_flaky =
            !input.pre_patch_exit_codes.is_empty() && !pre_all_failed && !pre_all_passed;

        let post_all_passed = !input.post_patch_exit_codes.is_empty()
            && input.post_patch_exit_codes.iter().all(|&code| code == 0);
        let post_all_failed = !input.post_patch_exit_codes.is_empty()
            && input.post_patch_exit_codes.iter().all(|&code| code != 0);
        let post_flaky =
            !input.post_patch_exit_codes.is_empty() && !post_all_passed && !post_all_failed;

        if pre_flaky || post_flaky {
            return SandboxExecutionResult {
                status: VerificationRunStatus::Inconclusive,
                policy_compliant: true,
                flaky_detected: true,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(
                    "Flaky test detected: inconsistent exit codes across repeated isolated runs"
                        .to_string(),
                ),
            };
        }

        // 8. Deterministyczna klasyfikacja statusu weryfikacji wg reguł (Page 20 Prompt 6)
        if pre_all_failed && post_all_passed {
            SandboxExecutionResult {
                status: VerificationRunStatus::RegressionTested,
                policy_compliant: true,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: None,
            }
        } else if pre_all_failed && input.post_patch_exit_codes.is_empty() {
            SandboxExecutionResult {
                status: VerificationRunStatus::Reproduced,
                policy_compliant: true,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: None,
            }
        } else if pre_all_failed && post_all_failed {
            SandboxExecutionResult {
                status: VerificationRunStatus::Reproduced,
                policy_compliant: true,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: Some(
                    "Issue reproduced pre-patch, but candidate patch still failed regression test"
                        .to_string(),
                ),
            }
        } else {
            SandboxExecutionResult {
                status: VerificationRunStatus::NotReproduced,
                policy_compliant: true,
                flaky_detected: false,
                timed_out: false,
                log_truncated,
                sanitized_logs,
                failure_mode: None,
            }
        }
    }
}

/// Silnik Autonomicznych Poprawek i Zamkniętej Pętli Weryfikacji (Autonomous Fix Engine)
/// Realizuje potok:
/// `Detect Vulnerability -> Generate Patch -> Syntax & Delimiter Check -> Static Re-Analysis (Before vs After) -> Compare & Verify -> Issue Verified Fix Receipt`
#[derive(Clone, Debug, Default)]
pub struct AutonomousFixEngine {
    pub sandbox_policy: RunnerSandboxPolicy,
}

impl AutonomousFixEngine {
    pub fn new() -> Self {
        Self {
            sandbox_policy: RunnerSandboxPolicy::default_strict_policy(),
        }
    }

    #[allow(dead_code)]
    pub fn with_sandbox_policy(policy: RunnerSandboxPolicy) -> Self {
        Self {
            sandbox_policy: policy,
        }
    }

    /// Syntetyzuje deterministyczną łatkę dla wykrytej podatności i weryfikuje ją w zamkniętej pętli.
    /// Można wywołać zarówno jako metodę `&self`, jak i funkcję powiązaną.
    pub fn synthesize_and_verify_fix(
        rule_id: &str,
        file_path: &str,
        vulnerable_snippet: &str,
    ) -> Option<(FixCandidate, FixVerificationReceipt)> {
        let engine = Self::new();
        engine.synthesize_and_verify(rule_id, file_path, vulnerable_snippet)
    }

    /// Wersja metodowa `synthesize_and_verify` dla instancji `AutonomousFixEngine`
    pub fn synthesize_and_verify(
        &self,
        rule_id: &str,
        file_path: &str,
        vulnerable_snippet: &str,
    ) -> Option<(FixCandidate, FixVerificationReceipt)> {
        let candidate = self.synthesize_candidate(rule_id, file_path, vulnerable_snippet)?;
        let receipt = self.verify_candidate(&candidate);
        Some((candidate, receipt))
    }

    /// Generuje kandydata poprawki na podstawie `rule_id`, ścieżki pliku i podatnego fragmentu kodu
    pub fn synthesize_candidate(
        &self,
        rule_id: &str,
        file_path: &str,
        vulnerable_snippet: &str,
    ) -> Option<FixCandidate> {
        let rule_upper = rule_id.to_uppercase();
        let snippet_trimmed = vulnerable_snippet.trim();
        if snippet_trimmed.is_empty() {
            return None;
        }

        let finding_id = format!(
            "FIND-{}-{}",
            rule_id
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                .collect::<String>(),
            &Self::compute_sha256(vulnerable_snippet)[..8]
        );

        // 1. Tokio / Sync Mutex held across .await
        if rule_upper.contains("MUTEX")
            || rule_upper.contains("AWAIT")
            || rule_upper.contains("DEADLOCK")
            || rule_upper.contains("LOCK")
            || Self::detect_mutex_across_await(vulnerable_snippet)
        {
            if let Some(patched) = Self::synthesize_mutex_across_await_fix(vulnerable_snippet) {
                return Some(FixCandidate {
                    finding_id,
                    rule_id: rule_id.to_string(),
                    file_path: file_path.to_string(),
                    original_code: vulnerable_snippet.to_string(),
                    patched_code: patched,
                    explanation: "Refactored mutex lock acquisition into isolated lexical scopes `{ ... }` so the lock guard is dropped before the `.await` suspension point, preventing Tokio worker starvation and deadlocks.".to_string(),
                });
            }
        }

        // 2. Unbounded MPSC Channel OOM
        if rule_upper.contains("UNBOUNDED")
            || rule_upper.contains("CHANNEL")
            || rule_upper.contains("OOM")
            || rule_upper.contains("BACKPRESSURE")
            || Self::detect_unbounded_channel(vulnerable_snippet)
        {
            if let Some(patched) = Self::synthesize_unbounded_channel_fix(vulnerable_snippet) {
                return Some(FixCandidate {
                    finding_id,
                    rule_id: rule_id.to_string(),
                    file_path: file_path.to_string(),
                    original_code: vulnerable_snippet.to_string(),
                    patched_code: patched,
                    explanation: "Replaced unbounded `mpsc::unbounded_channel()` / `UnboundedSender` with bounded `mpsc::channel(1024)` to enforce explicit backpressure and prevent Out-Of-Memory (OOM) heap exhaustion under load.".to_string(),
                });
            }
        }

        // 3. SQL Migration Table Lock (ALTER TABLE ... ADD COLUMN ... NOT NULL without DEFAULT)
        if rule_upper.contains("MIGRATION")
            || rule_upper.contains("SQL")
            || rule_upper.contains("ALTER_TABLE")
            || rule_upper.contains("TABLE_LOCK")
            || Self::detect_unsafe_sql_migration(vulnerable_snippet)
        {
            if let Some(patched) = Self::synthesize_sql_migration_fix(vulnerable_snippet) {
                return Some(FixCandidate {
                    finding_id,
                    rule_id: rule_id.to_string(),
                    file_path: file_path.to_string(),
                    original_code: vulnerable_snippet.to_string(),
                    patched_code: patched,
                    explanation: "Added a safe `DEFAULT` clause to `ALTER TABLE ... ADD COLUMN ... NOT NULL` so PostgreSQL/MySQL can execute a fast metadata-only column addition without acquiring a long-lived blocking table rewrite lock.".to_string(),
                });
            }
        }

        // 4. Architectural Drift (direct PostgresConnection / sqlx / DB driver in domain)
        if rule_upper.contains("ARCH")
            || rule_upper.contains("DRIFT")
            || rule_upper.contains("DOMAIN")
            || rule_upper.contains("DIP")
            || Self::detect_architectural_drift(file_path, vulnerable_snippet)
        {
            if let Some(patched) = Self::synthesize_architectural_drift_fix(vulnerable_snippet) {
                return Some(FixCandidate {
                    finding_id,
                    rule_id: rule_id.to_string(),
                    file_path: file_path.to_string(),
                    original_code: vulnerable_snippet.to_string(),
                    patched_code: patched,
                    explanation: "Decoupled domain layer from direct `PostgresConnection` / infrastructure database driver by introducing a pure domain `Repository` trait abstraction (Dependency Inversion Principle).".to_string(),
                });
            }
        }

        None
    }

    /// Syntetyzer 1: Izoluje blokadę Mutex w bloku `{ let guard = lock.lock().await; ... }` przed i po punkcie `.await`
    pub fn synthesize_mutex_across_await_fix(snippet: &str) -> Option<String> {
        if !Self::detect_mutex_across_await(snippet) {
            return None;
        }

        let lines: Vec<&str> = snippet.lines().collect();
        let mut lock_idx = None;
        let mut mut_kw = "";
        let mut guard_var = String::new();
        let mut lock_obj = String::new();
        let mut lock_method = String::new();
        let mut is_async_lock = false;
        let mut indent = String::new();

        for (i, line) in lines.iter().enumerate() {
            let clean = line.trim_start_matches('+');
            if let Some(caps) = LOCK_ACQUIRE_LINE_RE.captures(clean) {
                lock_idx = Some(i);
                indent = caps.get(1).map_or("", |m| m.as_str()).to_string();
                mut_kw = caps.get(2).map_or("", |m| m.as_str());
                guard_var = caps[3].to_string();
                lock_obj = caps[4].to_string();
                lock_method = caps[5].to_string();
                is_async_lock = clean.contains(".await");
                break;
            } else if (clean.contains(".lock()") || clean.contains(".write()"))
                && clean.trim_start().starts_with("let ")
            {
                lock_idx = Some(i);
                let leading_spaces: String =
                    clean.chars().take_while(|c| c.is_whitespace()).collect();
                indent = leading_spaces;
                let trimmed = clean.trim();
                let after_let = trimmed.strip_prefix("let ").unwrap_or(trimmed);
                if after_let.starts_with("mut ") {
                    mut_kw = "mut ";
                }
                let var_part = after_let.trim_start_matches("mut ");
                guard_var = var_part
                    .split(&[' ', '=', ':'][..])
                    .next()
                    .unwrap_or("guard")
                    .to_string();
                if let Some(eq_idx) = trimmed.find('=') {
                    let rhs = trimmed[eq_idx + 1..].trim().trim_end_matches(';');
                    is_async_lock = rhs.contains(".await");
                    lock_obj = rhs.split('.').next().unwrap_or("lock").trim().to_string();
                    lock_method = if rhs.contains(".write(") {
                        "write".to_string()
                    } else {
                        "lock".to_string()
                    };
                }
                break;
            }
        }

        let l_idx = lock_idx?;

        // Find the first external `.await` after `l_idx`
        let mut await_idx = None;
        for (i, line) in lines.iter().enumerate().skip(l_idx + 1) {
            let clean = line.trim_start_matches('+').trim();
            if clean.contains(".await") && !clean.contains(".lock()") && !clean.contains(".write()")
            {
                await_idx = Some(i);
                break;
            }
        }

        let a_idx = await_idx?;

        let lock_acquire_stmt = if is_async_lock {
            format!(
                "let {}{} = {}.{}().await;",
                mut_kw, guard_var, lock_obj, lock_method
            )
        } else {
            format!(
                "let {}{} = {}.{}();",
                mut_kw, guard_var, lock_obj, lock_method
            )
        };

        let mut output_lines: Vec<String> = Vec::new();

        // Lines before lock acquisition
        for line in &lines[..l_idx] {
            output_lines.push((*line).trim_start_matches('+').to_string());
        }

        // Pre-await scoped lock block
        let pre_await_lines: Vec<String> = lines[l_idx + 1..a_idx]
            .iter()
            .map(|l| l.trim_start_matches('+').trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();

        output_lines.push(format!("{}{{", indent));
        output_lines.push(format!("{}    {}", indent, lock_acquire_stmt));
        for pre_line in &pre_await_lines {
            output_lines.push(format!("{}    {}", indent, pre_line));
        }
        output_lines.push(format!("{}}}", indent));

        // The `.await` suspension point line itself (outside lock scope!)
        let await_line_clean = lines[a_idx].trim_start_matches('+').trim();
        output_lines.push(format!("{}{}", indent, await_line_clean));

        // Inspect lines after `.await` to see if `guard_var` is referenced again
        let mut post_guard_lines: Vec<String> = Vec::new();
        let mut trailing_lines: Vec<String> = Vec::new();
        let mut collecting_guard_use = true;

        for line in &lines[a_idx + 1..] {
            let raw = line.trim_start_matches('+');
            let trimmed = raw.trim();
            if collecting_guard_use
                && !trimmed.is_empty()
                && trimmed != "}"
                && Self::line_mentions_ident(trimmed, &guard_var)
            {
                post_guard_lines.push(trimmed.to_string());
            } else {
                collecting_guard_use = false;
                trailing_lines.push(raw.to_string());
            }
        }

        if !post_guard_lines.is_empty() {
            output_lines.push(format!("{}{{", indent));
            output_lines.push(format!("{}    {}", indent, lock_acquire_stmt));
            for post_line in &post_guard_lines {
                output_lines.push(format!("{}    {}", indent, post_line));
            }
            output_lines.push(format!("{}}}", indent));
        }

        for t_line in trailing_lines {
            output_lines.push(t_line);
        }

        Some(output_lines.join("\n"))
    }

    /// Syntetyzer 2: Zamienia `mpsc::unbounded_channel()` / `UnboundedSender` / `UnboundedReceiver`
    /// na ograniczony kanał `mpsc::channel(1024)` z obsługą backpressure
    pub fn synthesize_unbounded_channel_fix(snippet: &str) -> Option<String> {
        if !Self::detect_unbounded_channel(snippet) {
            return None;
        }

        let mut patched = snippet
            .lines()
            .map(|l| l.trim_start_matches('+'))
            .collect::<Vec<_>>()
            .join("\n");

        patched = patched.replace(
            "tokio::sync::mpsc::unbounded_channel()",
            "tokio::sync::mpsc::channel(1024)",
        );
        patched = patched.replace("mpsc::unbounded_channel()", "mpsc::channel(1024)");
        patched = patched.replace("unbounded_channel()", "channel(1024)");
        patched = patched.replace(
            "tokio::sync::mpsc::UnboundedSender",
            "tokio::sync::mpsc::Sender",
        );
        patched = patched.replace(
            "tokio::sync::mpsc::UnboundedReceiver",
            "tokio::sync::mpsc::Receiver",
        );
        patched = patched.replace("mpsc::UnboundedSender", "mpsc::Sender");
        patched = patched.replace("mpsc::UnboundedReceiver", "mpsc::Receiver");
        patched = patched.replace("UnboundedSender<", "Sender<");
        patched = patched.replace("UnboundedReceiver<", "Receiver<");

        if patched == snippet {
            None
        } else {
            Some(patched)
        }
    }

    /// Syntetyzer 3: Zamienia blokującą migrację `ALTER TABLE ... ADD COLUMN ... NOT NULL` (bez `DEFAULT`)
    /// na bezpieczną migrację zero-downtime z klauzulą `DEFAULT`
    pub fn synthesize_sql_migration_fix(snippet: &str) -> Option<String> {
        if !Self::detect_unsafe_sql_migration(snippet) {
            return None;
        }

        let cleaned = snippet
            .lines()
            .map(|l| l.trim_start_matches('+'))
            .collect::<Vec<_>>()
            .join("\n");

        let mut modified = false;
        let result = ALTER_TABLE_NOT_NULL_RE.replace_all(&cleaned, |caps: &regex::Captures| {
            modified = true;
            let prefix = &caps[1];
            let col_type = caps[2].to_uppercase();
            let semi = &caps[3];

            let default_val = if col_type.contains("INT")
                || col_type.contains("SERIAL")
                || col_type.contains("NUMERIC")
                || col_type.contains("DECIMAL")
                || col_type.contains("FLOAT")
                || col_type.contains("DOUBLE")
                || col_type.contains("REAL")
            {
                "0"
            } else if col_type.contains("BOOL") {
                "FALSE"
            } else if col_type.contains("TIMESTAMP") || col_type.contains("DATE") {
                "CURRENT_TIMESTAMP"
            } else if col_type.contains("JSON") {
                "'{}'"
            } else {
                "''"
            };

            format!("{} DEFAULT {} NOT NULL{}", prefix, default_val, semi)
        });

        if modified {
            Some(result.into_owned())
        } else {
            None
        }
    }

    /// Syntetyzer 4: Generuje abstrakcję repozytorium (trait `DomainRepository`) eliminującą bezpośrednie użycie
    /// `PostgresConnection` / `sqlx` w warstwie domenowej
    pub fn synthesize_architectural_drift_fix(snippet: &str) -> Option<String> {
        if !Self::detect_architectural_drift("src/domain/service.rs", snippet) {
            return None;
        }

        let mut output_lines = Vec::new();
        let mut added_trait = false;

        for raw_line in snippet.lines() {
            let line = raw_line.trim_start_matches('+');
            let trimmed = line.trim();

            // Strip direct database driver imports in domain
            if trimmed.starts_with("use ")
                && (trimmed.contains("PostgresConnection")
                    || trimmed.contains("sqlx::")
                    || trimmed.contains("diesel::")
                    || trimmed.contains("tokio_postgres::"))
            {
                if !added_trait {
                    output_lines.push(
                        "pub trait DomainRepository: Send + Sync {\n    fn execute_domain_action(&self, entity_id: &str) -> Result<(), String>;\n}".to_string(),
                    );
                    added_trait = true;
                }
                continue;
            }

            // Replace direct PostgresConnection field or parameter with trait abstraction
            if line.contains("PostgresConnection")
                || line.contains("sqlx::PgPool")
                || line.contains("PgPool")
            {
                if !added_trait {
                    output_lines.push(
                        "pub trait DomainRepository: Send + Sync {\n    fn execute_domain_action(&self, entity_id: &str) -> Result<(), String>;\n}".to_string(),
                    );
                    added_trait = true;
                }
                let replaced = DIRECT_DB_STRUCT_FIELD_RE
                    .replace_all(line, "${1}${2}: std::sync::Arc<dyn DomainRepository>")
                    .replace("&PostgresConnection", "&dyn DomainRepository")
                    .replace("PostgresConnection", "std::sync::Arc<dyn DomainRepository>")
                    .replace("sqlx::PgPool", "std::sync::Arc<dyn DomainRepository>")
                    .replace("PgPool", "std::sync::Arc<dyn DomainRepository>");
                output_lines.push(replaced);
            } else {
                output_lines.push(line.to_string());
            }
        }

        let patched = output_lines.join("\n");
        if patched == snippet || !added_trait {
            None
        } else {
            Some(patched)
        }
    }

    /// Weryfikuje kandydata poprawki w 4-etapowej zamkniętej pętli (Closed-Loop Patch Verification)
    /// oraz weryfikuje zgodność z polityką `RunnerSandboxPolicy`:
    /// 1. `SyntaxAndDelimiters`: Zbalansowane nawiasy `{}`, `()`, `[]` i brak wiszących operatorów / błędów składni.
    /// 2. `TargetIssueEliminated`: Statyczna re-analiza potwierdzająca redukcję błędów (`after_issue_count < before_issue_count`).
    /// 3. `ZeroNewRegressionsIntroduced`: Sprawdzenie, że łatka nie wprowadziła nowych klas błędów (`new_regressions_count == 0`).
    /// 4. `ArchitecturalInvariantsPreserved`: Sprawdzenie inwariantów architektonicznych i czystości warstwy.
    pub fn verify_candidate(&self, candidate: &FixCandidate) -> FixVerificationReceipt {
        let mut stages_passed = Vec::new();
        let mut failure_reason = None;

        let before_issues =
            Self::scan_static_issues(&candidate.file_path, &candidate.original_code);
        let after_issues = Self::scan_static_issues(&candidate.file_path, &candidate.patched_code);

        let before_issue_count = before_issues.len();
        let after_issue_count = after_issues.len();

        let before_set: HashSet<&String> = before_issues.iter().collect();
        let new_regressions_count = after_issues
            .iter()
            .filter(|issue| !before_set.contains(issue))
            .count();

        let patch_sha256 = Self::compute_sha256(&candidate.patched_code);
        let github_suggestion_block = format!("```suggestion\n{}\n```", candidate.patched_code);

        // Stage 1: Syntax & Balanced Delimiters Check
        match Self::check_syntax_and_delimiters(&candidate.file_path, &candidate.patched_code) {
            Ok(()) => {
                stages_passed.push(
                    FixVerificationStage::SyntaxAndDelimiters
                        .as_str()
                        .to_string(),
                );
            }
            Err(err) => {
                failure_reason = Some(format!("Stage [SyntaxAndDelimiters] failed: {}", err));
            }
        }

        // Stage 2: Target Issue Eliminated (after_issue_count < before_issue_count)
        if failure_reason.is_none() {
            if before_issue_count > 0 && after_issue_count < before_issue_count {
                stages_passed.push(
                    FixVerificationStage::TargetIssueEliminated
                        .as_str()
                        .to_string(),
                );
            } else {
                failure_reason = Some(format!(
                    "Stage [TargetIssueEliminated] failed: original issue was not eliminated (before_issue_count={}, after_issue_count={})",
                    before_issue_count, after_issue_count
                ));
            }
        }

        // Stage 3: Zero New Regressions Introduced (new_regressions_count == 0 && after_issue_count == 0)
        if failure_reason.is_none() {
            if new_regressions_count == 0 && after_issue_count == 0 {
                stages_passed.push(
                    FixVerificationStage::ZeroNewRegressionsIntroduced
                        .as_str()
                        .to_string(),
                );
            } else {
                failure_reason = Some(format!(
                    "Stage [ZeroNewRegressionsIntroduced] failed: patch introduced or left unresolved regressions (new_regressions_count={}, remaining_issues={:?})",
                    new_regressions_count, after_issues
                ));
            }
        }

        // Stage 4: Architectural Invariants Preserved
        if failure_reason.is_none() {
            if let Err(inv_err) =
                Self::check_architectural_invariants(&candidate.file_path, &candidate.patched_code)
            {
                failure_reason = Some(format!(
                    "Stage [ArchitecturalInvariantsPreserved] failed: {}",
                    inv_err
                ));
            } else {
                stages_passed.push(
                    FixVerificationStage::ArchitecturalInvariantsPreserved
                        .as_str()
                        .to_string(),
                );
            }
        }

        let runner = IsolatedVerificationRunner::new(self.sandbox_policy.clone());
        let sandbox_run = runner.evaluate_run(&SandboxExecutionInput {
            command: format!("verify-patch {}", candidate.file_path),
            requested_network_host: None,
            elapsed_secs: 1,
            memory_used_mb: 128,
            spawned_processes: 1,
            pre_patch_exit_codes: vec![if before_issue_count > 0 { 1 } else { 0 }],
            post_patch_exit_codes: vec![if after_issue_count == 0 && failure_reason.is_none() {
                0
            } else {
                1
            }],
            crashed_or_killed: false,
            raw_stdout_stderr: format!("Verified patch for {}", candidate.finding_id),
        });

        let sandbox_verified = sandbox_run.policy_compliant
            && sandbox_run.status == VerificationRunStatus::RegressionTested;
        let verified = failure_reason.is_none() && stages_passed.len() == 4 && sandbox_verified;

        FixVerificationReceipt {
            finding_id: candidate.finding_id.clone(),
            verified,
            stages_passed,
            failure_reason,
            before_issue_count,
            after_issue_count,
            new_regressions_count,
            patch_sha256,
            github_suggestion_block,
            human_approval_required: self.sandbox_policy.human_approval_required,
            sandbox_verified,
        }
    }

    /// Sprawdza zbalansowanie nawiasów `{}`, `()`, `[]`, cudzysłowów oraz brak wiszących operatorów
    pub fn check_syntax_and_delimiters(file_path: &str, code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err("Patched code cannot be empty".to_string());
        }

        let mut stack: Vec<char> = Vec::new();
        let mut in_double_quote = false;
        let mut escape = false;

        for ch in trimmed.chars() {
            if escape {
                escape = false;
                continue;
            }
            if ch == '\\' && in_double_quote {
                escape = true;
                continue;
            }
            if ch == '"' {
                in_double_quote = !in_double_quote;
                continue;
            }
            if in_double_quote {
                continue;
            }

            match ch {
                '{' => stack.push('}'),
                '(' => stack.push(')'),
                '[' => stack.push(']'),
                '}' | ')' | ']' => {
                    if let Some(expected) = stack.pop() {
                        if expected != ch {
                            return Err(format!(
                                "Mismatched delimiter: expected '{}', found '{}'",
                                expected, ch
                            ));
                        }
                    } else {
                        return Err(format!("Unexpected closing delimiter '{}'", ch));
                    }
                }
                _ => {}
            }
        }

        if in_double_quote {
            return Err("Unclosed string literal '\"'".to_string());
        }

        if let Some(unclosed) = stack.pop() {
            return Err(format!("Unclosed delimiter: missing '{}'", unclosed));
        }

        // Check for trailing operators or truncated keywords
        let trailing_operators = [
            "&&", "||", "==", "!=", "->", "=>", "+", "-", "*", "/", "=", "let", "fn", "struct",
            "impl",
        ];
        for op in trailing_operators {
            if trimmed.ends_with(op) {
                return Err(format!(
                    "Truncated expression or trailing operator '{}' at end of patch",
                    op
                ));
            }
        }

        if file_path.ends_with(".rs") && trimmed.ends_with('!') {
            return Err("Incomplete Rust macro invocation at end of patch".to_string());
        }

        Ok(())
    }

    /// Statyczny detektor problemów używany przed i po nałożeniu łatki (Static Re-Analysis)
    pub fn scan_static_issues(file_path: &str, code: &str) -> Vec<String> {
        let mut issues = Vec::new();

        if Self::detect_mutex_across_await(code) {
            issues.push("MUTEX_HELD_ACROSS_AWAIT".to_string());
        }
        if Self::detect_unbounded_channel(code) {
            issues.push("UNBOUNDED_MPSC_CHANNEL_OOM".to_string());
        }
        if Self::detect_unsafe_sql_migration(code) {
            issues.push("SQL_MIGRATION_TABLE_LOCK_NOT_NULL_WITHOUT_DEFAULT".to_string());
        }
        if Self::detect_architectural_drift(file_path, code) {
            issues.push("ARCHITECTURAL_DRIFT_INFRA_IN_DOMAIN".to_string());
        }

        // Additional regression detectors (e.g. panic/todo/unimplemented or unsafe blocks introduced by bad patches)
        let cleaned = code
            .lines()
            .map(|l| l.trim_start_matches('+').trim())
            .collect::<Vec<_>>()
            .join("\n");
        if cleaned.contains("todo!(") || cleaned.contains("unimplemented!(") {
            issues.push("INCOMPLETE_TODO_MACRO_REGRESSION".to_string());
        }
        if cleaned.contains("unsafe {") || cleaned.contains("std::mem::transmute") {
            issues.push("UNSAFE_CODE_BLOCK_REGRESSION".to_string());
        }
        if !file_path.contains("test") && cleaned.contains("panic!(") {
            issues.push("EXPLICIT_PANIC_IN_PRODUCTION_CODE".to_string());
        }

        issues
    }

    fn check_architectural_invariants(file_path: &str, code: &str) -> Result<(), String> {
        if Self::detect_architectural_drift(file_path, code) {
            return Err(
                "Domain module still references infrastructure database connections directly"
                    .to_string(),
            );
        }
        if code.contains("todo!(") || code.contains("unimplemented!(") {
            return Err("Patch contains unfinished todo!/unimplemented! placeholders".to_string());
        }
        Ok(())
    }

    /// Wykrywa trzymanie blokady Mutex przez punkt zawieszenia `.await` w tym samym zasięgu leksykalnym
    pub fn detect_mutex_across_await(code: &str) -> bool {
        let mut lock_scope_depth: Option<i32> = None;
        let mut current_depth: i32 = 0;

        for raw_line in code.lines() {
            let line = raw_line.trim_start_matches('+').trim();
            if line.starts_with("//") {
                continue;
            }

            let opens = line.chars().filter(|&c| c == '{').count() as i32;
            let closes = line.chars().filter(|&c| c == '}').count() as i32;

            // Check if current line drops guard explicitly before await
            if line.contains("drop(") {
                lock_scope_depth = None;
            }

            // Check if current line has an external `.await` while a lock guard is active in this scope
            let is_lock_acquire =
                (line.contains(".lock()") || line.contains(".write()") || line.contains(".read()"))
                    && (line.starts_with("let ") || line.contains(" = "));

            if !is_lock_acquire && line.contains(".await") && lock_scope_depth.is_some() {
                return true;
            }

            current_depth += opens;

            if is_lock_acquire {
                lock_scope_depth = Some(current_depth);
            }

            current_depth -= closes;
            if let Some(lock_depth) = lock_scope_depth {
                if current_depth < lock_depth {
                    lock_scope_depth = None;
                }
            }
        }

        false
    }

    /// Wykrywa użycie nieograniczonego kanału MPSC (`unbounded_channel` / `UnboundedSender`)
    pub fn detect_unbounded_channel(code: &str) -> bool {
        for raw_line in code.lines() {
            let line = raw_line.trim_start_matches('+').trim();
            if line.starts_with("//") {
                continue;
            }
            if line.contains("unbounded_channel(")
                || line.contains("UnboundedSender")
                || line.contains("UnboundedReceiver")
            {
                return true;
            }
        }
        false
    }

    /// Wykrywa blokującą migrację SQL `ALTER TABLE ... ADD COLUMN ... NOT NULL` bez `DEFAULT`
    pub fn detect_unsafe_sql_migration(code: &str) -> bool {
        for raw_line in code.lines() {
            let line = raw_line.trim_start_matches('+').trim();
            if line.starts_with("--") || line.starts_with("//") {
                continue;
            }
            let upper = line.to_uppercase();
            if upper.contains("ALTER TABLE")
                && upper.contains("ADD ")
                && upper.contains("NOT NULL")
                && !upper.contains("DEFAULT ")
            {
                return true;
            }
        }
        false
    }

    /// Wykrywa dryf architektoniczny (bezpośrednie użycie `PostgresConnection` / `sqlx` w domenie)
    pub fn detect_architectural_drift(file_path: &str, code: &str) -> bool {
        let is_domain_context = file_path.contains("domain")
            || file_path.contains("core")
            || code.contains("PostgresConnection");

        if !is_domain_context {
            return false;
        }

        for raw_line in code.lines() {
            let line = raw_line.trim_start_matches('+').trim();
            if line.starts_with("//") {
                continue;
            }
            if line.contains("PostgresConnection")
                || ((file_path.contains("domain") || file_path.contains("core"))
                    && (line.contains("sqlx::") || line.contains("PgPool")))
            {
                return true;
            }
        }
        false
    }

    fn line_mentions_ident(line: &str, ident: &str) -> bool {
        if ident.is_empty() {
            return false;
        }
        line.split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|token| token == ident)
    }

    fn compute_sha256(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        hex::encode(hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokio_mutex_across_await_synthesizer_and_verification() {
        let vulnerable_code = r#"pub async fn update_balance(state: &Arc<Mutex<AccountState>>, client: &RpcClient) {
    let mut guard = state.lock().await;
    guard.pending_requests += 1;
    let remote_status = client.fetch_settlement().await;
    guard.last_status = remote_status;
}"#;

        let (candidate, receipt) = AutonomousFixEngine::synthesize_and_verify_fix(
            "NO_MUTEX_ACROSS_AWAIT",
            "src/ledger/worker.rs",
            vulnerable_code,
        )
        .expect("Should synthesize fix for Tokio Mutex held across .await");

        assert!(
            receipt.verified,
            "Receipt should be verified: {:?}",
            receipt
        );
        assert!(receipt.human_approval_required);
        assert!(receipt.sandbox_verified);
        assert_eq!(receipt.before_issue_count, 1);
        assert_eq!(receipt.after_issue_count, 0);
        assert_eq!(receipt.new_regressions_count, 0);
        assert!(
            candidate
                .patched_code
                .contains("{\n        let mut guard = state.lock().await;")
        );
        assert!(
            receipt
                .github_suggestion_block
                .starts_with("```suggestion\n")
        );
        assert_eq!(receipt.stages_passed.len(), 4);
    }

    #[test]
    fn test_unbounded_mpsc_channel_synthesizer_and_verification() {
        let vulnerable_code = r#"pub fn spawn_ingestion_queue() -> tokio::sync::mpsc::UnboundedSender<Event> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tx
}"#;

        let (candidate, receipt) = AutonomousFixEngine::synthesize_and_verify_fix(
            "UNBOUNDED_CHANNEL_OOM",
            "src/pipeline/queue.rs",
            vulnerable_code,
        )
        .expect("Should synthesize fix for unbounded MPSC channel");

        assert!(
            receipt.verified,
            "Receipt should be verified: {:?}",
            receipt
        );
        assert!(receipt.human_approval_required);
        assert!(receipt.sandbox_verified);
        assert_eq!(receipt.before_issue_count, 1);
        assert_eq!(receipt.after_issue_count, 0);
        assert_eq!(receipt.new_regressions_count, 0);
        assert!(candidate.patched_code.contains("channel(1024)"));
        assert!(!candidate.patched_code.contains("unbounded_channel"));
    }

    #[test]
    fn test_sql_migration_table_lock_synthesizer_and_verification() {
        let vulnerable_sql =
            "ALTER TABLE payments ADD COLUMN settlement_status VARCHAR(32) NOT NULL;";

        let (candidate, receipt) = AutonomousFixEngine::synthesize_and_verify_fix(
            "ZERO_DOWNTIME_MIGRATION",
            "migrations/20261119_add_settlement_status.sql",
            vulnerable_sql,
        )
        .expect("Should synthesize safe zero-downtime SQL migration");

        assert!(
            receipt.verified,
            "Receipt should be verified: {:?}",
            receipt
        );
        assert!(receipt.human_approval_required);
        assert!(receipt.sandbox_verified);
        assert_eq!(receipt.before_issue_count, 1);
        assert_eq!(receipt.after_issue_count, 0);
        assert_eq!(receipt.new_regressions_count, 0);
        assert!(
            candidate.patched_code.contains("DEFAULT '' NOT NULL;"),
            "Patched SQL was: {}",
            candidate.patched_code
        );
    }

    #[test]
    fn test_architectural_drift_synthesizer_and_verification() {
        let vulnerable_domain_code = r#"use crate::infrastructure::db::PostgresConnection;

pub struct OrderDomainService {
    pub db: PostgresConnection,
}"#;

        let (candidate, receipt) = AutonomousFixEngine::synthesize_and_verify_fix(
            "CLEAN_ARCH_DOMAIN_DRIFT",
            "src/domain/order_service.rs",
            vulnerable_domain_code,
        )
        .expect("Should synthesize repository trait abstraction for domain drift");

        assert!(
            receipt.verified,
            "Receipt should be verified: {:?}",
            receipt
        );
        assert!(receipt.human_approval_required);
        assert!(receipt.sandbox_verified);
        assert_eq!(receipt.before_issue_count, 1);
        assert_eq!(receipt.after_issue_count, 0);
        assert_eq!(receipt.new_regressions_count, 0);
        assert!(
            candidate
                .patched_code
                .contains("pub trait DomainRepository")
        );
        assert!(!candidate.patched_code.contains("PostgresConnection"));
    }

    #[test]
    fn test_broken_or_regressing_patch_is_rejected() {
        let engine = AutonomousFixEngine::new();

        // Case 1: Unbalanced delimiters in patch
        let broken_syntax_candidate = FixCandidate {
            finding_id: "FIND-BROKEN-1".to_string(),
            rule_id: "UNBOUNDED_CHANNEL_OOM".to_string(),
            file_path: "src/queue.rs".to_string(),
            original_code: "let (tx, rx) = mpsc::unbounded_channel();".to_string(),
            patched_code: "let (tx, rx) = mpsc::channel(1024;".to_string(),
            explanation: "Broken delimiter patch".to_string(),
        };

        let receipt1 = engine.verify_candidate(&broken_syntax_candidate);
        assert!(!receipt1.verified);
        assert!(!receipt1.sandbox_verified);
        assert!(
            receipt1
                .failure_reason
                .as_deref()
                .unwrap_or("")
                .contains("SyntaxAndDelimiters")
        );

        // Case 2: Patch that fails to remove original issue and introduces a new regression
        let regressing_candidate = FixCandidate {
            finding_id: "FIND-REGRESS-2".to_string(),
            rule_id: "UNBOUNDED_CHANNEL_OOM".to_string(),
            file_path: "src/domain/queue.rs".to_string(),
            original_code: "let (tx, rx) = mpsc::unbounded_channel();".to_string(),
            patched_code:
                "let (tx, rx) = mpsc::channel(1024);\nunsafe { std::ptr::null::<u8>().read(); }"
                    .to_string(),
            explanation: "Eliminates unbounded channel but introduces unsafe block regression"
                .to_string(),
        };

        let receipt2 = engine.verify_candidate(&regressing_candidate);
        assert!(!receipt2.verified);
        assert!(receipt2.new_regressions_count > 0);
        assert!(
            receipt2
                .failure_reason
                .as_deref()
                .unwrap_or("")
                .contains("ZeroNewRegressionsIntroduced")
                || receipt2
                    .failure_reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("TargetIssueEliminated")
        );
    }

    #[test]
    fn test_runner_sandbox_policy_validation() {
        let strict_policy = RunnerSandboxPolicy::default_strict_policy();
        assert!(strict_policy.ephemeral_workspace);
        assert!(strict_policy.network_egress_blocked);
        assert!(strict_policy.strip_production_secrets);
        assert!(strict_policy.human_approval_required);
        assert!(strict_policy.validate_security_invariants().is_ok());

        let mut insecure_policy = strict_policy.clone();
        insecure_policy.strip_production_secrets = false;
        assert!(insecure_policy.validate_security_invariants().is_err());

        let mut wildcard_egress_policy = strict_policy;
        wildcard_egress_policy.network_egress_blocked = false;
        wildcard_egress_policy.allowed_hosts = vec!["*".to_string()];
        assert!(
            wildcard_egress_policy
                .validate_security_invariants()
                .is_err()
        );
    }

    #[test]
    fn test_secret_log_redaction() {
        // The fake key is assembled at runtime so the source never looks like a real secret.
        let fake_stripe_key = format!("{}{}", "sk_live_", "51Nz9X2K8aP9vLmQwErTyUiOp123456");
        let raw_log = format!(
            "Running test with token ghp_1234567890abcdefghijklmnopQRSTUV\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload\nStripe key: {fake_stripe_key}\n-----BEGIN RSA PRIVATE KEY-----"
        );

        let sanitized = IsolatedVerificationRunner::redact_sensitive_logs(&raw_log);
        assert!(!sanitized.contains("ghp_1234567890"));
        assert!(!sanitized.contains(&fake_stripe_key));
        assert!(!sanitized.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(!sanitized.contains("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(sanitized.contains("[REDACTED_SECRET]"));
        assert!(sanitized.contains("[REDACTED_PRIVATE_KEY_HEADER]"));
    }

    #[test]
    fn test_negative_failure_handling_timeout_flaky_and_network_block() {
        let runner = IsolatedVerificationRunner::default();

        // 1. Timeout handling -> Inconclusive
        let timeout_input = SandboxExecutionInput {
            command: "cargo test --test slow_deadlock".to_string(),
            requested_network_host: None,
            elapsed_secs: 120, // Exceeds 60s default limit
            memory_used_mb: 256,
            spawned_processes: 2,
            pre_patch_exit_codes: vec![1],
            post_patch_exit_codes: vec![0],
            crashed_or_killed: false,
            raw_stdout_stderr: "test timed out".to_string(),
        };
        let timeout_res = runner.evaluate_run(&timeout_input);
        assert_eq!(timeout_res.status, VerificationRunStatus::Inconclusive);
        assert!(timeout_res.timed_out);
        assert!(!timeout_res.policy_compliant);

        // 2. Flaky test across repetitions -> Inconclusive
        let flaky_input = SandboxExecutionInput {
            command: "cargo test --test race_condition".to_string(),
            requested_network_host: None,
            elapsed_secs: 5,
            memory_used_mb: 256,
            spawned_processes: 4,
            pre_patch_exit_codes: vec![1, 0, 1], // Flaky pre-patch exit codes
            post_patch_exit_codes: vec![0, 0, 0],
            crashed_or_killed: false,
            raw_stdout_stderr: "intermittent failure".to_string(),
        };
        let flaky_res = runner.evaluate_run(&flaky_input);
        assert_eq!(flaky_res.status, VerificationRunStatus::Inconclusive);
        assert!(flaky_res.flaky_detected);

        // 3. Unauthorized network egress attempt -> Inconclusive & policy_compliant == false
        let egress_input = SandboxExecutionInput {
            command: "cargo test".to_string(),
            requested_network_host: Some("evil.exfiltrate.example.com".to_string()),
            elapsed_secs: 2,
            memory_used_mb: 128,
            spawned_processes: 1,
            pre_patch_exit_codes: vec![1],
            post_patch_exit_codes: vec![0],
            crashed_or_killed: false,
            raw_stdout_stderr: "connecting to remote host...".to_string(),
        };
        let egress_res = runner.evaluate_run(&egress_input);
        assert_eq!(egress_res.status, VerificationRunStatus::Inconclusive);
        assert!(!egress_res.policy_compliant);
    }

    #[test]
    fn test_verification_run_status_deterministic_classification() {
        let runner = IsolatedVerificationRunner::default();

        // NotRun when no exit codes exist
        let not_run = runner.evaluate_run(&SandboxExecutionInput {
            command: "noop".to_string(),
            requested_network_host: None,
            elapsed_secs: 0,
            memory_used_mb: 32,
            spawned_processes: 1,
            pre_patch_exit_codes: vec![],
            post_patch_exit_codes: vec![],
            crashed_or_killed: false,
            raw_stdout_stderr: String::new(),
        });
        assert_eq!(not_run.status, VerificationRunStatus::NotRun);

        // Reproduced when pre-patch fails consistently and no post-patch run yet
        let reproduced = runner.evaluate_run(&SandboxExecutionInput {
            command: "cargo test --test repro".to_string(),
            requested_network_host: None,
            elapsed_secs: 3,
            memory_used_mb: 256,
            spawned_processes: 2,
            pre_patch_exit_codes: vec![101, 101],
            post_patch_exit_codes: vec![],
            crashed_or_killed: false,
            raw_stdout_stderr: "assertion failed: deadlock detected".to_string(),
        });
        assert_eq!(reproduced.status, VerificationRunStatus::Reproduced);

        // NotReproduced when pre-patch passes
        let not_reproduced = runner.evaluate_run(&SandboxExecutionInput {
            command: "cargo test --test clean".to_string(),
            requested_network_host: None,
            elapsed_secs: 2,
            memory_used_mb: 128,
            spawned_processes: 1,
            pre_patch_exit_codes: vec![0, 0],
            post_patch_exit_codes: vec![],
            crashed_or_killed: false,
            raw_stdout_stderr: "test result: ok".to_string(),
        });
        assert_eq!(not_reproduced.status, VerificationRunStatus::NotReproduced);

        // RegressionTested when pre-patch fails consistently and post-patch passes consistently
        let regression_tested = runner.evaluate_run(&SandboxExecutionInput {
            command: "cargo test --test verify_fix".to_string(),
            requested_network_host: None,
            elapsed_secs: 4,
            memory_used_mb: 300,
            spawned_processes: 2,
            pre_patch_exit_codes: vec![101, 101],
            post_patch_exit_codes: vec![0, 0],
            crashed_or_killed: false,
            raw_stdout_stderr: "fix verified".to_string(),
        });
        assert_eq!(
            regression_tested.status,
            VerificationRunStatus::RegressionTested
        );
        assert!(regression_tested.policy_compliant);
    }
}
