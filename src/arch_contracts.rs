use regex::Regex;
use serde::{Deserialize, Serialize};

fn default_rule_version() -> u32 {
    1
}

fn default_rule_owner() -> String {
    "architecture-platform-team".to_string()
}

/// Graduated rollout mode for architectural contract rules (page 9:
/// "Tryb observe-only, warning i enforce; nigdy nie blokuj zespołów bez okresu obserwacji").
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum EnforcementMode {
    #[serde(alias = "observe-only", alias = "observe_only", alias = "OBSERVE_ONLY")]
    ObserveOnly,
    #[serde(alias = "warning", alias = "WARNING")]
    Warning,
    #[serde(alias = "enforce", alias = "ENFORCE")]
    #[default]
    Enforce,
}

impl EnforcementMode {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ObserveOnly => "observe-only",
            Self::Warning => "warning",
            Self::Enforce => "enforce",
        }
    }

    pub fn from_str_mode(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "observe-only" | "observe_only" | "observeonly" | "observe" => Self::ObserveOnly,
            "warning" | "warn" => Self::Warning,
            _ => Self::Enforce,
        }
    }

    /// Returns `true` only when the rule is in active `Enforce` mode and allowed to block merges.
    #[allow(dead_code)]
    pub fn is_blocking(&self) -> bool {
        matches!(self, Self::Enforce)
    }
}

/// Represents a single architectural contract rule defined as code, supporting both
/// file/dependency constraints and typed IR/Semantic Graph relation & capability constraints.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArchContractRule {
    pub id: String,
    #[serde(default = "default_rule_version")]
    pub version: u32,
    #[serde(default = "default_rule_owner")]
    pub owner: String,
    pub description: String,
    pub from_scope: String,
    #[serde(default)]
    pub forbidden_dependencies: Vec<String>,
    #[serde(default)]
    pub required_annotations_or_calls: Vec<String>,
    /// Forbidden typed IR/graph relations, e.g. `"CALLS -> database.query"` or `"WRITES -> audit_log"`.
    #[serde(default)]
    pub forbid_relations: Vec<String>,
    /// Required semantic capabilities on the caller symbol/module, e.g. `"idempotency.check"`.
    #[serde(default)]
    pub requires_capabilities: Vec<String>,
    pub severity: String,
    #[serde(default)]
    pub mode: EnforcementMode,
}

impl ArchContractRule {
    /// Validates rule schema invariants:
    /// - `id` stability (hyphenated alphanumeric identifier, >= 3 chars, no whitespace)
    /// - `version >= 1`
    /// - `owner` non-empty
    /// - `from_scope` non-empty
    /// - at least one constraint (`forbidden_dependencies`, `required_annotations_or_calls`,
    ///   `forbid_relations`, or `requires_capabilities`) is defined.
    #[allow(dead_code)]
    pub fn validate_rule_schema(&self) -> Result<(), String> {
        let id_trimmed = self.id.trim();
        if id_trimmed.len() < 3 {
            return Err(format!(
                "Rule ID '{}' is too short; must be at least 3 characters",
                self.id
            ));
        }
        let id_re = Regex::new(r"^[a-zA-Z0-9]+(-[a-zA-Z0-9]+)+$").unwrap();
        if !id_re.is_match(id_trimmed) {
            return Err(format!(
                "Rule ID '{}' violates stability naming convention (expected hyphenated kebab-case or ADR ID like 'controller-no-database')",
                self.id
            ));
        }
        if self.version == 0 {
            return Err(format!(
                "Rule '{}' has invalid version 0; version must be >= 1",
                self.id
            ));
        }
        if self.owner.trim().is_empty() {
            return Err(format!("Rule '{}' is missing a non-empty owner", self.id));
        }
        if self.from_scope.trim().is_empty() {
            return Err(format!(
                "Rule '{}' is missing a valid from_scope pattern",
                self.id
            ));
        }
        if self.forbidden_dependencies.is_empty()
            && self.required_annotations_or_calls.is_empty()
            && self.forbid_relations.is_empty()
            && self.requires_capabilities.is_empty()
        {
            return Err(format!(
                "Rule '{}' must declare at least one forbidden dependency, required call, forbidden graph relation, or required capability",
                self.id
            ));
        }
        Ok(())
    }
}

/// Time-bounded, audited exception to an architectural contract rule.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArchContractException {
    pub rule_id: String,
    pub scope_path: String,
    pub reason: String,
    pub approved_by: String,
    /// Expiration date in `YYYY-MM-DD` or ISO-8601 format.
    pub expires_at: String,
}

impl ArchContractException {
    /// Returns `true` if the exception is still valid on `current_date_ymd` (`YYYY-MM-DD`),
    /// or `false` if it has expired or has an invalid/empty date.
    pub fn is_active(&self, current_date_ymd: &str) -> bool {
        let exp = self.expires_at.trim();
        let cur = current_date_ymd.trim();
        if exp.len() < 10 || cur.len() < 10 {
            return false;
        }
        let exp_ymd = &exp[..10];
        let cur_ymd = &cur[..10];
        exp_ymd >= cur_ymd
    }

    #[allow(dead_code)]
    pub fn validate_exception_schema(&self) -> Result<(), String> {
        if self.rule_id.trim().is_empty() {
            return Err("Exception rule_id cannot be empty".to_string());
        }
        if self.scope_path.trim().is_empty() {
            return Err(format!(
                "Exception for rule '{}' has an empty scope_path",
                self.rule_id
            ));
        }
        if self.reason.trim().is_empty() {
            return Err(format!(
                "Exception for rule '{}' requires an audited reason",
                self.rule_id
            ));
        }
        if self.approved_by.trim().is_empty() {
            return Err(format!(
                "Exception for rule '{}' requires approved_by attribution",
                self.rule_id
            ));
        }
        let date_re = Regex::new(r"^\d{4}-\d{2}-\d{2}").unwrap();
        if !date_re.is_match(self.expires_at.trim()) {
            return Err(format!(
                "Exception for rule '{}' has invalid or missing expires_at '{}' (must start with YYYY-MM-DD)",
                self.rule_id, self.expires_at
            ));
        }
        Ok(())
    }
}

/// Detailed violation produced when a file or IR graph relation breaks an architectural contract or active ADR fact.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ContractViolation {
    pub rule_id: String,
    pub severity: String,
    pub file_path: String,
    pub line: usize,
    pub violated_pattern: String,
    pub message: String,
    pub expired_exception_encountered: bool,
    pub expired_exception_info: Option<String>,
    pub source_adr: Option<String>,
}

/// Structured, deterministic Architectural Decision Record (ADR) fact.
/// Separated from probabilistic RAG embeddings so active ADRs cannot be hallucinated or overridden.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArchitecturalFact {
    pub id: String,
    pub repository: String,
    pub rule: String,
    pub scope: String,
    pub source_adr: String,
    pub approved_by: String,
    /// `"Active"` or `"Deprecated"`
    pub status: String,
}

impl ArchitecturalFact {
    pub fn is_active(&self) -> bool {
        self.status.trim().eq_ignore_ascii_case("Active")
    }
}

/// Audited history record of accepted, dismissed, or waived findings in repository memory
/// (Section 10, page 12: "historia zaakceptowanych i odrzuconych findingów z powodem").
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FindingDecisionHistory {
    pub finding_id: String,
    pub rule_id: String,
    /// e.g. `"Accepted"`, `"Dismissed"`, `"ExceptionGranted"`, `"Fixed"`
    pub decision: String,
    pub reason: String,
    pub commit_sha: String,
    pub author: String,
}

/// Deterministic store for structured ADR facts and finding decision history with tenant isolation.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ArchFactStore {
    pub facts: Vec<ArchitecturalFact>,
    #[serde(default)]
    pub decision_history: Vec<FindingDecisionHistory>,
}

impl ArchFactStore {
    pub fn new() -> Self {
        Self {
            facts: Vec::new(),
            decision_history: Vec::new(),
        }
    }

    /// Pre-populated enterprise ADR Fact Store with active and deprecated architectural decisions.
    pub fn default_enterprise_facts() -> Self {
        let mut store = Self::new();
        store.add_fact(ArchitecturalFact {
            id: "PAY-001".to_string(),
            repository: "*".to_string(),
            rule:
                "All payment mutations must pass idempotency_key and forbid raw_charge_without_key"
                    .to_string(),
            scope: "src/payments/**".to_string(),
            source_adr: "ADR-014".to_string(),
            approved_by: "payments-architecture-board".to_string(),
            status: "Active".to_string(),
        });
        store.add_fact(ArchitecturalFact {
            id: "ARCH-002".to_string(),
            repository: "*".to_string(),
            rule: "Domain models must remain pure and forbid PostgresConnection or sqlx::"
                .to_string(),
            scope: "src/domain/**".to_string(),
            source_adr: "ADR-008".to_string(),
            approved_by: "core-platform-team".to_string(),
            status: "Active".to_string(),
        });
        store.add_fact(ArchitecturalFact {
            id: "LEGACY-001".to_string(),
            repository: "*".to_string(),
            rule: "Forbid async traits in domain services".to_string(),
            scope: "src/domain/**".to_string(),
            source_adr: "ADR-002".to_string(),
            approved_by: "core-platform-team".to_string(),
            status: "Deprecated".to_string(),
        });
        store
    }

    pub fn add_fact(&mut self, fact: ArchitecturalFact) {
        if let Some(existing) = self.facts.iter_mut().find(|f| f.id == fact.id) {
            *existing = fact;
        } else {
            self.facts.push(fact);
        }
    }

    #[allow(dead_code)]
    pub fn upsert_fact(&mut self, fact: ArchitecturalFact) {
        self.add_fact(fact);
    }

    #[allow(dead_code)]
    pub fn get_fact(&self, id: &str) -> Option<&ArchitecturalFact> {
        self.facts.iter().find(|f| f.id == id)
    }

    #[allow(dead_code)]
    pub fn deprecate_fact(&mut self, id: &str) -> bool {
        if let Some(fact) = self.facts.iter_mut().find(|f| f.id == id) {
            fact.status = "Deprecated".to_string();
            true
        } else {
            false
        }
    }

    /// Records a human or automated decision on a finding (Accepted / Dismissed with reason, commit_sha, author).
    #[allow(dead_code)]
    pub fn record_finding_decision(&mut self, decision: FindingDecisionHistory) {
        if let Some(existing) = self
            .decision_history
            .iter_mut()
            .find(|d| d.finding_id == decision.finding_id)
        {
            *existing = decision;
        } else {
            self.decision_history.push(decision);
        }
    }

    /// Returns all recorded finding decisions for a given `rule_id`.
    #[allow(dead_code)]
    pub fn decisions_for_rule(&self, rule_id: &str) -> Vec<&FindingDecisionHistory> {
        self.decision_history
            .iter()
            .filter(|d| d.rule_id == rule_id)
            .collect()
    }

    /// Checks whether a specific `finding_id` was explicitly dismissed with a recorded reason.
    #[allow(dead_code)]
    pub fn is_finding_dismissed(&self, finding_id: &str) -> bool {
        self.decision_history.iter().any(|d| {
            d.finding_id == finding_id
                && d.decision.trim().eq_ignore_ascii_case("Dismissed")
                && !d.reason.trim().is_empty()
        })
    }

    /// Verifies strict tenant/repository isolation so facts from another tenant never leak
    /// into `expected_repository`'s evaluation context.
    /// Facts scoped to `"*"` (organization-wide public defaults within the same tenant) or
    /// matching `expected_repository` are allowed; any foreign tenant/repository prefix is rejected.
    #[allow(dead_code)]
    pub fn verify_tenant_isolation(&self, expected_repository: &str) -> Result<(), String> {
        let expected_tenant = expected_repository
            .split('/')
            .next()
            .unwrap_or(expected_repository)
            .trim();
        if expected_tenant.is_empty() {
            return Err("Expected tenant/repository identifier cannot be empty".to_string());
        }

        for fact in &self.facts {
            let repo = fact.repository.trim();
            if repo == "*" || repo.eq_ignore_ascii_case(expected_repository) {
                continue;
            }
            let fact_tenant = repo.split('/').next().unwrap_or(repo).trim();
            if !fact_tenant.eq_ignore_ascii_case(expected_tenant) {
                return Err(format!(
                    "Tenant isolation violation: fact '{}' belongs to repository '{}' (tenant '{}'), which cannot be accessed by '{}'",
                    fact.id, fact.repository, fact_tenant, expected_repository
                ));
            }
        }
        Ok(())
    }

    /// Queries all active facts matching the given repository (`"*"` matches any) and file path scope.
    pub fn query_active_facts(&self, repository: &str, file_path: &str) -> Vec<&ArchitecturalFact> {
        self.facts
            .iter()
            .filter(|f| {
                f.is_active()
                    && (f.repository == "*"
                        || repository == "*"
                        || f.repository.eq_ignore_ascii_case(repository))
                    && scope_matches(&f.scope, file_path)
            })
            .collect()
    }

    /// Deterministically enforces active ADR facts against a file's content.
    /// Supports natural ADR rule directives such as:
    /// - `forbid <token>` / `must not use <token>`
    /// - `must pass <token>` / `require <token>` / `must include <token>`
    pub fn enforce_active_facts(
        &self,
        repository: &str,
        file_path: &str,
        content: &str,
    ) -> Vec<ContractViolation> {
        let mut violations = Vec::new();
        let active_facts = self.query_active_facts(repository, file_path);

        for fact in active_facts {
            let (forbidden_tokens, required_tokens) = extract_directives_from_fact_rule(&fact.rule);

            for forbidden in forbidden_tokens {
                if let Some((line_no, _)) = find_dependency_in_content(content, &forbidden) {
                    violations.push(ContractViolation {
                        rule_id: fact.id.clone(),
                        severity: "CRITICAL".to_string(),
                        file_path: file_path.to_string(),
                        line: line_no,
                        violated_pattern: forbidden.clone(),
                        message: format!(
                            "Active ADR fact {} ({}) violated: forbidden pattern '{}' found in '{}'. Rule: {}",
                            fact.id, fact.source_adr, forbidden, file_path, fact.rule
                        ),
                        expired_exception_encountered: false,
                        expired_exception_info: None,
                        source_adr: Some(fact.source_adr.clone()),
                    });
                }
            }

            for required in required_tokens {
                if !content.contains(required.as_str()) {
                    violations.push(ContractViolation {
                        rule_id: fact.id.clone(),
                        severity: "CRITICAL".to_string(),
                        file_path: file_path.to_string(),
                        line: 1,
                        violated_pattern: required.clone(),
                        message: format!(
                            "Active ADR fact {} ({}) violated: required token '{}' missing in '{}'. Rule: {}",
                            fact.id, fact.source_adr, required, file_path, fact.rule
                        ),
                        expired_exception_encountered: false,
                        expired_exception_info: None,
                        source_adr: Some(fact.source_adr.clone()),
                    });
                }
            }
        }

        violations
    }

    /// Formats active ADR facts as a deterministic, non-overridable block for review synthesis.
    #[allow(dead_code)]
    pub fn format_deterministic_prompt_context(&self, repository: &str, file_path: &str) -> String {
        let facts = self.query_active_facts(repository, file_path);
        if facts.is_empty() {
            return String::new();
        }
        let mut out = String::from("### Deterministic Architectural Facts (Active ADRs)\n");
        for f in facts {
            out.push_str(&format!(
                "- **[{} / {}]** (Scope: `{}`, Approved by: `{}`): {}\n",
                f.id, f.source_adr, f.scope, f.approved_by, f.rule
            ));
        }
        out
    }
}

/// Hierarchical architectural contract engine combining:
/// 1. `organization_rules` (global baseline standards)
/// 2. `repository_rules` (repo-specific extensions or overrides)
/// 3. `module_exceptions` (time-bounded, audited waivers)
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ContractHierarchy {
    pub organization_rules: Vec<ArchContractRule>,
    pub repository_rules: Vec<ArchContractRule>,
    pub module_exceptions: Vec<ArchContractException>,
    #[serde(default)]
    pub fact_store: ArchFactStore,
}

impl ContractHierarchy {
    #[allow(dead_code)]
    pub fn new(
        organization_rules: Vec<ArchContractRule>,
        repository_rules: Vec<ArchContractRule>,
        module_exceptions: Vec<ArchContractException>,
    ) -> Self {
        Self {
            organization_rules,
            repository_rules,
            module_exceptions,
            fact_store: ArchFactStore::new(),
        }
    }

    /// Builds default enterprise architectural contracts covering Clean Architecture boundaries,
    /// controller-to-DB isolation, domain purity, bounded async channels, and payment idempotency.
    pub fn default_enterprise_contracts() -> Self {
        let organization_rules = vec![
            ArchContractRule {
                id: "controller-no-database".to_string(),
                version: 1,
                owner: "platform-architecture".to_string(),
                description: "HTTP/API controllers must not directly access database drivers or infrastructure persistence layers".to_string(),
                from_scope: "src/controllers/**".to_string(),
                forbidden_dependencies: vec![
                    "src/infrastructure/**".to_string(),
                    "sqlx::".to_string(),
                    "PostgresConnection".to_string(),
                    "diesel::".to_string(),
                ],
                required_annotations_or_calls: vec![],
                forbid_relations: vec![
                    "CALLS -> database.query".to_string(),
                    "DEPENDS_ON -> infrastructure.persistence".to_string(),
                ],
                requires_capabilities: vec![],
                severity: "CRITICAL".to_string(),
                mode: EnforcementMode::Enforce,
            },
            ArchContractRule {
                id: "domain-pure-no-infra".to_string(),
                version: 1,
                owner: "domain-architecture".to_string(),
                description: "Domain layer must remain pure and independent of database, HTTP, or infrastructure modules".to_string(),
                from_scope: "src/domain/**".to_string(),
                forbidden_dependencies: vec![
                    "src/infrastructure/**".to_string(),
                    "sqlx::".to_string(),
                    "PostgresConnection".to_string(),
                    "reqwest::".to_string(),
                ],
                required_annotations_or_calls: vec![],
                forbid_relations: vec![
                    "CALLS -> database.query".to_string(),
                    "CALLS -> http.external_client".to_string(),
                ],
                requires_capabilities: vec![],
                severity: "CRITICAL".to_string(),
                mode: EnforcementMode::Enforce,
            },
            ArchContractRule {
                id: "async-bounded-channels-only".to_string(),
                version: 1,
                owner: "reliability-engineering".to_string(),
                description: "Production services must not allocate unbounded MPSC channels susceptible to OOM under backpressure".to_string(),
                from_scope: "src/**".to_string(),
                forbidden_dependencies: vec![
                    "tokio::sync::mpsc::unbounded_channel".to_string(),
                    "mpsc::unbounded_channel".to_string(),
                ],
                required_annotations_or_calls: vec![],
                forbid_relations: vec!["CALLS -> tokio::sync::mpsc::unbounded_channel".to_string()],
                requires_capabilities: vec![],
                severity: "HIGH".to_string(),
                mode: EnforcementMode::Enforce,
            },
        ];

        let repository_rules = vec![ArchContractRule {
            id: "payment-idempotency-required".to_string(),
            version: 2,
            owner: "payments-team".to_string(),
            description: "Payment handlers and processors must enforce idempotency keys"
                .to_string(),
            from_scope: "src/payments/**".to_string(),
            forbidden_dependencies: vec!["raw_charge_without_key".to_string()],
            required_annotations_or_calls: vec!["idempotency_key".to_string()],
            forbid_relations: vec!["CALLS -> payment.raw_charge_without_key".to_string()],
            requires_capabilities: vec!["idempotency.check".to_string()],
            severity: "CRITICAL".to_string(),
            mode: EnforcementMode::Enforce,
        }];

        Self {
            organization_rules,
            repository_rules,
            module_exceptions: Vec::new(),
            fact_store: ArchFactStore::default_enterprise_facts(),
        }
    }

    #[allow(dead_code)]
    pub fn add_organization_rule(&mut self, rule: ArchContractRule) {
        self.organization_rules.push(rule);
    }

    #[allow(dead_code)]
    pub fn add_repository_rule(&mut self, rule: ArchContractRule) {
        self.repository_rules.push(rule);
    }

    #[allow(dead_code)]
    pub fn add_exception(&mut self, exception: ArchContractException) {
        self.module_exceptions.push(exception);
    }

    /// Validates all organization rules, repository rules, and module exceptions against the schema requirements:
    /// - Stable hyphenated `rule_id`
    /// - `version >= 1`
    /// - Non-empty `owner` and `from_scope`
    /// - Valid `YYYY-MM-DD` `expires_at` on every exception.
    #[allow(dead_code)]
    pub fn validate_rule_schema(&self) -> Result<(), String> {
        for rule in &self.organization_rules {
            rule.validate_rule_schema()?;
        }
        for rule in &self.repository_rules {
            rule.validate_rule_schema()?;
        }
        for exc in &self.module_exceptions {
            exc.validate_exception_schema()?;
        }
        Ok(())
    }

    /// Merges another `ContractHierarchy` into `self` following hierarchical inheritance.
    #[allow(dead_code)]
    pub fn merge(&mut self, other: ContractHierarchy) {
        for rule in other.organization_rules {
            if let Some(existing) = self.organization_rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                self.organization_rules.push(rule);
            }
        }
        for rule in other.repository_rules {
            if let Some(existing) = self.repository_rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                self.repository_rules.push(rule);
            }
        }
        self.module_exceptions.extend(other.module_exceptions);
        for fact in other.fact_store.facts {
            self.fact_store.add_fact(fact);
        }
        for dec in other.fact_store.decision_history {
            self.fact_store.record_finding_decision(dec);
        }
    }

    /// Computes effective rules after merging `organization_rules` with `repository_rules`.
    /// If a repository rule shares an `id` with an organization rule, their forbidden dependencies,
    /// required calls, forbidden graph relations, and required capabilities are combined.
    pub fn effective_rules(&self) -> Vec<ArchContractRule> {
        let mut combined: Vec<ArchContractRule> = self.organization_rules.clone();

        for repo_rule in &self.repository_rules {
            if let Some(existing) = combined.iter_mut().find(|r| r.id == repo_rule.id) {
                if repo_rule.version > existing.version {
                    existing.version = repo_rule.version;
                }
                if !repo_rule.owner.is_empty() {
                    existing.owner = repo_rule.owner.clone();
                }
                if !repo_rule.description.is_empty() {
                    existing.description = repo_rule.description.clone();
                }
                if !repo_rule.from_scope.is_empty() {
                    existing.from_scope = repo_rule.from_scope.clone();
                }
                if !repo_rule.severity.is_empty() {
                    existing.severity = repo_rule.severity.clone();
                }
                existing.mode = repo_rule.mode;
                for dep in &repo_rule.forbidden_dependencies {
                    if !existing.forbidden_dependencies.contains(dep) {
                        existing.forbidden_dependencies.push(dep.clone());
                    }
                }
                for req in &repo_rule.required_annotations_or_calls {
                    if !existing.required_annotations_or_calls.contains(req) {
                        existing.required_annotations_or_calls.push(req.clone());
                    }
                }
                for rel in &repo_rule.forbid_relations {
                    if !existing.forbid_relations.contains(rel) {
                        existing.forbid_relations.push(rel.clone());
                    }
                }
                for cap in &repo_rule.requires_capabilities {
                    if !existing.requires_capabilities.contains(cap) {
                        existing.requires_capabilities.push(cap.clone());
                    }
                }
            } else {
                combined.push(repo_rule.clone());
            }
        }

        combined
    }

    /// Parses a YAML-style architectural contract specification (or JSON fallback) into a `ContractHierarchy`.
    ///
    /// Supported YAML keys:
    /// - Top-level sections: `organization_rules:`, `repository_rules:`, `rules:`, `exceptions:` / `module_exceptions:`
    /// - Rule keys: `id:`, `version:`, `owner:`, `mode:`, `description:`, `from:` / `from_scope:`,
    ///   `forbid:` / `forbidden_dependencies:`, `require:` / `required_annotations_or_calls:`,
    ///   `forbid_relations:`, `requires_capabilities:`, `severity:`
    /// - Exception keys: `rule_id:`, `scope:` / `scope_path:`, `reason:`, `approved_by:`, `expires_at:`
    pub fn parse_contract_yaml(yaml_text: &str) -> Self {
        let trimmed = yaml_text.trim();
        if trimmed.starts_with('{') {
            if let Ok(parsed) = serde_json::from_str::<ContractHierarchy>(trimmed) {
                return parsed;
            }
        }

        let mut hierarchy = ContractHierarchy::default();

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Section {
            OrganizationRules,
            RepositoryRules,
            Exceptions,
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ListField {
            None,
            Forbid,
            Require,
            ForbidRelations,
            RequiresCapabilities,
        }

        let mut section = Section::OrganizationRules;
        let mut list_field = ListField::None;
        let mut current_rule: Option<ArchContractRule> = None;
        let mut current_rule_section = Section::OrganizationRules;
        let mut current_exception: Option<ArchContractException> = None;

        let flush_rule = |rule_opt: &mut Option<ArchContractRule>,
                          target_sec: Section,
                          hier: &mut ContractHierarchy| {
            if let Some(mut r) = rule_opt.take() {
                if !r.id.is_empty() {
                    if r.severity.is_empty() {
                        r.severity = "HIGH".to_string();
                    }
                    if r.from_scope.is_empty() {
                        r.from_scope = "**".to_string();
                    }
                    if r.version == 0 {
                        r.version = 1;
                    }
                    if r.owner.is_empty() {
                        r.owner = default_rule_owner();
                    }
                    match target_sec {
                        Section::RepositoryRules => hier.repository_rules.push(r),
                        _ => hier.organization_rules.push(r),
                    }
                }
            }
        };

        let flush_exception = |exc_opt: &mut Option<ArchContractException>,
                               hier: &mut ContractHierarchy| {
            if let Some(e) = exc_opt.take() {
                if !e.rule_id.is_empty() {
                    hier.module_exceptions.push(e);
                }
            }
        };

        for raw_line in yaml_text.lines() {
            let line_no_comment = match raw_line.find('#') {
                Some(idx) => &raw_line[..idx],
                None => raw_line,
            };
            let line = line_no_comment.trim();
            if line.is_empty() || line == "---" {
                continue;
            }

            // Top-level section headers
            if line == "organization_rules:" || line == "rules:" || line == "contracts:" {
                flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                flush_exception(&mut current_exception, &mut hierarchy);
                section = Section::OrganizationRules;
                list_field = ListField::None;
                continue;
            }
            if line == "repository_rules:" {
                flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                flush_exception(&mut current_exception, &mut hierarchy);
                section = Section::RepositoryRules;
                list_field = ListField::None;
                continue;
            }
            if line == "exceptions:" || line == "module_exceptions:" {
                flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                flush_exception(&mut current_exception, &mut hierarchy);
                section = Section::Exceptions;
                list_field = ListField::None;
                continue;
            }

            // Check if this is a list item (`- ...`)
            if let Some(rest) = line.strip_prefix('-') {
                let item = rest.trim();
                if item.starts_with("id:")
                    || item.starts_with("rule_id:")
                    || (!item.starts_with('"')
                        && !item.starts_with('\'')
                        && item.contains(':')
                        && !item.contains("::")
                        && !item.contains("->"))
                {
                    let (k, v) = split_kv(item);
                    if k == "id" {
                        flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                        flush_exception(&mut current_exception, &mut hierarchy);
                        if section == Section::Exceptions {
                            section = Section::OrganizationRules;
                        }
                        current_rule_section = section;
                        list_field = ListField::None;
                        current_rule = Some(ArchContractRule {
                            id: clean_scalar(v),
                            version: 1,
                            owner: default_rule_owner(),
                            description: String::new(),
                            from_scope: String::new(),
                            forbidden_dependencies: Vec::new(),
                            required_annotations_or_calls: Vec::new(),
                            forbid_relations: Vec::new(),
                            requires_capabilities: Vec::new(),
                            severity: "HIGH".to_string(),
                            mode: EnforcementMode::Enforce,
                        });
                        continue;
                    } else if k == "rule_id" {
                        flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                        flush_exception(&mut current_exception, &mut hierarchy);
                        section = Section::Exceptions;
                        list_field = ListField::None;
                        current_exception = Some(ArchContractException {
                            rule_id: clean_scalar(v),
                            scope_path: String::new(),
                            reason: String::new(),
                            approved_by: String::new(),
                            expires_at: String::new(),
                        });
                        continue;
                    }
                } else {
                    let val = clean_scalar(item);
                    if !val.is_empty() {
                        if let Some(ref mut r) = current_rule {
                            match list_field {
                                ListField::Forbid => r.forbidden_dependencies.push(val),
                                ListField::Require => r.required_annotations_or_calls.push(val),
                                ListField::ForbidRelations => r.forbid_relations.push(val),
                                ListField::RequiresCapabilities => {
                                    r.requires_capabilities.push(val)
                                }
                                ListField::None => {}
                            }
                        }
                    }
                    continue;
                }
            }

            // Standard `key: value` line
            if line.contains(':') {
                let (key, val) = split_kv(line);
                match key {
                    "id" => {
                        flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                        flush_exception(&mut current_exception, &mut hierarchy);
                        if section == Section::Exceptions {
                            section = Section::OrganizationRules;
                        }
                        current_rule_section = section;
                        list_field = ListField::None;
                        current_rule = Some(ArchContractRule {
                            id: clean_scalar(val),
                            version: 1,
                            owner: default_rule_owner(),
                            description: String::new(),
                            from_scope: String::new(),
                            forbidden_dependencies: Vec::new(),
                            required_annotations_or_calls: Vec::new(),
                            forbid_relations: Vec::new(),
                            requires_capabilities: Vec::new(),
                            severity: "HIGH".to_string(),
                            mode: EnforcementMode::Enforce,
                        });
                    }
                    "rule_id" => {
                        flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
                        flush_exception(&mut current_exception, &mut hierarchy);
                        section = Section::Exceptions;
                        list_field = ListField::None;
                        current_exception = Some(ArchContractException {
                            rule_id: clean_scalar(val),
                            scope_path: String::new(),
                            reason: String::new(),
                            approved_by: String::new(),
                            expires_at: String::new(),
                        });
                    }
                    "version" => {
                        list_field = ListField::None;
                        if let Some(ref mut r) = current_rule {
                            if let Ok(v) = clean_scalar(val).parse::<u32>() {
                                r.version = v;
                            }
                        }
                    }
                    "owner" => {
                        list_field = ListField::None;
                        if let Some(ref mut r) = current_rule {
                            r.owner = clean_scalar(val);
                        }
                    }
                    "mode" => {
                        list_field = ListField::None;
                        if let Some(ref mut r) = current_rule {
                            r.mode = EnforcementMode::from_str_mode(&clean_scalar(val));
                        }
                    }
                    "description" => {
                        list_field = ListField::None;
                        if let Some(ref mut r) = current_rule {
                            r.description = clean_scalar(val);
                        }
                    }
                    "from" | "from_scope" => {
                        list_field = ListField::None;
                        if let Some(ref mut r) = current_rule {
                            r.from_scope = clean_scalar(val);
                        }
                    }
                    "severity" => {
                        list_field = ListField::None;
                        if let Some(ref mut r) = current_rule {
                            r.severity = clean_scalar(val);
                        }
                    }
                    "forbid" | "forbidden_dependencies" => {
                        list_field = ListField::Forbid;
                        let inline = parse_inline_list(val);
                        if let Some(ref mut r) = current_rule {
                            r.forbidden_dependencies.extend(inline);
                        }
                    }
                    "require" | "required" | "required_annotations_or_calls" => {
                        list_field = ListField::Require;
                        let inline = parse_inline_list(val);
                        if let Some(ref mut r) = current_rule {
                            r.required_annotations_or_calls.extend(inline);
                        }
                    }
                    "forbid_relations" => {
                        list_field = ListField::ForbidRelations;
                        let inline = parse_inline_list(val);
                        if let Some(ref mut r) = current_rule {
                            r.forbid_relations.extend(inline);
                        }
                    }
                    "requires_capabilities" => {
                        list_field = ListField::RequiresCapabilities;
                        let inline = parse_inline_list(val);
                        if let Some(ref mut r) = current_rule {
                            r.requires_capabilities.extend(inline);
                        }
                    }
                    "scope" | "scope_path" => {
                        list_field = ListField::None;
                        if let Some(ref mut e) = current_exception {
                            e.scope_path = clean_scalar(val);
                        } else if let Some(ref mut r) = current_rule {
                            r.from_scope = clean_scalar(val);
                        }
                    }
                    "reason" => {
                        list_field = ListField::None;
                        if let Some(ref mut e) = current_exception {
                            e.reason = clean_scalar(val);
                        }
                    }
                    "approved_by" => {
                        list_field = ListField::None;
                        if let Some(ref mut e) = current_exception {
                            e.approved_by = clean_scalar(val);
                        }
                    }
                    "expires_at" => {
                        list_field = ListField::None;
                        if let Some(ref mut e) = current_exception {
                            e.expires_at = clean_scalar(val);
                        }
                    }
                    _ => {}
                }
            }
        }

        flush_rule(&mut current_rule, current_rule_section, &mut hierarchy);
        flush_exception(&mut current_exception, &mut hierarchy);

        hierarchy
    }

    /// Evaluates a single file against all effective architectural rules and module exceptions.
    /// Respects `EnforcementMode` (`ObserveOnly` vs `Warning` vs `Enforce`) and checks whether
    /// an exception matched the rule+file but was expired on `current_date_ymd`.
    pub fn evaluate_file(
        &self,
        file_path: &str,
        content: &str,
        current_date_ymd: &str,
    ) -> Vec<ContractViolation> {
        let mut violations = Vec::new();
        let rules = self.effective_rules();

        for rule in &rules {
            if !scope_matches(&rule.from_scope, file_path) {
                continue;
            }

            let (exempted, expired_exception_info) =
                self.check_exception_status(&rule.id, file_path, current_date_ymd);

            if exempted {
                continue;
            }

            let expired_encountered = expired_exception_info.is_some();
            let effective_severity = match rule.mode {
                EnforcementMode::ObserveOnly => "OBSERVE_ONLY".to_string(),
                EnforcementMode::Warning => "WARNING".to_string(),
                EnforcementMode::Enforce => rule.severity.clone(),
            };

            // Check forbidden dependencies
            for forbidden in &rule.forbidden_dependencies {
                if let Some((line_no, matched_line)) =
                    find_dependency_in_content(content, forbidden)
                {
                    let mut msg = format!(
                        "[mode={}] Architectural contract '{}' (v{}, owner: {}) violated in '{}': forbidden dependency '{}' detected (`{}`). {}",
                        rule.mode.as_str(),
                        rule.id,
                        rule.version,
                        rule.owner,
                        file_path,
                        forbidden,
                        matched_line.trim(),
                        rule.description
                    );
                    if let Some(ref exp_msg) = expired_exception_info {
                        msg.push_str(&format!(" [EXPIRED EXCEPTION: {}]", exp_msg));
                    }

                    violations.push(ContractViolation {
                        rule_id: rule.id.clone(),
                        severity: effective_severity.clone(),
                        file_path: file_path.to_string(),
                        line: line_no,
                        violated_pattern: forbidden.clone(),
                        message: msg,
                        expired_exception_encountered: expired_encountered,
                        expired_exception_info: expired_exception_info.clone(),
                        source_adr: None,
                    });
                }
            }

            // Check required annotations or calls
            for required in &rule.required_annotations_or_calls {
                if !content.contains(required.as_str()) {
                    let mut msg = format!(
                        "[mode={}] Architectural contract '{}' (v{}, owner: {}) violated in '{}': missing required annotation or call '{}'. {}",
                        rule.mode.as_str(),
                        rule.id,
                        rule.version,
                        rule.owner,
                        file_path,
                        required,
                        rule.description
                    );
                    if let Some(ref exp_msg) = expired_exception_info {
                        msg.push_str(&format!(" [EXPIRED EXCEPTION: {}]", exp_msg));
                    }

                    violations.push(ContractViolation {
                        rule_id: rule.id.clone(),
                        severity: effective_severity.clone(),
                        file_path: file_path.to_string(),
                        line: 1,
                        violated_pattern: required.clone(),
                        message: msg,
                        expired_exception_encountered: expired_encountered,
                        expired_exception_info: expired_exception_info.clone(),
                        source_adr: None,
                    });
                }
            }
        }

        violations
    }

    /// Evaluates architectural rules directly against typed IR / Semantic Code Graph facts
    /// (e.g. `relations = &[("CALLS", "database.query")]`, `capabilities = &["idempotency.check"]`)
    /// rather than raw regex text scanning (Pages 9 & 19).
    #[allow(dead_code)]
    pub fn evaluate_against_graph_facts(
        &self,
        file_path: &str,
        caller_symbol: &str,
        relations: &[(String, String)],
        capabilities: &[String],
        current_date_ymd: &str,
    ) -> Vec<ContractViolation> {
        let mut violations = Vec::new();
        let rules = self.effective_rules();

        for rule in &rules {
            if !scope_matches(&rule.from_scope, file_path)
                && !scope_matches(&rule.from_scope, caller_symbol)
            {
                continue;
            }

            let (exempted, expired_exception_info) =
                self.check_exception_status(&rule.id, file_path, current_date_ymd);
            if exempted {
                continue;
            }

            let expired_encountered = expired_exception_info.is_some();
            let effective_severity = match rule.mode {
                EnforcementMode::ObserveOnly => "OBSERVE_ONLY".to_string(),
                EnforcementMode::Warning => "WARNING".to_string(),
                EnforcementMode::Enforce => rule.severity.clone(),
            };

            // 1. Evaluate typed graph relations against `rule.forbid_relations`
            for forbidden_rel in &rule.forbid_relations {
                for (rel_kind, rel_target) in relations {
                    if graph_relation_matches(forbidden_rel, rel_kind, rel_target) {
                        let canonical_rel = format!("{} -> {}", rel_kind.trim(), rel_target.trim());
                        let mut msg = format!(
                            "[mode={}] Architectural graph contract '{}' (v{}, owner: {}) violated by symbol '{}' in '{}': forbidden relation '{}' matched `{}`. {}",
                            rule.mode.as_str(),
                            rule.id,
                            rule.version,
                            rule.owner,
                            caller_symbol,
                            file_path,
                            forbidden_rel,
                            canonical_rel,
                            rule.description
                        );
                        if let Some(ref exp_msg) = expired_exception_info {
                            msg.push_str(&format!(" [EXPIRED EXCEPTION: {}]", exp_msg));
                        }

                        violations.push(ContractViolation {
                            rule_id: rule.id.clone(),
                            severity: effective_severity.clone(),
                            file_path: file_path.to_string(),
                            line: 1,
                            violated_pattern: forbidden_rel.clone(),
                            message: msg,
                            expired_exception_encountered: expired_encountered,
                            expired_exception_info: expired_exception_info.clone(),
                            source_adr: None,
                        });
                    }
                }
            }

            // 2. Evaluate required capabilities against `rule.requires_capabilities`
            for req_cap in &rule.requires_capabilities {
                let has_capability = capabilities.iter().any(|cap| {
                    cap.trim().eq_ignore_ascii_case(req_cap.trim())
                        || cap.contains(req_cap.as_str())
                });
                if !has_capability {
                    let mut msg = format!(
                        "[mode={}] Architectural graph contract '{}' (v{}, owner: {}) violated by symbol '{}' in '{}': missing required semantic capability '{}'. {}",
                        rule.mode.as_str(),
                        rule.id,
                        rule.version,
                        rule.owner,
                        caller_symbol,
                        file_path,
                        req_cap,
                        rule.description
                    );
                    if let Some(ref exp_msg) = expired_exception_info {
                        msg.push_str(&format!(" [EXPIRED EXCEPTION: {}]", exp_msg));
                    }

                    violations.push(ContractViolation {
                        rule_id: rule.id.clone(),
                        severity: effective_severity.clone(),
                        file_path: file_path.to_string(),
                        line: 1,
                        violated_pattern: req_cap.clone(),
                        message: msg,
                        expired_exception_encountered: expired_encountered,
                        expired_exception_info: expired_exception_info.clone(),
                        source_adr: None,
                    });
                }
            }
        }

        violations
    }

    fn check_exception_status(
        &self,
        rule_id: &str,
        file_path: &str,
        current_date_ymd: &str,
    ) -> (bool, Option<String>) {
        let mut exempted = false;
        let mut expired_exception_info = None;

        for exc in &self.module_exceptions {
            if exc.rule_id == rule_id && scope_matches(&exc.scope_path, file_path) {
                if exc.is_active(current_date_ymd) {
                    exempted = true;
                    break;
                } else {
                    expired_exception_info = Some(format!(
                        "Exception for rule '{}' on '{}' (approved by '{}': {}) expired on {}",
                        exc.rule_id, exc.scope_path, exc.approved_by, exc.reason, exc.expires_at
                    ));
                }
            }
        }

        (exempted, expired_exception_info)
    }
}

fn graph_relation_matches(forbidden_spec: &str, rel_kind: &str, rel_target: &str) -> bool {
    let spec = forbidden_spec.trim();
    let kind = rel_kind.trim();
    let target = rel_target.trim();

    if let Some((expected_kind, expected_target)) = spec.split_once("->") {
        let ek = expected_kind.trim();
        let et = expected_target.trim();
        let kind_ok = ek == "*" || ek.eq_ignore_ascii_case(kind);
        let target_ok = et == "*"
            || target.eq_ignore_ascii_case(et)
            || target.contains(et)
            || scope_matches(et, target);
        kind_ok && target_ok
    } else {
        target.eq_ignore_ascii_case(spec) || target.contains(spec) || scope_matches(spec, target)
    }
}

fn split_kv(line: &str) -> (&str, &str) {
    match line.find(':') {
        Some(idx) => (line[..idx].trim(), line[idx + 1..].trim()),
        None => (line.trim(), ""),
    }
}

fn clean_scalar(val: &str) -> String {
    let t = val.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_inline_list(val: &str) -> Vec<String> {
    let t = val.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        inner
            .split(',')
            .map(clean_scalar)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        vec![clean_scalar(t)]
    }
}

/// Evaluates whether a glob-like scope pattern (e.g. `"src/controllers/**"`, `"**/*Controller*"`)
/// matches a given `file_path`.
pub fn scope_matches(pattern: &str, file_path: &str) -> bool {
    let pat = pattern.trim().trim_start_matches("./");
    let path = file_path.trim().trim_start_matches("./");

    if pat.is_empty() || pat == "*" || pat == "**" || pat == "**/*" {
        return true;
    }

    // Build regex from glob pattern
    let mut regex_str = String::from("^");
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' {
            if i + 1 < chars.len() && chars[i + 1] == '*' {
                if i + 2 < chars.len() && chars[i + 2] == '/' {
                    regex_str.push_str("(?:.*/)?");
                    i += 3;
                    continue;
                } else {
                    regex_str.push_str(".*");
                    i += 2;
                    continue;
                }
            } else {
                regex_str.push_str("[^/]*");
                i += 1;
                continue;
            }
        } else if chars[i] == '?' {
            regex_str.push('.');
        } else {
            let c = chars[i];
            if ".+()|[]{}^$\\".contains(c) {
                regex_str.push('\\');
            }
            regex_str.push(c);
        }
        i += 1;
    }
    regex_str.push('$');

    if let Ok(re) = Regex::new(&regex_str) {
        if re.is_match(path) {
            return true;
        }
    }

    // Also allow prefix matching when pattern ends with `/**` and file_path has leading directories
    if let Some(prefix) = pat.strip_suffix("/**") {
        if path.starts_with(prefix) || path.contains(&format!("/{}/", prefix.trim_matches('/'))) {
            return true;
        }
    }

    false
}

/// Searches `content` line-by-line for a forbidden dependency or module pattern.
/// Handles both symbol patterns (e.g. `"sqlx::"`, `"PostgresConnection"`) and path patterns
/// (e.g. `"src/infrastructure/**"` matching `crate::infrastructure`, `super::infrastructure`, or `src/infrastructure`).
fn find_dependency_in_content<'a>(
    content: &'a str,
    forbidden_pattern: &str,
) -> Option<(usize, &'a str)> {
    let pat = forbidden_pattern.trim();
    if pat.is_empty() {
        return None;
    }

    let mut tokens: Vec<String> = Vec::new();
    let stripped = pat
        .trim_end_matches("/**")
        .trim_end_matches("/*")
        .trim_end_matches('*');

    if !stripped.is_empty() {
        tokens.push(stripped.to_string());
        if let Some(module_rel) = stripped.strip_prefix("src/") {
            if !module_rel.is_empty() {
                let rust_mod = module_rel.replace('/', "::");
                tokens.push(format!("{}::", rust_mod));
                tokens.push(format!("::{}", rust_mod));
                tokens.push(format!("mod {};", rust_mod));
            }
        }
    } else {
        tokens.push(pat.to_string());
    }

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        for tok in &tokens {
            if !tok.is_empty() && trimmed.contains(tok.as_str()) {
                return Some((idx + 1, line));
            }
        }
    }

    None
}

fn extract_directives_from_fact_rule(rule_text: &str) -> (Vec<String>, Vec<String>) {
    let mut forbidden = Vec::new();
    let mut required = Vec::new();

    if let Ok(re_forbid) =
        Regex::new(r"(?i)\bforbid\s+([A-Za-z0-9_:/.]+)(?:\s+or\s+([A-Za-z0-9_:/.]+))?")
    {
        for cap in re_forbid.captures_iter(rule_text) {
            if let Some(m1) = cap.get(1) {
                forbidden.push(m1.as_str().trim_end_matches('.').to_string());
            }
            if let Some(m2) = cap.get(2) {
                forbidden.push(m2.as_str().trim_end_matches('.').to_string());
            }
        }
    }

    if let Ok(re_req) =
        Regex::new(r"(?i)\b(?:must\s+pass|require|must\s+include)\s+([A-Za-z0-9_]+)")
    {
        for cap in re_req.captures_iter(rule_text) {
            if let Some(m1) = cap.get(1) {
                let token = m1.as_str().trim_end_matches('.').to_string();
                if !token.eq_ignore_ascii_case("and") {
                    required.push(token);
                }
            }
        }
    }

    (forbidden, required)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_yaml_contract_parsing() {
        let yaml = r#"
organization_rules:
  - id: controller-no-database
    version: 2
    owner: "core-architecture"
    mode: enforce
    description: "Controllers must not talk directly to the database"
    from: "src/controllers/**"
    forbid:
      - "src/infrastructure/**"
      - "sqlx::"
      - "PostgresConnection"
    forbid_relations:
      - "CALLS -> database.query"
    severity: CRITICAL

repository_rules:
  - id: payment-idempotency-required
    version: 1
    owner: "payments-guild"
    mode: observe-only
    description: "Payment endpoints must verify idempotency key"
    from: "src/payments/**"
    forbid: ["raw_charge_without_key"]
    require:
      - "idempotency_key"
    requires_capabilities:
      - "idempotency.check"
    severity: HIGH

exceptions:
  - rule_id: controller-no-database
    scope_path: "src/controllers/legacy_admin.rs"
    reason: "Legacy admin controller scheduled for Q4 migration"
    approved_by: "staff-arch@altanix.io"
    expires_at: "2026-12-31"
"#;

        let hierarchy = ContractHierarchy::parse_contract_yaml(yaml);
        assert_eq!(hierarchy.organization_rules.len(), 1);
        assert_eq!(hierarchy.repository_rules.len(), 1);
        assert_eq!(hierarchy.module_exceptions.len(), 1);

        let org_rule = &hierarchy.organization_rules[0];
        assert_eq!(org_rule.id, "controller-no-database");
        assert_eq!(org_rule.version, 2);
        assert_eq!(org_rule.owner, "core-architecture");
        assert_eq!(org_rule.mode, EnforcementMode::Enforce);
        assert_eq!(org_rule.from_scope, "src/controllers/**");
        assert_eq!(org_rule.forbidden_dependencies.len(), 3);
        assert_eq!(
            org_rule.forbid_relations,
            vec!["CALLS -> database.query".to_string()]
        );
        assert_eq!(org_rule.severity, "CRITICAL");

        let repo_rule = &hierarchy.repository_rules[0];
        assert_eq!(repo_rule.id, "payment-idempotency-required");
        assert_eq!(repo_rule.mode, EnforcementMode::ObserveOnly);
        assert_eq!(
            repo_rule.required_annotations_or_calls,
            vec!["idempotency_key".to_string()]
        );
        assert_eq!(
            repo_rule.requires_capabilities,
            vec!["idempotency.check".to_string()]
        );

        let exc = &hierarchy.module_exceptions[0];
        assert_eq!(exc.rule_id, "controller-no-database");
        assert!(exc.is_active("2026-11-19"));
        assert!(!exc.is_active("2027-01-01"));
    }

    #[test]
    fn test_hierarchical_inheritance_and_violation_detection() {
        let mut hierarchy = ContractHierarchy::default_enterprise_contracts();

        // Add a repo-specific rule extending domain restrictions
        hierarchy.add_repository_rule(ArchContractRule {
            id: "domain-pure-no-infra".to_string(),
            version: 2,
            owner: "domain-architecture".to_string(),
            description: "Domain must also not use RedisClient directly".to_string(),
            from_scope: "src/domain/**".to_string(),
            forbidden_dependencies: vec!["RedisClient".to_string()],
            required_annotations_or_calls: vec![],
            forbid_relations: vec![],
            requires_capabilities: vec![],
            severity: "CRITICAL".to_string(),
            mode: EnforcementMode::Enforce,
        });

        // 1. Controller -> DB violation
        let controller_code = r#"
use sqlx::PgPool;
use crate::infrastructure::db::PostgresConnection;

pub async fn create_user(conn: &PostgresConnection) {
    let _ = sqlx::query("INSERT INTO users VALUES (1)");
}
"#;
        let controller_violations = hierarchy.evaluate_file(
            "src/controllers/user_controller.rs",
            controller_code,
            "2026-11-19",
        );
        assert!(
            controller_violations
                .iter()
                .any(|v| v.rule_id == "controller-no-database" && v.violated_pattern == "sqlx::"),
            "Expected controller-no-database violation for sqlx::"
        );
        assert!(
            controller_violations.iter().any(|v| {
                v.rule_id == "controller-no-database" && v.violated_pattern == "PostgresConnection"
            }),
            "Expected controller-no-database violation for PostgresConnection"
        );

        // 2. Domain -> Infra violation (including inherited RedisClient from repo rule)
        let domain_code = r#"
use crate::infrastructure::cache::RedisClient;

pub struct OrderAggregate {
    cache: RedisClient,
}
"#;
        let domain_violations =
            hierarchy.evaluate_file("src/domain/order.rs", domain_code, "2026-11-19");
        assert!(
            domain_violations
                .iter()
                .any(|v| v.rule_id == "domain-pure-no-infra"
                    && v.violated_pattern == "src/infrastructure/**"),
            "Expected domain-pure-no-infra violation on infrastructure module import"
        );
        assert!(
            domain_violations
                .iter()
                .any(|v| v.rule_id == "domain-pure-no-infra"
                    && v.violated_pattern == "RedisClient"),
            "Expected inherited repository rule violation for RedisClient"
        );
    }

    #[test]
    fn test_active_vs_expired_exceptions() {
        let mut hierarchy = ContractHierarchy::default_enterprise_contracts();
        hierarchy.add_exception(ArchContractException {
            rule_id: "controller-no-database".to_string(),
            scope_path: "src/controllers/legacy_report.rs".to_string(),
            reason: "Temporary direct query during reporting migration".to_string(),
            approved_by: "cto@altanix.io".to_string(),
            expires_at: "2026-06-30".to_string(),
        });

        let code = "pub fn run() { let _ = sqlx::query(\"SELECT 1\"); }";

        // Before expiration: exception is active -> 0 violations
        let active_eval =
            hierarchy.evaluate_file("src/controllers/legacy_report.rs", code, "2026-05-01");
        assert!(
            active_eval.is_empty(),
            "Active exception should suppress the violation"
        );

        // After expiration: exception is expired -> violation reported with expired_exception_encountered = true
        let expired_eval =
            hierarchy.evaluate_file("src/controllers/legacy_report.rs", code, "2026-11-19");
        assert!(
            !expired_eval.is_empty(),
            "Expired exception must not suppress violation"
        );
        assert!(expired_eval[0].expired_exception_encountered);
        assert!(
            expired_eval[0]
                .expired_exception_info
                .as_deref()
                .unwrap_or("")
                .contains("expired on 2026-06-30")
        );
    }

    #[test]
    fn test_adr_fact_memory_enforcement() {
        let store = ArchFactStore::default_enterprise_facts();

        // Active facts for src/payments/charge.rs should include PAY-001 (ADR-014)
        let active_payment_facts =
            store.query_active_facts("billing-service", "src/payments/charge.rs");
        assert_eq!(active_payment_facts.len(), 1);
        assert_eq!(active_payment_facts[0].id, "PAY-001");
        assert_eq!(active_payment_facts[0].source_adr, "ADR-014");

        // Deprecated facts (LEGACY-001) must never be returned as active
        let active_domain_facts = store.query_active_facts("core-service", "src/domain/user.rs");
        assert!(active_domain_facts.iter().all(|f| f.id != "LEGACY-001"));
        assert!(active_domain_facts.iter().any(|f| f.id == "ARCH-002"));

        // Enforce PAY-001 on non-compliant payment code (missing idempotency_key)
        let bad_payment_code =
            "pub async fn charge_card(amount: u64) { raw_charge_without_key(amount); }";
        let violations = store.enforce_active_facts(
            "billing-service",
            "src/payments/charge.rs",
            bad_payment_code,
        );
        assert!(violations.iter().any(|v| v.rule_id == "PAY-001"
            && v.violated_pattern == "idempotency_key"
            && v.source_adr.as_deref() == Some("ADR-014")));

        // Compliant payment code passes with 0 violations
        let good_payment_code = "pub async fn charge_card(amount: u64, idempotency_key: &str) { execute(amount, idempotency_key); }";
        let clean_violations = store.enforce_active_facts(
            "billing-service",
            "src/payments/charge.rs",
            good_payment_code,
        );
        assert!(clean_violations.is_empty());
    }

    #[test]
    fn test_enforcement_mode_observe_only_vs_enforce_and_schema_validation() {
        let mut hierarchy = ContractHierarchy::default_enterprise_contracts();
        assert!(
            hierarchy.validate_rule_schema().is_ok(),
            "Default enterprise contracts must pass schema validation"
        );

        // Add an ObserveOnly rollout rule
        let observe_rule = ArchContractRule {
            id: "experimental-no-direct-env".to_string(),
            version: 1,
            owner: "platform-sec".to_string(),
            description:
                "Observe direct std::env::var usage in services before enforcing config injection"
                    .to_string(),
            from_scope: "src/services/**".to_string(),
            forbidden_dependencies: vec!["std::env::var".to_string()],
            required_annotations_or_calls: vec![],
            forbid_relations: vec![],
            requires_capabilities: vec![],
            severity: "HIGH".to_string(),
            mode: EnforcementMode::ObserveOnly,
        };
        assert!(!observe_rule.mode.is_blocking());
        assert!(observe_rule.validate_rule_schema().is_ok());
        hierarchy.add_repository_rule(observe_rule);

        let violations = hierarchy.evaluate_file(
            "src/services/auth_service.rs",
            "pub fn init() { let _ = std::env::var(\"SECRET\"); }",
            "2026-11-19",
        );
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].severity, "OBSERVE_ONLY");
        assert!(violations[0].message.contains("[mode=observe-only]"));

        // Invalid rule schema checks (unstable ID with spaces, version 0, missing expiry on exception)
        let invalid_rule = ArchContractRule {
            id: "bad rule id with spaces".to_string(),
            version: 0,
            owner: "".to_string(),
            description: "Invalid rule".to_string(),
            from_scope: "src/**".to_string(),
            forbidden_dependencies: vec!["foo".to_string()],
            required_annotations_or_calls: vec![],
            forbid_relations: vec![],
            requires_capabilities: vec![],
            severity: "HIGH".to_string(),
            mode: EnforcementMode::Enforce,
        };
        assert!(invalid_rule.validate_rule_schema().is_err());

        let mut bad_hierarchy = ContractHierarchy::default_enterprise_contracts();
        bad_hierarchy.add_exception(ArchContractException {
            rule_id: "controller-no-database".to_string(),
            scope_path: "src/controllers/**".to_string(),
            reason: "Permanent waiver without date".to_string(),
            approved_by: "lead".to_string(),
            expires_at: "never".to_string(),
        });
        assert!(bad_hierarchy.validate_rule_schema().is_err());
    }

    #[test]
    fn test_evaluate_against_graph_facts_and_finding_decision_history() {
        let hierarchy = ContractHierarchy::default_enterprise_contracts();

        // 1. Evaluate controller symbol with typed IR relation `CALLS -> database.query`
        let relations = vec![
            ("CALLS".to_string(), "database.query".to_string()),
            ("READS".to_string(), "http.request_headers".to_string()),
        ];
        let graph_violations = hierarchy.evaluate_against_graph_facts(
            "src/controllers/checkout_controller.rs",
            "CheckoutController::submit_order",
            &relations,
            &[],
            "2026-11-19",
        );
        assert!(
            graph_violations.iter().any(|v| {
                v.rule_id == "controller-no-database"
                    && v.violated_pattern == "CALLS -> database.query"
            }),
            "Expected graph-fact violation for CALLS -> database.query"
        );

        // 2. Evaluate payment symbol missing required capability `idempotency.check`
        let payment_violations = hierarchy.evaluate_against_graph_facts(
            "src/payments/processor.rs",
            "PaymentProcessor::capture",
            &[("CALLS".to_string(), "stripe.capture".to_string())],
            &["audit.log".to_string()],
            "2026-11-19",
        );
        assert!(
            payment_violations.iter().any(|v| {
                v.rule_id == "payment-idempotency-required"
                    && v.violated_pattern == "idempotency.check"
            }),
            "Expected missing capability violation for idempotency.check"
        );

        // When capability `idempotency.check` is present, no capability violation is emitted
        let compliant_payment = hierarchy.evaluate_against_graph_facts(
            "src/payments/processor.rs",
            "PaymentProcessor::capture",
            &[("CALLS".to_string(), "stripe.capture".to_string())],
            &["idempotency.check".to_string(), "audit.log".to_string()],
            "2026-11-19",
        );
        assert!(compliant_payment.is_empty());

        // 3. FindingDecisionHistory and Tenant Isolation in ArchFactStore
        let mut store = ArchFactStore::default_enterprise_facts();
        store.record_finding_decision(FindingDecisionHistory {
            finding_id: "FND-2026-0042".to_string(),
            rule_id: "controller-no-database".to_string(),
            decision: "Dismissed".to_string(),
            reason: "Read-only healthcheck ping endpoint verified in ADR-019".to_string(),
            commit_sha: "9f8e7d6c5b4a".to_string(),
            author: "principal-eng@altanix.io".to_string(),
        });
        assert!(store.is_finding_dismissed("FND-2026-0042"));
        assert!(!store.is_finding_dismissed("FND-2026-9999"));
        assert_eq!(store.decisions_for_rule("controller-no-database").len(), 1);

        // Tenant isolation check
        store.add_fact(ArchitecturalFact {
            id: "TENANT-A-001".to_string(),
            repository: "acme-corp/payments-api".to_string(),
            rule: "Forbid legacy_v1_token".to_string(),
            scope: "src/**".to_string(),
            source_adr: "ADR-101".to_string(),
            approved_by: "acme-sec".to_string(),
            status: "Active".to_string(),
        });
        assert!(
            store
                .verify_tenant_isolation("acme-corp/payments-api")
                .is_ok()
        );
        assert!(
            store
                .verify_tenant_isolation("other-tenant/checkout-api")
                .is_err(),
            "Cross-tenant fact leak must be rejected by verify_tenant_isolation"
        );

        // Verify schemas/rules.schema.json is valid JSON
        let schema_str = include_str!("../schemas/rules.schema.json");
        let parsed_schema: serde_json::Value =
            serde_json::from_str(schema_str).expect("schemas/rules.schema.json must be valid JSON");
        assert_eq!(
            parsed_schema["$id"],
            "https://altanix.io/schemas/rules.schema.json"
        );
    }
}
