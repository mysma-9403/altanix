use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

/// Tier of verification confidence backing a finding in a Proof-Carrying PR.
/// Separates certainty (`ProofConfidenceTier`) from potential impact (`severity`)
/// and verification lifecycle stage (`FindingStatus`).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ProofConfidenceTier {
    /// Deterministic AST/taint path or reproduced via differential test.
    Proven,
    /// Strong static path with full source-to-sink trace.
    HighProbability,
    /// Heuristic warning without full proof; can be filtered out in strict mode.
    #[default]
    Hypothesis,
}

impl ProofConfidenceTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProofConfidenceTier::Proven => "Proven",
            ProofConfidenceTier::HighProbability => "HighProbability",
            ProofConfidenceTier::Hypothesis => "Hypothesis",
        }
    }
}

impl std::fmt::Display for ProofConfidenceTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verification lifecycle stage of a finding (PDF Page 8 & 19).
/// Clearly separates `severity` (potential impact) from `confidence` (certainty)
/// and `status` (verification lifecycle stage).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FindingStatus {
    /// Initial observation or static heuristic candidate awaiting path confirmation.
    #[default]
    Candidate,
    /// Static AST / taint / semantic graph path from source to sink confirmed.
    PathConfirmed,
    /// Deterministically reproduced in an isolated verification runner or test.
    Reproduced,
    /// Fix applied and verified by passing regression tests with zero new regressions.
    RegressionTested,
    /// Explicitly dismissed by a reviewer or false-positive filter.
    Dismissed,
    /// Acknowledged risk with documented architectural exception or compensating control.
    AcceptedRisk,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingStatus::Candidate => "candidate",
            FindingStatus::PathConfirmed => "path_confirmed",
            FindingStatus::Reproduced => "reproduced",
            FindingStatus::RegressionTested => "regression_tested",
            FindingStatus::Dismissed => "dismissed",
            FindingStatus::AcceptedRisk => "accepted_risk",
        }
    }

    /// Numerical verification rank used during deduplication to retain the most verified state.
    pub fn verification_rank(&self) -> u8 {
        match self {
            FindingStatus::Dismissed => 0,
            FindingStatus::AcceptedRisk => 1,
            FindingStatus::Candidate => 2,
            FindingStatus::PathConfirmed => 3,
            FindingStatus::Reproduced => 4,
            FindingStatus::RegressionTested => 5,
        }
    }

    /// Checks whether a lifecycle transition from `self` to `next` is valid.
    pub fn can_transition_to(&self, next: FindingStatus) -> bool {
        match (self, next) {
            (a, b) if *a == b => true,
            (FindingStatus::Candidate, FindingStatus::PathConfirmed)
            | (FindingStatus::Candidate, FindingStatus::Reproduced)
            | (FindingStatus::Candidate, FindingStatus::Dismissed)
            | (FindingStatus::Candidate, FindingStatus::AcceptedRisk) => true,
            (FindingStatus::PathConfirmed, FindingStatus::Reproduced)
            | (FindingStatus::PathConfirmed, FindingStatus::RegressionTested)
            | (FindingStatus::PathConfirmed, FindingStatus::Dismissed)
            | (FindingStatus::PathConfirmed, FindingStatus::AcceptedRisk) => true,
            (FindingStatus::Reproduced, FindingStatus::RegressionTested)
            | (FindingStatus::Reproduced, FindingStatus::AcceptedRisk) => true,
            _ => false,
        }
    }
}

impl std::fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification of an evidence item in a proof chain (PDF Page 8 & 19).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EvidenceType {
    #[default]
    SourceLocation,
    CallPath,
    DataFlow,
    TypeFact,
    DependencyFact,
    TestResult,
    RuntimeTrace,
}

impl EvidenceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EvidenceType::SourceLocation => "source_location",
            EvidenceType::CallPath => "call_path",
            EvidenceType::DataFlow => "data_flow",
            EvidenceType::TypeFact => "type_fact",
            EvidenceType::DependencyFact => "dependency_fact",
            EvidenceType::TestResult => "test_result",
            EvidenceType::RuntimeTrace => "runtime_trace",
        }
    }

    pub fn from_step_kind(step_kind: &str) -> Self {
        let lower = step_kind.to_ascii_lowercase();
        if lower.contains("source") || lower.contains("transform") || lower.contains("sink") {
            EvidenceType::DataFlow
        } else if lower.contains("call") {
            EvidenceType::CallPath
        } else if lower.contains("lock") || lower.contains("suspension") || lower.contains("await")
        {
            EvidenceType::RuntimeTrace
        } else if lower.contains("type") {
            EvidenceType::TypeFact
        } else if lower.contains("dep") {
            EvidenceType::DependencyFact
        } else if lower.contains("test") {
            EvidenceType::TestResult
        } else {
            EvidenceType::SourceLocation
        }
    }
}

impl std::fmt::Display for EvidenceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single step / evidence item in an evidence chain (source -> transform -> lock/await -> sink).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProofStep {
    pub step_index: usize,
    pub step_kind: String,
    #[serde(default)]
    pub evidence_type: EvidenceType,
    #[serde(default = "default_step_provenance")]
    pub provenance: String,
    pub file: String,
    pub line: usize,
    pub code_snippet: String,
    pub explanation: String,
}

fn default_step_provenance() -> String {
    "tree_sitter_ast".to_string()
}

/// Alias matching the PDF architecture specification for `EvidenceItem`.
#[allow(dead_code)]
pub type EvidenceItem = ProofStep;

impl ProofStep {
    pub fn new(
        step_index: usize,
        step_kind: impl Into<String>,
        file: impl Into<String>,
        line: usize,
        code_snippet: impl Into<String>,
        explanation: impl Into<String>,
    ) -> Self {
        let kind_str = step_kind.into();
        let evidence_type = EvidenceType::from_step_kind(&kind_str);
        Self {
            step_index,
            step_kind: kind_str,
            evidence_type,
            provenance: default_step_provenance(),
            file: file.into(),
            line,
            code_snippet: code_snippet.into(),
            explanation: explanation.into(),
        }
    }

    pub fn with_provenance(
        mut self,
        evidence_type: EvidenceType,
        provenance: impl Into<String>,
    ) -> Self {
        self.evidence_type = evidence_type;
        self.provenance = provenance.into();
        self
    }
}

/// Record of an isolated verification or reproduction execution with automatic secret redaction (PDF Page 8).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VerificationRecord {
    pub status: FindingStatus,
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub redacted_logs: Option<String>,
    pub environment_hash: String,
    pub duration_ms: u64,
}

impl VerificationRecord {
    /// Automatically scrubs tokens, API keys, passwords, bearer credentials, and secrets from logs or commands.
    pub fn redact_secrets(raw: &str) -> String {
        let patterns = [
            // GitHub tokens (ghp_, gho_, ghs_, ghu_, github_pat_)
            (
                r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})\b",
                "[REDACTED_GITHUB_TOKEN]",
            ),
            // OpenAI / Anthropic / generic sk- API keys
            (r"\bsk-[A-Za-z0-9\-_]{16,}\b", "[REDACTED_API_KEY]"),
            // AWS Access Key IDs
            (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
            // Authorization: Bearer <token>
            (
                r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*",
                "${1}[REDACTED_BEARER_TOKEN]",
            ),
            // Key/Value assignments for password, secret, token, api_key
            (
                r#"(?i)\b(password|passwd|secret|api_key|apikey|access_token|auth_token|private_key|client_secret)\s*([=:])\s*['"]?([^\s'"&;]+)['"]?"#,
                "${1}${2}[REDACTED_SECRET]",
            ),
        ];

        let mut output = raw.to_string();
        for (pattern, replacement) in patterns {
            if let Ok(re) = Regex::new(pattern) {
                output = re.replace_all(&output, replacement).into_owned();
            }
        }
        output
    }

    pub fn new(
        status: FindingStatus,
        command: Option<String>,
        exit_code: Option<i32>,
        raw_logs: Option<String>,
        environment_hash: impl Into<String>,
        duration_ms: u64,
    ) -> Self {
        Self {
            status,
            command: command.map(|c| Self::redact_secrets(&c)),
            exit_code,
            redacted_logs: raw_logs.map(|l| Self::redact_secrets(&l)),
            environment_hash: environment_hash.into(),
            duration_ms,
        }
    }
}

/// 7-Dimensional Security Risk Analysis Model (PDF Page 12, Section 9).
/// Proves why a vulnerable dependency version alone is not automatically exploitable
/// without reachability, attacker input control, and exposure.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SecurityRiskAssessment {
    /// 1. Known Vulnerability (CVE/GHSA/CWE present).
    pub known_vulnerability: bool,
    /// 2. Reachability (vulnerable symbol or sink is actually reachable in the call graph).
    pub reachability: bool,
    /// 3. Input Control (untrusted external input reaches the vulnerable call path).
    pub input_control: bool,
    /// 4. Exposure (e.g., "internet_facing", "authenticated_api", "internal_service", "build_or_test_only").
    pub exposure: String,
    /// 5. Mitigations Present (WAF, parameterization, sandbox, or bounds check active on path).
    pub mitigations_present: bool,
    /// 6. Fix Available (patched version or verified code transformation exists).
    pub fix_available: bool,
    /// 7. Blast Radius Score (1..=10 impact across services, endpoints, and data stores).
    pub blast_radius_score: u8,
}

impl SecurityRiskAssessment {
    /// Evaluates whether the vulnerability is actively exploitable in the application's runtime context.
    pub fn is_exploitable_in_context(&self) -> bool {
        self.known_vulnerability
            && self.reachability
            && self.input_control
            && !self.mitigations_present
            && !self.exposure.eq_ignore_ascii_case("build_or_test_only")
    }

    /// Computes effective remediation priority from all 7 dimensions.
    pub fn effective_priority(&self) -> String {
        if !self.known_vulnerability {
            return "P4-Informational".to_string();
        }
        if !self.reachability || self.exposure.eq_ignore_ascii_case("build_or_test_only") {
            return "P3-Low-Unreachable".to_string();
        }
        if self.mitigations_present {
            return "P2-Medium-Mitigated".to_string();
        }
        let is_external = self.exposure.eq_ignore_ascii_case("internet_facing")
            || self.exposure.eq_ignore_ascii_case("public_api");
        if self.input_control && (is_external || self.blast_radius_score >= 8) {
            "P0-Critical-Exploitable".to_string()
        } else if self.input_control || self.blast_radius_score >= 5 {
            "P1-High-Reachable".to_string()
        } else {
            "P2-Medium-Reachable".to_string()
        }
    }
}

/// Cryptographically hashed, step-by-step evidence proof attached to a finding.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EvidenceProof {
    pub invariant_violated: String,
    pub trace_steps: Vec<ProofStep>,
    pub reproduction_test_code: Option<String>,
    pub counterexample_input: Option<String>,
    pub proof_hash: String,
}

impl EvidenceProof {
    /// Computes a deterministic SHA-256 digest over the ordered trace steps.
    pub fn compute_proof_hash(trace_steps: &[ProofStep]) -> String {
        let mut hasher = Sha256::new();
        for step in trace_steps {
            hasher.update(step.step_index.to_string().as_bytes());
            hasher.update(b":");
            hasher.update(step.step_kind.as_bytes());
            hasher.update(b":");
            hasher.update(step.file.as_bytes());
            hasher.update(b":");
            hasher.update(step.line.to_string().as_bytes());
            hasher.update(b":");
            hasher.update(step.code_snippet.trim().as_bytes());
            hasher.update(b":");
            hasher.update(step.explanation.trim().as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finalize())
    }

    pub fn new(
        invariant_violated: impl Into<String>,
        trace_steps: Vec<ProofStep>,
        reproduction_test_code: Option<String>,
        counterexample_input: Option<String>,
    ) -> Self {
        let proof_hash = Self::compute_proof_hash(&trace_steps);
        Self {
            invariant_violated: invariant_violated.into(),
            trace_steps,
            reproduction_test_code,
            counterexample_input,
            proof_hash,
        }
    }
}

/// An evidence-backed code review finding with confidence tier, lifecycle status,
/// trace proof, verification record, 7D security risk assessment, and verified fix status.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProofFinding {
    pub id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub confidence_tier: ProofConfidenceTier,
    pub confidence_score: f32,
    #[serde(default)]
    pub status: FindingStatus,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub title: String,
    pub message: String,
    pub evidence: EvidenceProof,
    pub suggested_fix: Option<String>,
    pub fix_verified: bool,
    #[serde(default = "default_analysis_context_id")]
    pub analysis_context_id: String,
    #[serde(default = "default_commit_sha")]
    pub commit_sha: String,
    #[serde(default)]
    pub affected_symbols: Vec<String>,
    #[serde(default)]
    pub verification_record: Option<VerificationRecord>,
    #[serde(default)]
    pub security_risk: Option<SecurityRiskAssessment>,
}

fn default_analysis_context_id() -> String {
    "ctx-default".to_string()
}

fn default_commit_sha() -> String {
    "HEAD".to_string()
}

impl ProofFinding {
    /// Computes a line-shift-resilient deduplication fingerprint across `rule_id`, `file`,
    /// `invariant_violated`, and normalized primary trace step code snippets.
    pub fn dedup_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.rule_id.trim().as_bytes());
        hasher.update(b"|");
        hasher.update(self.file.trim().as_bytes());
        hasher.update(b"|");
        hasher.update(self.evidence.invariant_violated.trim().as_bytes());
        hasher.update(b"|");

        if let Some(first) = self.evidence.trace_steps.first() {
            hasher.update(first.code_snippet.trim().as_bytes());
        }
        hasher.update(b"|");
        if let Some(last) = self.evidence.trace_steps.last() {
            hasher.update(last.code_snippet.trim().as_bytes());
        }

        hex::encode(hasher.finalize())
    }

    /// Verifies the structural and cryptographic integrity of the finding's evidence:
    /// - Valid file path and line numbers (`start_line > 0`, `end_line >= start_line`).
    /// - All trace steps have `line > 0`, non-empty `file`, and non-empty `code_snippet`.
    /// - `Proven` findings must have at least 2 trace steps OR non-empty reproduction test code,
    ///   plus a non-empty proof hash.
    /// - `HighProbability` findings must have at least 1 trace step with valid line and snippet.
    pub fn verify_evidence_integrity(&self) -> bool {
        if self.file.trim().is_empty() || self.start_line == 0 || self.end_line < self.start_line {
            return false;
        }

        if self.evidence.invariant_violated.trim().is_empty() {
            return false;
        }

        for step in &self.evidence.trace_steps {
            if step.line == 0 || step.file.trim().is_empty() || step.code_snippet.trim().is_empty()
            {
                return false;
            }
        }

        match self.confidence_tier {
            ProofConfidenceTier::Proven => {
                if self.evidence.proof_hash.trim().is_empty() {
                    return false;
                }
                let has_min_two_trace_steps = self.evidence.trace_steps.len() >= 2;
                let has_repro_test = self
                    .evidence
                    .reproduction_test_code
                    .as_ref()
                    .is_some_and(|code| !code.trim().is_empty());

                has_min_two_trace_steps || has_repro_test
            }
            ProofConfidenceTier::HighProbability => !self.evidence.trace_steps.is_empty(),
            ProofConfidenceTier::Hypothesis => true,
        }
    }
}

/// Deduplicates findings by `dedup_fingerprint()`, keeping the finding with the highest
/// verification lifecycle status (`FindingStatus::verification_rank`) and confidence score,
/// while merging `affected_symbols`.
pub fn deduplicate_findings(findings: Vec<ProofFinding>) -> Vec<ProofFinding> {
    let mut order: Vec<String> = Vec::new();
    let mut by_fp: HashMap<String, ProofFinding> = HashMap::new();

    for finding in findings {
        let fp = finding.dedup_fingerprint();
        if let Some(existing) = by_fp.get_mut(&fp) {
            let mut merged_symbols = existing.affected_symbols.clone();
            for sym in &finding.affected_symbols {
                if !merged_symbols.contains(sym) {
                    merged_symbols.push(sym.clone());
                }
            }
            let incoming_better = finding.status.verification_rank()
                > existing.status.verification_rank()
                || (finding.status.verification_rank() == existing.status.verification_rank()
                    && finding.confidence_score > existing.confidence_score);

            if incoming_better {
                let mut replacement = finding;
                replacement.affected_symbols = merged_symbols;
                *existing = replacement;
            } else {
                existing.affected_symbols = merged_symbols;
            }
        } else {
            order.push(fp.clone());
            by_fp.insert(fp, finding);
        }
    }

    order
        .into_iter()
        .filter_map(|fp| by_fp.remove(&fp))
        .collect()
}

fn map_sarif_level(severity: &str) -> &'static str {
    let lower = severity.to_ascii_lowercase();
    if lower.contains("crit") || lower.contains("err") || lower.contains("high") {
        "error"
    } else if lower.contains("warn") || lower.contains("med") {
        "warning"
    } else {
        "note"
    }
}

/// Exports a slice of `ProofFinding` items to an OASIS SARIF v2.1.0 compliant JSON payload,
/// including `codeFlows` / `threadFlows` mapped from each finding's `evidence.trace_steps`.
pub fn export_to_sarif_json(findings: &[ProofFinding]) -> Value {
    let mut seen_rules = BTreeSet::new();
    let mut rules_json = Vec::new();

    for finding in findings {
        if seen_rules.insert(finding.rule_id.clone()) {
            rules_json.push(json!({
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {
                    "text": finding.title
                },
                "fullDescription": {
                    "text": finding.message
                },
                "defaultConfiguration": {
                    "level": map_sarif_level(&finding.severity)
                },
                "properties": {
                    "category": finding.category,
                    "invariantViolated": finding.evidence.invariant_violated
                }
            }));
        }
    }

    let results_json: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let thread_flow_locations: Vec<Value> = finding
                .evidence
                .trace_steps
                .iter()
                .map(|step| {
                    json!({
                        "step": step.step_index,
                        "kinds": [step.step_kind],
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": step.file
                                },
                                "region": {
                                    "startLine": step.line,
                                    "snippet": {
                                        "text": step.code_snippet
                                    }
                                }
                            },
                            "message": {
                                "text": format!("[{}] {}", step.step_kind, step.explanation)
                            }
                        },
                        "properties": {
                            "evidenceType": step.evidence_type.as_str(),
                            "provenance": step.provenance
                        }
                    })
                })
                .collect();

            let code_flows = if thread_flow_locations.is_empty() {
                Vec::new()
            } else {
                vec![json!({
                    "message": {
                        "text": format!("Evidence trace for invariant {}", finding.evidence.invariant_violated)
                    },
                    "threadFlows": [
                        {
                            "locations": thread_flow_locations
                        }
                    ]
                })]
            };

            let fixes = match &finding.suggested_fix {
                Some(fix_code) if !fix_code.trim().is_empty() => vec![json!({
                    "description": {
                        "text": if finding.fix_verified {
                            "Closed-loop verified autonomous fix"
                        } else {
                            "Suggested candidate fix"
                        }
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": finding.file
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": finding.start_line,
                                        "endLine": finding.end_line
                                    },
                                    "insertedContent": {
                                        "text": fix_code
                                    }
                                }
                            ]
                        }
                    ]
                })],
                _ => Vec::new(),
            };

            let effective_priority = finding
                .security_risk
                .as_ref()
                .map(|r| r.effective_priority());

            json!({
                "ruleId": finding.rule_id,
                "level": map_sarif_level(&finding.severity),
                "message": {
                    "text": finding.message
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.file
                            },
                            "region": {
                                "startLine": finding.start_line,
                                "endLine": finding.end_line
                            }
                        }
                    }
                ],
                "codeFlows": code_flows,
                "fixes": fixes,
                "properties": {
                    "findingId": finding.id,
                    "category": finding.category,
                    "status": finding.status.as_str(),
                    "confidenceTier": finding.confidence_tier.as_str(),
                    "confidenceScore": finding.confidence_score,
                    "analysisContextId": finding.analysis_context_id,
                    "commitSha": finding.commit_sha,
                    "affectedSymbols": finding.affected_symbols,
                    "dedupFingerprint": finding.dedup_fingerprint(),
                    "invariantViolated": finding.evidence.invariant_violated,
                    "proofHash": finding.evidence.proof_hash,
                    "fixVerified": finding.fix_verified,
                    "evidenceIntegrityVerified": finding.verify_evidence_integrity(),
                    "reproductionTestCode": finding.evidence.reproduction_test_code,
                    "counterexampleInput": finding.evidence.counterexample_input,
                    "effectiveSecurityPriority": effective_priority
                }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Altanix Verified Changes Engine",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/mysma-9403/altanix",
                        "rules": rules_json
                    }
                },
                "results": results_json
            }
        ]
    })
}

/// Formats the structured 8-Point Proof-Carrying PR Markdown report from a set of findings.
pub fn format_verified_changes_pr_report(findings: &[ProofFinding]) -> String {
    format_verified_changes_pr_report_with_context(findings, None, None, None)
}

/// Formats the structured 8-Point Proof-Carrying PR Markdown report with optional custom section context.
pub fn format_verified_changes_pr_report_with_context(
    findings: &[ProofFinding],
    arch_overview: Option<&str>,
    blast_radius_notes: Option<&str>,
    test_coverage_notes: Option<&str>,
) -> String {
    let mut affected_files = BTreeSet::new();
    let mut invariants = BTreeSet::new();
    for f in findings {
        affected_files.insert(f.file.as_str());
        invariants.insert(f.evidence.invariant_violated.as_str());
        for step in &f.evidence.trace_steps {
            affected_files.insert(step.file.as_str());
        }
    }

    let proven_count = findings
        .iter()
        .filter(|f| f.confidence_tier == ProofConfidenceTier::Proven)
        .count();
    let high_prob_count = findings
        .iter()
        .filter(|f| f.confidence_tier == ProofConfidenceTier::HighProbability)
        .count();
    let hypothesis_count = findings
        .iter()
        .filter(|f| f.confidence_tier == ProofConfidenceTier::Hypothesis)
        .count();
    let verified_fixes_count = findings.iter().filter(|f| f.fix_verified).count();

    let mut out = String::new();
    out.push_str("# 🛡️ Altanix Proof-Carrying PR — Verified Changes Report\n\n");

    // 1. Architectural Changes Overview
    out.push_str("## 1. Architectural Changes Overview\n");
    if let Some(overview) = arch_overview {
        out.push_str(overview);
        out.push_str("\n\n");
    } else if findings.is_empty() {
        out.push_str(
            "- Clean change set analyzed across semantic AST and architectural boundaries with zero invariant violations.\n\n",
        );
    } else {
        out.push_str(&format!(
            "- Analyzed **{}** evidence-backed finding(s) across **{}** file(s).\n",
            findings.len(),
            affected_files.len()
        ));
        let inv_list: Vec<&str> = invariants.iter().copied().collect();
        out.push_str(&format!(
            "- Checked invariants: `{}`.\n\n",
            inv_list.join("`, `")
        ));
    }

    // 2. System Blast Radius & Affected Components
    out.push_str("## 2. System Blast Radius & Affected Components\n");
    if let Some(blast) = blast_radius_notes {
        out.push_str(blast);
        out.push_str("\n\n");
    } else if affected_files.is_empty() {
        out.push_str("- **Affected Components**: None (isolated change).\n\n");
    } else {
        let files_vec: Vec<&str> = affected_files.iter().copied().collect();
        out.push_str(&format!(
            "- **Directly & Transitively Affected Files ({})**: `{}`\n",
            files_vec.len(),
            files_vec.join("`, `")
        ));
        out.push_str(&format!(
            "- **Evidence Trace Depth**: {} total trace step(s) across call and data-flow edges.\n\n",
            findings
                .iter()
                .map(|f| f.evidence.trace_steps.len())
                .sum::<usize>()
        ));
    }

    // 3. Proven Security & Taint Findings
    out.push_str("## 3. Proven Security & Taint Findings\n");
    let security_findings: Vec<&ProofFinding> = findings
        .iter()
        .filter(|f| {
            let cat = f.category.to_ascii_lowercase();
            let inv = f.evidence.invariant_violated.to_ascii_lowercase();
            cat.contains("sec")
                || cat.contains("taint")
                || inv.contains("taint")
                || inv.contains("sql")
                || inv.contains("auth")
                || inv.contains("secret")
        })
        .collect();
    if security_findings.is_empty() {
        out.push_str(
            "- No proven security or unsanitized taint flow vulnerabilities detected in this diff.\n\n",
        );
    } else {
        for f in security_findings {
            out.push_str(&format!(
                "### [{}] {} (`{}:{}-{}`)\n",
                f.rule_id, f.title, f.file, f.start_line, f.end_line
            ));
            out.push_str(&format!(
                "- **Status**: `{}` | **Confidence**: `{}` ({:.0}%) | **Invariant**: `{}` | **Proof SHA-256**: `{}`\n",
                f.status,
                f.confidence_tier,
                f.confidence_score * 100.0,
                f.evidence.invariant_violated,
                &f.evidence.proof_hash[..f.evidence.proof_hash.len().min(16)]
            ));
            if let Some(risk) = &f.security_risk {
                out.push_str(&format!(
                    "- **7D Security Risk Priority**: `{}` (Reachable: `{}`, Input Control: `{}`, Exposure: `{}`, Mitigations: `{}`, Blast Radius: `{}/10`)\n",
                    risk.effective_priority(),
                    risk.reachability,
                    risk.input_control,
                    risk.exposure,
                    risk.mitigations_present,
                    risk.blast_radius_score
                ));
            }
            out.push_str(&format!("- **Summary**: {}\n", f.message));
            if let Some(counterexample) = &f.evidence.counterexample_input {
                out.push_str(&format!(
                    "- **Counterexample Input**: `{}`\n",
                    counterexample
                ));
            }
            if !f.evidence.trace_steps.is_empty() {
                out.push_str("- **Evidence Chain**:\n");
                for step in &f.evidence.trace_steps {
                    out.push_str(&format!(
                        "  {}. **[{} | {} | {}]** `{}:{}` — `{}` ({})\n",
                        step.step_index,
                        step.step_kind,
                        step.evidence_type,
                        step.provenance,
                        step.file,
                        step.line,
                        step.code_snippet.trim(),
                        step.explanation
                    ));
                }
            }
            out.push('\n');
        }
    }

    // 4. Architectural Contract Compliance
    out.push_str("## 4. Architectural Contract Compliance\n");
    let arch_findings: Vec<&ProofFinding> = findings
        .iter()
        .filter(|f| {
            let cat = f.category.to_ascii_lowercase();
            let inv = f.evidence.invariant_violated.to_ascii_lowercase();
            cat.contains("arch") || inv.contains("arch") || inv.contains("boundary")
        })
        .collect();
    if arch_findings.is_empty() {
        out.push_str("- All layered architecture contracts and ADR boundaries are satisfied.\n\n");
    } else {
        for f in arch_findings {
            out.push_str(&format!(
                "- **{}** (`{}:{}`) — {} [Invariant: `{}`, Status: `{}`]\n",
                f.rule_id, f.file, f.start_line, f.message, f.evidence.invariant_violated, f.status
            ));
        }
        out.push('\n');
    }

    // 5. Concurrency & Database Migration Risks
    out.push_str("## 5. Concurrency & Database Migration Risks\n");
    let conc_db_findings: Vec<&ProofFinding> = findings
        .iter()
        .filter(|f| {
            let cat = f.category.to_ascii_lowercase();
            let inv = f.evidence.invariant_violated.to_ascii_lowercase();
            cat.contains("concur")
                || cat.contains("async")
                || cat.contains("migrat")
                || cat.contains("database")
                || inv.contains("mutex")
                || inv.contains("await")
                || inv.contains("migration")
        })
        .collect();
    if conc_db_findings.is_empty() {
        out.push_str(
            "- No async lock contention across `.await` points or table-locking DDL migrations detected.\n\n",
        );
    } else {
        for f in conc_db_findings {
            out.push_str(&format!(
                "- **[{}]** `{}:{}-{}` — {} (`{}`, Status: `{}`)\n",
                f.rule_id,
                f.file,
                f.start_line,
                f.end_line,
                f.title,
                f.evidence.invariant_violated,
                f.status
            ));
            for step in &f.evidence.trace_steps {
                out.push_str(&format!(
                    "  - Step {} [{}] `{}:{}`: `{}` — {}\n",
                    step.step_index,
                    step.step_kind,
                    step.file,
                    step.line,
                    step.code_snippet.trim(),
                    step.explanation
                ));
            }
        }
        out.push('\n');
    }

    // 6. Differential & Regression Test Coverage
    out.push_str("## 6. Differential & Regression Test Coverage\n");
    if let Some(test_notes) = test_coverage_notes {
        out.push_str(test_notes);
        out.push_str("\n\n");
    } else {
        let repro_tests: Vec<&ProofFinding> = findings
            .iter()
            .filter(|f| {
                f.evidence
                    .reproduction_test_code
                    .as_ref()
                    .is_some_and(|c| !c.trim().is_empty())
            })
            .collect();
        out.push_str(&format!(
            "- **Findings with Automated Reproduction / Differential Tests**: {}/{}\n",
            repro_tests.len(),
            findings.len()
        ));
        for f in repro_tests {
            if let Some(code) = &f.evidence.reproduction_test_code {
                out.push_str(&format!(
                    "- Reproduction test for `{}` (`{}`):\n```rust\n{}\n```\n",
                    f.id,
                    f.rule_id,
                    code.trim()
                ));
            }
        }
        out.push('\n');
    }

    // 7. Reproduced / Proven Issues vs Hypotheses
    out.push_str("## 7. Reproduced / Proven Issues vs Hypotheses\n");
    out.push_str(&format!(
        "- **Proven Findings**: {} (deterministic AST/taint trace or differential reproduction)\n",
        proven_count
    ));
    out.push_str(&format!(
        "- **High-Probability Findings**: {} (complete static source-to-sink trace)\n",
        high_prob_count
    ));
    out.push_str(&format!(
        "- **Hypotheses**: {} (heuristic observations; suppressed in strict mode)\n\n",
        hypothesis_count
    ));

    // 8. Verified Autonomous Fixes
    out.push_str("## 8. Verified Autonomous Fixes\n");
    out.push_str(&format!(
        "- **Closed-Loop Verified Patches**: {}/{}\n",
        verified_fixes_count,
        findings.len()
    ));
    for f in findings.iter().filter(|f| f.suggested_fix.is_some()) {
        if let Some(patch) = &f.suggested_fix {
            let status_badge = if f.fix_verified {
                "VERIFIED (Syntax + Re-Analysis + Zero Regressions)"
            } else {
                "CANDIDATE (Unverified)"
            };
            out.push_str(&format!(
                "- **{}** (`{}:{}-{}`) — **{}**:\n```rust\n{}\n```\n",
                f.rule_id,
                f.file,
                f.start_line,
                f.end_line,
                status_badge,
                patch.trim()
            ));
        }
    }

    out
}

/// Generates a representative set of evidence-backed `ProofFinding` items for SARIF 2.1.0 demos and tests.
pub fn sample_demo_findings() -> Vec<ProofFinding> {
    let mutex_steps = vec![
        ProofStep::new(
            1,
            "LockAcquire",
            "src/payment_worker.rs",
            42,
            "let mut state = self.shared_ledger.lock().await;",
            "Acquires exclusive async Tokio Mutex guard on shared_ledger",
        )
        .with_provenance(EvidenceType::RuntimeTrace, "rust_compiler_mir_adapter"),
        ProofStep::new(
            2,
            "SuspensionPoint",
            "src/payment_worker.rs",
            45,
            "let receipt = self.gateway.charge_card(&req).await?;",
            "Yields execution across network .await while holding MutexGuard, risking worker deadlock",
        )
        .with_provenance(EvidenceType::RuntimeTrace, "rust_compiler_mir_adapter"),
    ];

    let taint_steps = vec![
        ProofStep::new(
            1,
            "Source",
            "src/api/orders.rs",
            18,
            "let filter = params.get(\"order_filter\").unwrap_or_default();",
            "Untrusted HTTP query parameter enters handler",
        )
        .with_provenance(EvidenceType::DataFlow, "tree_sitter_ast"),
        ProofStep::new(
            2,
            "Transform",
            "src/api/orders.rs",
            24,
            "let query = format!(\"SELECT * FROM orders WHERE status = '{}'\", filter);",
            "Raw string interpolation bypasses SQL parameterization",
        )
        .with_provenance(EvidenceType::DataFlow, "tree_sitter_ast"),
        ProofStep::new(
            3,
            "Sink",
            "src/api/orders.rs",
            26,
            "db_pool.execute(&query).await?;",
            "Unsanitized query reaches SQL execution sink",
        )
        .with_provenance(EvidenceType::CallPath, "language_server_protocol"),
    ];

    vec![
        ProofFinding {
            id: "PRF-001".to_string(),
            rule_id: "ALTANIX-ASYNC-001".to_string(),
            category: "Concurrency".to_string(),
            severity: "Critical".to_string(),
            confidence_tier: ProofConfidenceTier::Proven,
            confidence_score: 0.99,
            status: FindingStatus::RegressionTested,
            file: "src/payment_worker.rs".to_string(),
            start_line: 42,
            end_line: 47,
            title: "Tokio Mutex held across .await suspension point".to_string(),
            message: "Exclusive async MutexGuard `state` is acquired on line 42 and held across an external network `.await` on line 45.".to_string(),
            evidence: EvidenceProof::new(
                "NO_MUTEX_ACROSS_AWAIT",
                mutex_steps,
                Some("#[tokio::test]\nasync fn repro_mutex_contention() {\n    // Verified lock contention across suspension point\n}".to_string()),
                None,
            ),
            suggested_fix: Some("{\n    let mut state = self.shared_ledger.lock().await;\n    state.mark_pending(&req.id);\n}\nlet receipt = self.gateway.charge_card(&req).await?;".to_string()),
            fix_verified: true,
            analysis_context_id: "ctx-demo-001".to_string(),
            commit_sha: "ad7d28c".to_string(),
            affected_symbols: vec!["PaymentWorker::process_charge".to_string()],
            verification_record: Some(VerificationRecord::new(
                FindingStatus::RegressionTested,
                Some("cargo test --test payment_worker_repro".to_string()),
                Some(0),
                Some("test repro_mutex_contention ... ok".to_string()),
                "env-sha256-rust-1.85",
                142,
            )),
            security_risk: None,
        },
        ProofFinding {
            id: "PRF-002".to_string(),
            rule_id: "ALTANIX-SEC-TAINT-001".to_string(),
            category: "Security".to_string(),
            severity: "Critical".to_string(),
            confidence_tier: ProofConfidenceTier::Proven,
            confidence_score: 0.98,
            status: FindingStatus::Reproduced,
            file: "src/api/orders.rs".to_string(),
            start_line: 18,
            end_line: 27,
            title: "Unsanitized user input reaches SQL execution sink".to_string(),
            message: "Tainted parameter `order_filter` flows through `format!` into `db_pool.execute` without bind parameters.".to_string(),
            evidence: EvidenceProof::new(
                "TAINT_UNSANITIZED_SINK",
                taint_steps,
                Some("#[test]\nfn test_sql_injection_payload_rejected() {\n    let payload = \"' OR '1'='1\";\n    assert!(!is_raw_interpolated_sql(payload));\n}".to_string()),
                Some("order_filter=' OR '1'='1 --".to_string()),
            ),
            suggested_fix: Some("sqlx::query(\"SELECT * FROM orders WHERE status = $1\").bind(filter).execute(&db_pool).await?;".to_string()),
            fix_verified: true,
            analysis_context_id: "ctx-demo-001".to_string(),
            commit_sha: "ad7d28c".to_string(),
            affected_symbols: vec!["orders::list_orders".to_string()],
            verification_record: Some(VerificationRecord::new(
                FindingStatus::Reproduced,
                Some("cargo test --test sql_taint_repro".to_string()),
                Some(0),
                Some("Counterexample reproduced unsanitized SQL AST sink".to_string()),
                "env-sha256-rust-1.85",
                95,
            )),
            security_risk: Some(SecurityRiskAssessment {
                known_vulnerability: true,
                reachability: true,
                input_control: true,
                exposure: "internet_facing".to_string(),
                mitigations_present: false,
                fix_available: true,
                blast_radius_score: 9,
            }),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_evidence_integrity_proven_and_invalid_cases() {
        let demo = sample_demo_findings();
        assert_eq!(demo.len(), 2);
        for finding in &demo {
            assert!(
                finding.verify_evidence_integrity(),
                "Expected demo finding {} to pass evidence integrity verification",
                finding.id
            );
        }

        // A Proven finding with only 1 trace step and no reproduction test must fail integrity verification.
        let insufficient_proven = ProofFinding {
            id: "PRF-BAD-1".to_string(),
            rule_id: "ALTANIX-TEST-001".to_string(),
            category: "Security".to_string(),
            severity: "High".to_string(),
            confidence_tier: ProofConfidenceTier::Proven,
            confidence_score: 0.95,
            status: FindingStatus::Candidate,
            file: "src/lib.rs".to_string(),
            start_line: 10,
            end_line: 12,
            title: "Incomplete proof".to_string(),
            message: "Only one step and no reproduction test".to_string(),
            evidence: EvidenceProof::new(
                "TAINT_UNSANITIZED_SINK",
                vec![ProofStep::new(
                    1,
                    "Source",
                    "src/lib.rs",
                    10,
                    "let x = input();",
                    "Source only",
                )],
                None,
                None,
            ),
            suggested_fix: None,
            fix_verified: false,
            analysis_context_id: "ctx-test".to_string(),
            commit_sha: "deadbeef".to_string(),
            affected_symbols: vec![],
            verification_record: None,
            security_risk: None,
        };
        assert!(!insufficient_proven.verify_evidence_integrity());

        // A Proven finding with a step containing an empty snippet or line 0 must fail.
        let invalid_step_finding = ProofFinding {
            id: "PRF-BAD-2".to_string(),
            rule_id: "ALTANIX-TEST-002".to_string(),
            category: "Concurrency".to_string(),
            severity: "High".to_string(),
            confidence_tier: ProofConfidenceTier::Proven,
            confidence_score: 0.91,
            status: FindingStatus::PathConfirmed,
            file: "src/lib.rs".to_string(),
            start_line: 10,
            end_line: 20,
            title: "Invalid step line".to_string(),
            message: "Trace step has line 0".to_string(),
            evidence: EvidenceProof::new(
                "NO_MUTEX_ACROSS_AWAIT",
                vec![
                    ProofStep::new(
                        1,
                        "LockAcquire",
                        "src/lib.rs",
                        0,
                        "lock.lock().await",
                        "Invalid line 0",
                    ),
                    ProofStep::new(
                        2,
                        "SuspensionPoint",
                        "src/lib.rs",
                        15,
                        "work().await",
                        "Await",
                    ),
                ],
                None,
                None,
            ),
            suggested_fix: None,
            fix_verified: false,
            analysis_context_id: "ctx-test".to_string(),
            commit_sha: "deadbeef".to_string(),
            affected_symbols: vec![],
            verification_record: None,
            security_risk: None,
        };
        assert!(!invalid_step_finding.verify_evidence_integrity());

        // A Proven finding backed by reproduction test code (even with 1 step) passes integrity check.
        let repro_backed_proven = ProofFinding {
            id: "PRF-GOOD-REPRO".to_string(),
            rule_id: "ALTANIX-MIG-001".to_string(),
            category: "DatabaseMigration".to_string(),
            severity: "Critical".to_string(),
            confidence_tier: ProofConfidenceTier::Proven,
            confidence_score: 0.97,
            status: FindingStatus::Reproduced,
            file: "migrations/002_add_status.sql".to_string(),
            start_line: 1,
            end_line: 1,
            title: "Non-null column added without default".to_string(),
            message: "Blocks concurrent reads/writes on large table".to_string(),
            evidence: EvidenceProof::new(
                "ZERO_DOWNTIME_MIGRATION",
                vec![ProofStep::new(
                    1,
                    "Sink",
                    "migrations/002_add_status.sql",
                    1,
                    "ALTER TABLE users ADD COLUMN status VARCHAR(32) NOT NULL;",
                    "Table rewrite lock hazard",
                )],
                Some("assert!(migration_requires_exclusive_table_lock(sql));".to_string()),
                None,
            ),
            suggested_fix: Some(
                "ALTER TABLE users ADD COLUMN status VARCHAR(32) NOT NULL DEFAULT 'active';"
                    .to_string(),
            ),
            fix_verified: true,
            analysis_context_id: "ctx-test".to_string(),
            commit_sha: "deadbeef".to_string(),
            affected_symbols: vec!["users".to_string()],
            verification_record: None,
            security_risk: None,
        };
        assert!(repro_backed_proven.verify_evidence_integrity());
    }

    #[test]
    fn test_finding_status_lifecycle_transitions() {
        assert!(FindingStatus::Candidate.can_transition_to(FindingStatus::PathConfirmed));
        assert!(FindingStatus::PathConfirmed.can_transition_to(FindingStatus::Reproduced));
        assert!(FindingStatus::Reproduced.can_transition_to(FindingStatus::RegressionTested));
        assert!(FindingStatus::Candidate.can_transition_to(FindingStatus::Dismissed));
        assert!(FindingStatus::PathConfirmed.can_transition_to(FindingStatus::AcceptedRisk));

        // Invalid backward transition from Dismissed to RegressionTested
        assert!(!FindingStatus::Dismissed.can_transition_to(FindingStatus::RegressionTested));
        assert!(
            FindingStatus::RegressionTested.verification_rank()
                > FindingStatus::PathConfirmed.verification_rank()
        );
    }

    #[test]
    fn test_verification_record_automatic_secret_redaction() {
        let raw_cmd = "DATABASE_URL=postgres://user:password=SuperSecret123!@db/app GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuv cargo test";
        let raw_logs = "Connecting with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret and api_key='sk-proj-9876543210abcdefghijkl' and AWS AKIAIOSFODNN7EXAMPLE";

        let record = VerificationRecord::new(
            FindingStatus::Reproduced,
            Some(raw_cmd.to_string()),
            Some(1),
            Some(raw_logs.to_string()),
            "env-hash-01",
            320,
        );

        let cmd_redacted = record.command.unwrap();
        assert!(!cmd_redacted.contains("SuperSecret123!"));
        assert!(!cmd_redacted.contains("ghp_1234567890abcdefghijklmnopqrstuv"));
        assert!(cmd_redacted.contains("[REDACTED_SECRET]"));
        assert!(cmd_redacted.contains("[REDACTED_GITHUB_TOKEN]"));

        let logs_redacted = record.redacted_logs.unwrap();
        assert!(!logs_redacted.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret"));
        assert!(!logs_redacted.contains("sk-proj-9876543210abcdefghijkl"));
        assert!(!logs_redacted.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(logs_redacted.contains("[REDACTED_BEARER_TOKEN]"));
        assert!(
            logs_redacted.contains("[REDACTED_SECRET]")
                || logs_redacted.contains("[REDACTED_API_KEY]")
        );
        assert!(logs_redacted.contains("[REDACTED_AWS_KEY]"));
    }

    #[test]
    fn test_finding_deduplication_across_line_shifts_and_lifecycle_upgrade() {
        let mut candidate = sample_demo_findings().remove(0);
        candidate.status = FindingStatus::Candidate;
        candidate.confidence_score = 0.82;
        candidate.start_line = 42;
        candidate.end_line = 47;
        candidate.affected_symbols = vec!["PaymentWorker::process_charge".to_string()];

        // Same logical finding shifted by 15 lines in a subsequent commit and upgraded to Reproduced
        let mut reproduced = candidate.clone();
        reproduced.id = "PRF-001-DUP".to_string();
        reproduced.status = FindingStatus::Reproduced;
        reproduced.confidence_score = 0.99;
        reproduced.start_line = 57;
        reproduced.end_line = 62;
        reproduced.affected_symbols = vec![
            "PaymentWorker::process_charge".to_string(),
            "SharedLedger::lock".to_string(),
        ];

        let deduped = deduplicate_findings(vec![candidate, reproduced]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].status, FindingStatus::Reproduced);
        assert_eq!(deduped[0].affected_symbols.len(), 2);
    }

    #[test]
    fn test_7d_security_risk_assessment_reachability_vs_exploitable() {
        // Case 1: Vulnerable dependency present in Cargo.lock, but symbol is NOT reachable in call graph
        let unreachable_cve = SecurityRiskAssessment {
            known_vulnerability: true,
            reachability: false,
            input_control: false,
            exposure: "internal_service".to_string(),
            mitigations_present: false,
            fix_available: true,
            blast_radius_score: 2,
        };
        assert!(!unreachable_cve.is_exploitable_in_context());
        assert_eq!(unreachable_cve.effective_priority(), "P3-Low-Unreachable");

        // Case 2: Reachable vulnerability on internet-facing endpoint with untrusted input control and no mitigation
        let critical_exploitable = SecurityRiskAssessment {
            known_vulnerability: true,
            reachability: true,
            input_control: true,
            exposure: "internet_facing".to_string(),
            mitigations_present: false,
            fix_available: true,
            blast_radius_score: 9,
        };
        assert!(critical_exploitable.is_exploitable_in_context());
        assert_eq!(
            critical_exploitable.effective_priority(),
            "P0-Critical-Exploitable"
        );

        // Case 3: Reachable vulnerability but compensating mitigation is active on the path
        let mitigated = SecurityRiskAssessment {
            known_vulnerability: true,
            reachability: true,
            input_control: true,
            exposure: "internet_facing".to_string(),
            mitigations_present: true,
            fix_available: false,
            blast_radius_score: 6,
        };
        assert!(!mitigated.is_exploitable_in_context());
        assert_eq!(mitigated.effective_priority(), "P2-Medium-Mitigated");
    }

    #[test]
    fn test_export_to_sarif_json_schema_and_code_flows() {
        let findings = sample_demo_findings();
        let sarif = export_to_sarif_json(&findings);

        assert_eq!(sarif["version"], "2.1.0");
        assert!(
            sarif["$schema"]
                .as_str()
                .unwrap_or_default()
                .contains("sarif-2.1.0")
        );

        let runs = sarif["runs"].as_array().expect("runs must be an array");
        assert_eq!(runs.len(), 1);

        let driver = &runs[0]["tool"]["driver"];
        assert_eq!(driver["name"], "Altanix Verified Changes Engine");
        assert_eq!(driver["rules"].as_array().unwrap().len(), 2);

        let results = runs[0]["results"]
            .as_array()
            .expect("results must be an array");
        assert_eq!(results.len(), 2);

        let first = &results[0];
        assert_eq!(first["ruleId"], "ALTANIX-ASYNC-001");
        assert_eq!(first["level"], "error");
        assert_eq!(
            first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/payment_worker.rs"
        );
        assert_eq!(
            first["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );

        let thread_flow_locations = first["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .expect("threadFlows locations must be present");
        assert_eq!(thread_flow_locations.len(), 2);
        assert_eq!(thread_flow_locations[0]["kinds"][0], "LockAcquire");
        assert_eq!(thread_flow_locations[1]["kinds"][0], "SuspensionPoint");
        assert_eq!(first["properties"]["confidenceTier"], "Proven");
        assert_eq!(first["properties"]["status"], "regression_tested");
        assert_eq!(first["properties"]["fixVerified"], true);
    }

    #[test]
    fn test_format_verified_changes_pr_report_contains_all_8_sections() {
        let findings = sample_demo_findings();
        let report = format_verified_changes_pr_report(&findings);

        assert!(report.contains("## 1. Architectural Changes Overview"));
        assert!(report.contains("## 2. System Blast Radius & Affected Components"));
        assert!(report.contains("## 3. Proven Security & Taint Findings"));
        assert!(report.contains("## 4. Architectural Contract Compliance"));
        assert!(report.contains("## 5. Concurrency & Database Migration Risks"));
        assert!(report.contains("## 6. Differential & Regression Test Coverage"));
        assert!(report.contains("## 7. Reproduced / Proven Issues vs Hypotheses"));
        assert!(report.contains("## 8. Verified Autonomous Fixes"));

        // Verify detailed evidence chains and fix blocks appear in the formatted markdown.
        assert!(report.contains("ALTANIX-SEC-TAINT-001"));
        assert!(report.contains("ALTANIX-ASYNC-001"));
        assert!(report.contains("NO_MUTEX_ACROSS_AWAIT"));
        assert!(report.contains("TAINT_UNSANITIZED_SINK"));
        assert!(report.contains("P0-Critical-Exploitable"));
        assert!(report.contains("VERIFIED (Syntax + Re-Analysis + Zero Regressions)"));
    }

    #[test]
    fn test_finding_and_evidence_json_schemas_are_valid() {
        let finding_schema_str = include_str!("../schemas/finding.schema.json");
        let evidence_schema_str = include_str!("../schemas/evidence.schema.json");

        let finding_schema: Value = serde_json::from_str(finding_schema_str)
            .expect("finding.schema.json must be valid JSON");
        let evidence_schema: Value = serde_json::from_str(evidence_schema_str)
            .expect("evidence.schema.json must be valid JSON");

        assert_eq!(finding_schema["title"], "Altanix ProofFinding Schema");
        assert_eq!(
            evidence_schema["title"],
            "Altanix EvidenceProof & EvidenceItem Schema"
        );
    }
}
