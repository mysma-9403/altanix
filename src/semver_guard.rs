use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SemVerLevel {
    Major, // Breaking Change!
    Minor, // Nowa wstecznie kompatybilna funkcja
    Patch, // Wewnętrzna poprawka/refaktoryzacja bez zmian w publicznym API
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ApiChangeKind {
    RemovedPublicFunction,
    RemovedPublicType,
    ChangedFunctionSignature,
    AddedPublicFunction,
    AddedPublicType,
    InternalImplementationChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSymbol {
    pub name: String,
    pub signature: String,
    pub symbol_type: String, // "fn", "struct", "enum", "trait"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakingChangeFinding {
    pub symbol_name: String,
    pub change_kind: ApiChangeKind,
    pub description: String,
    pub baseline_signature: Option<String>,
    pub target_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemVerAuditReport {
    pub recommended_bump: SemVerLevel,
    pub breaking_changes_count: usize,
    pub additions_count: usize,
    pub findings: Vec<BreakingChangeFinding>,
    pub markdown_summary: String,
}

static PUB_FN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*pub\s+(?:async\s+)?fn\s+([a-zA-Z0-9_]+)\s*(\([^)]*\)(?:\s*->\s*[^{;]+)?)")
        .unwrap()
});

static PUB_TYPE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*pub\s+(struct|enum|trait|type)\s+([a-zA-Z0-9_]+)").unwrap()
});

pub struct SemVerGuard;

impl SemVerGuard {
    /// Wyciąga publiczne symbole z kodu źródłowego
    pub fn extract_public_api(source_code: &str) -> HashMap<String, ApiSymbol> {
        let mut api = HashMap::new();

        // 1. Publiczne funkcje
        for caps in PUB_FN_REGEX.captures_iter(source_code) {
            let name = caps[1].to_string();
            let sig = caps[2].trim().to_string();
            api.insert(
                format!("fn:{}", name),
                ApiSymbol {
                    name,
                    signature: sig,
                    symbol_type: "fn".to_string(),
                },
            );
        }

        // 2. Publiczne typy (struct, enum, trait)
        for caps in PUB_TYPE_REGEX.captures_iter(source_code) {
            let kind = caps[1].to_string();
            let name = caps[2].to_string();
            api.insert(
                format!("{}:{}", kind, name),
                ApiSymbol {
                    name: name.clone(),
                    signature: name,
                    symbol_type: kind,
                },
            );
        }

        api
    }

    /// Porównuje publiczne API przed zmianą (baseline) i po zmianie (target)
    pub fn compare_apis(baseline_code: &str, target_code: &str) -> SemVerAuditReport {
        let base_api = Self::extract_public_api(baseline_code);
        let target_api = Self::extract_public_api(target_code);

        let mut findings = Vec::new();
        let mut breaking_count = 0;
        let mut additions_count = 0;

        // 1. Sprawdź usunięte lub zmodyfikowane symbole z baseline
        for (key, base_sym) in &base_api {
            if let Some(target_sym) = target_api.get(key) {
                // Symbol istnieje - sprawdź czy sygnatura się zmieniła
                if base_sym.signature != target_sym.signature {
                    breaking_count += 1;
                    findings.push(BreakingChangeFinding {
                        symbol_name: base_sym.name.clone(),
                        change_kind: ApiChangeKind::ChangedFunctionSignature,
                        description: format!(
                            "Signature of public function `{}` changed from `{}` to `{}`",
                            base_sym.name, base_sym.signature, target_sym.signature
                        ),
                        baseline_signature: Some(base_sym.signature.clone()),
                        target_signature: Some(target_sym.signature.clone()),
                    });
                }
            } else {
                // Symbol usunięty z publicznego API!
                breaking_count += 1;
                let kind = if base_sym.symbol_type == "fn" {
                    ApiChangeKind::RemovedPublicFunction
                } else {
                    ApiChangeKind::RemovedPublicType
                };
                findings.push(BreakingChangeFinding {
                    symbol_name: base_sym.name.clone(),
                    change_kind: kind,
                    description: format!(
                        "Public symbol `{}` (`{}`) was removed or made private",
                        base_sym.name, base_sym.symbol_type
                    ),
                    baseline_signature: Some(base_sym.signature.clone()),
                    target_signature: None,
                });
            }
        }

        // 2. Sprawdź nowe dodane symbole w target
        for (key, target_sym) in &target_api {
            if !base_api.contains_key(key) {
                additions_count += 1;
                let kind = if target_sym.symbol_type == "fn" {
                    ApiChangeKind::AddedPublicFunction
                } else {
                    ApiChangeKind::AddedPublicType
                };
                findings.push(BreakingChangeFinding {
                    symbol_name: target_sym.name.clone(),
                    change_kind: kind,
                    description: format!(
                        "New public symbol `{}` (`{}`) added",
                        target_sym.name, target_sym.signature
                    ),
                    baseline_signature: None,
                    target_signature: Some(target_sym.signature.clone()),
                });
            }
        }

        // 3. Ustal rekomendację SemVer
        let recommended_bump = if breaking_count > 0 {
            SemVerLevel::Major
        } else if additions_count > 0 {
            SemVerLevel::Minor
        } else {
            SemVerLevel::Patch
        };

        let markdown = format!(
            "### 🏷️ Altanix SemVer Guard — Weryfikacja Kontraktu API\n\n- **Rekomendacja:** `{}`\n- **Breaking Changes:** `{}`\n- **Nowe API:** `{}`\n",
            match recommended_bump {
                SemVerLevel::Major =>
                    "🚨 MAJOR (Wymagane podbicie wersji głównej ze względu na Breaking Changes!)",
                SemVerLevel::Minor => "✨ MINOR (Nowe wstecznie kompatybilne funkcje publiczne)",
                SemVerLevel::Patch =>
                    "🩹 PATCH (Wewnętrzne modyfikacje bez zmian w publicznym kontrakcie)",
            },
            breaking_count,
            additions_count
        );

        SemVerAuditReport {
            recommended_bump,
            breaking_changes_count: breaking_count,
            additions_count,
            findings,
            markdown_summary: markdown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detects_removed_public_function() {
        let baseline = r#"
        pub fn authenticate_user(token: &str) -> bool { true }
        pub fn get_user_id() -> u64 { 1 }
        "#;
        let target = r#"
        pub fn authenticate_user(token: &str) -> bool { true }
        // get_user_id zostało usunięte!
        "#;
        let report = SemVerGuard::compare_apis(baseline, target);
        assert_eq!(report.recommended_bump, SemVerLevel::Major);
        assert_eq!(report.breaking_changes_count, 1);
        assert_eq!(
            report.findings[0].change_kind,
            ApiChangeKind::RemovedPublicFunction
        );
    }

    #[test]
    fn test_detects_changed_signature() {
        let baseline = "pub fn send_email(to: &str, body: &str) -> bool { true }";
        let target = "pub fn send_email(to: &str, body: &str, priority: u8) -> bool { true }";
        let report = SemVerGuard::compare_apis(baseline, target);
        assert_eq!(report.recommended_bump, SemVerLevel::Major);
        assert_eq!(report.breaking_changes_count, 1);
        assert_eq!(
            report.findings[0].change_kind,
            ApiChangeKind::ChangedFunctionSignature
        );
    }

    #[test]
    fn test_detects_non_breaking_addition() {
        let baseline = "pub fn login(user: &str) -> bool { true }";
        let target = r#"
        pub fn login(user: &str) -> bool { true }
        pub fn logout(user: &str) -> bool { true }
        "#;
        let report = SemVerGuard::compare_apis(baseline, target);
        assert_eq!(report.recommended_bump, SemVerLevel::Minor);
        assert_eq!(report.breaking_changes_count, 0);
        assert_eq!(report.additions_count, 1);
    }
}
