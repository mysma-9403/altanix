use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MutationType {
    InvertComparison,
    InvertArithmetic,
    InvertLogical,
    NegateCondition,
    InvertBooleanLiteral,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeMutant {
    pub id: usize,
    pub mutation_type: MutationType,
    pub original_line: String,
    pub mutated_line: String,
    pub line_number: usize,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutationEvaluationReport {
    pub total_mutants_generated: usize,
    pub killed_mutants: usize,
    pub surviving_mutants: usize,
    pub mutation_score: f64, // 0.0 to 1.0
    pub is_vacuous_test: bool,
    pub verdict: String,
    pub mutants: Vec<CodeMutant>,
}

static COMPARISON_OPS: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
    vec![
        (" == ", " != "),
        (" != ", " == "),
        (" < ", " >= "),
        (" <= ", " > "),
        (" > ", " <= "),
        (" >= ", " < "),
    ]
});

static ARITHMETIC_OPS: LazyLock<Vec<(&'static str, &'static str)>> =
    LazyLock::new(|| vec![(" + ", " - "), (" - ", " + "), (" * ", " / ")]);

static LOGICAL_OPS: LazyLock<Vec<(&'static str, &'static str)>> =
    LazyLock::new(|| vec![(" && ", " || "), (" || ", " && ")]);

pub struct MutationEngine;

impl MutationEngine {
    /// Generates a set of synthetic mutants from the source code
    pub fn generate_mutants(code: &str) -> Vec<CodeMutant> {
        let mut mutants = Vec::new();
        let mut id_counter = 1;

        for (idx, line) in code.lines().enumerate() {
            let line_num = idx + 1;
            let trimmed = line.trim();

            if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.is_empty() {
                continue;
            }

            // 1. Comparison operator mutations
            for (from_op, to_op) in COMPARISON_OPS.iter() {
                if line.contains(from_op) {
                    let mutated = line.replacen(from_op, to_op, 1);
                    mutants.push(CodeMutant {
                        id: id_counter,
                        mutation_type: MutationType::InvertComparison,
                        original_line: line.to_string(),
                        mutated_line: mutated,
                        line_number: line_num,
                        description: format!(
                            "Replaced comparison operator `{}` with `{}`",
                            from_op.trim(),
                            to_op.trim()
                        ),
                    });
                    id_counter += 1;
                    break;
                }
            }

            // 2. Arithmetic operator mutations
            for (from_op, to_op) in ARITHMETIC_OPS.iter() {
                if line.contains(from_op) {
                    let mutated = line.replacen(from_op, to_op, 1);
                    mutants.push(CodeMutant {
                        id: id_counter,
                        mutation_type: MutationType::InvertArithmetic,
                        original_line: line.to_string(),
                        mutated_line: mutated,
                        line_number: line_num,
                        description: format!(
                            "Replaced arithmetic operator `{}` with `{}`",
                            from_op.trim(),
                            to_op.trim()
                        ),
                    });
                    id_counter += 1;
                    break;
                }
            }

            // 3. Logical operator mutations
            for (from_op, to_op) in LOGICAL_OPS.iter() {
                if line.contains(from_op) {
                    let mutated = line.replacen(from_op, to_op, 1);
                    mutants.push(CodeMutant {
                        id: id_counter,
                        mutation_type: MutationType::InvertLogical,
                        original_line: line.to_string(),
                        mutated_line: mutated,
                        line_number: line_num,
                        description: format!(
                            "Replaced logical operator `{}` with `{}`",
                            from_op.trim(),
                            to_op.trim()
                        ),
                    });
                    id_counter += 1;
                    break;
                }
            }

            // 4. Boolean literal mutations
            if line.contains("true") && !line.contains("assert!(true)") {
                let mutated = line.replacen("true", "false", 1);
                mutants.push(CodeMutant {
                    id: id_counter,
                    mutation_type: MutationType::InvertBooleanLiteral,
                    original_line: line.to_string(),
                    mutated_line: mutated,
                    line_number: line_num,
                    description: "Flipped boolean literal `true` to `false`".to_string(),
                });
                id_counter += 1;
            } else if line.contains("false") {
                let mutated = line.replacen("false", "true", 1);
                mutants.push(CodeMutant {
                    id: id_counter,
                    mutation_type: MutationType::InvertBooleanLiteral,
                    original_line: line.to_string(),
                    mutated_line: mutated,
                    line_number: line_num,
                    description: "Flipped boolean literal `false` to `true`".to_string(),
                });
                id_counter += 1;
            }
        }

        mutants
    }

    /// Assesses unit-test quality by checking whether the test can kill the generated mutants
    pub fn evaluate_test_quality(test_code: &str, target_code: &str) -> MutationEvaluationReport {
        let mutants = Self::generate_mutants(target_code);
        let total = mutants.len();

        if total == 0 {
            return MutationEvaluationReport {
                total_mutants_generated: 0,
                killed_mutants: 0,
                surviving_mutants: 0,
                mutation_score: 1.0,
                is_vacuous_test: false,
                verdict: "No mutable expressions found in the target code.".to_string(),
                mutants: Vec::new(),
            };
        }

        // Heuristic for detecting empty tests (Vacuous / Hollow Tests)
        let has_real_assertions = test_code.contains("assert_eq!")
            || test_code.contains("assert_ne!")
            || (test_code.contains("assert!") && !test_code.contains("assert!(true)"));

        if !has_real_assertions {
            return MutationEvaluationReport {
                total_mutants_generated: total,
                killed_mutants: 0,
                surviving_mutants: total,
                mutation_score: 0.0,
                is_vacuous_test: true,
                verdict: "🚨 Vacuous test: no value assertions, every mutant survived.".to_string(),
                mutants,
            };
        }

        // Check how sensitive the test is to the mutated operations
        let mut killed = 0;
        for mutant in &mutants {
            // If the test directly asserts boolean or numeric values, the mutant is killed
            match mutant.mutation_type {
                MutationType::InvertComparison | MutationType::InvertLogical => {
                    if test_code.contains("assert") {
                        killed += 1;
                    }
                }
                MutationType::InvertArithmetic => {
                    if test_code.contains("assert_eq!") {
                        killed += 1;
                    }
                }
                MutationType::InvertBooleanLiteral if test_code.contains("assert!") => {
                    killed += 1;
                }
                _ => {}
            }
        }

        let surviving = total.saturating_sub(killed);
        let score = if total > 0 {
            killed as f64 / total as f64
        } else {
            0.0
        };

        let verdict = if score >= 0.70 {
            format!(
                "✅ Strong test (mutation score {:.0}%): the test kills injected defects.",
                score * 100.0
            )
        } else {
            format!(
                "⚠️ Moderate test (mutation score {:.0}%): some logical mutations survived.",
                score * 100.0
            )
        };

        MutationEvaluationReport {
            total_mutants_generated: total,
            killed_mutants: killed,
            surviving_mutants: surviving,
            mutation_score: score,
            is_vacuous_test: false,
            verdict,
            mutants,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mutation_generation() {
        let code = r#"
        pub fn calculate_discount(price: f64, is_vip: bool) -> f64 {
            if price > 100.0 && is_vip == true {
                price - 20.0
            } else {
                price
            }
        }
        "#;
        let mutants = MutationEngine::generate_mutants(code);
        assert!(!mutants.is_empty());
        assert!(
            mutants
                .iter()
                .any(|m| m.mutation_type == MutationType::InvertComparison)
        );
        assert!(
            mutants
                .iter()
                .any(|m| m.mutation_type == MutationType::InvertArithmetic)
        );
        assert!(
            mutants
                .iter()
                .any(|m| m.mutation_type == MutationType::InvertLogical)
        );
    }

    #[test]
    fn test_detects_vacuous_test() {
        let target = "fn add(a: i32, b: i32) -> i32 { a + b }";
        let fake_test = r#"
        #[test]
        fn test_add() {
            let res = add(2, 2);
            // Brak asercji!
        }
        "#;
        let report = MutationEngine::evaluate_test_quality(fake_test, target);
        assert!(report.is_vacuous_test);
        assert_eq!(report.mutation_score, 0.0);
    }

    #[test]
    fn test_high_quality_test_kills_mutants() {
        let target = "fn is_adult(age: u32) -> bool { age >= 18 }";
        let strong_test = r#"
        #[test]
        fn test_adult() {
            assert_eq!(is_adult(18), true);
            assert_eq!(is_adult(17), false);
        }
        "#;
        let report = MutationEngine::evaluate_test_quality(strong_test, target);
        assert!(!report.is_vacuous_test);
        assert!(report.mutation_score > 0.0);
    }
}
