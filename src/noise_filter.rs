use crate::data_flywheel::TrainingSample;
use crate::models::InlineComment;
use crate::repo_memory::LearnedRule;
use std::collections::HashSet;
use tracing::info;

pub struct SemanticNoiseFilter;

impl SemanticNoiseFilter {
    /// Checks whether an inline comment should be suppressed
    /// because it matches previously rejected feedback or a repository rule
    pub fn should_suppress(
        comment: &InlineComment,
        learned_rules: &[LearnedRule],
        negative_samples: &[TrainingSample],
    ) -> (bool, Option<String>) {
        let comment_body_lower = comment.comment_body.to_lowercase();
        let reasoning_lower = comment.reasoning_chain.to_lowercase();

        // 1. Check forbidden patterns from Neural Repo Memory
        for rule in learned_rules {
            let rule_lower = rule.rule_text.to_lowercase();

            // If the rule explicitly forbids a given remark (e.g. "never suggest Box<dyn Read>"; the Polish form "nie sugeruj" is accepted too)
            if (rule_lower.contains("never suggest") || rule_lower.contains("nie sugeruj"))
                && let Some(forbidden_phrase) = Self::extract_forbidden_phrase(&rule_lower)
                && (comment_body_lower.contains(&forbidden_phrase)
                    || reasoning_lower.contains(&forbidden_phrase))
            {
                info!(
                    "finding suppressed: contradicts project rule '{}'",
                    rule.rule_text
                );
                return (
                    true,
                    Some(format!("suppressed by repository rule: {}", rule.rule_text)),
                );
            }
        }

        // 2. Semantic comparison (Jaccard similarity over word tokens) against remarks rejected in the past
        let comment_tokens = Self::tokenize(&comment_body_lower);

        for sample in negative_samples {
            // Only consider samples that received a negative score or were rejected
            let is_negative = sample.feedback_score.is_some_and(|s| s < 0.0)
                || sample.feedback_notes.iter().any(|n| {
                    n.to_lowercase().contains("closed")
                        || n.to_lowercase().contains("rejected")
                        || n.to_lowercase().contains("nitpick")
                });

            if !is_negative {
                continue;
            }

            let sample_tokens = Self::tokenize(&sample.model_output_raw.to_lowercase());
            let sim = Self::jaccard_similarity(&comment_tokens, &sample_tokens);

            // If the similarity to a rejected remark exceeds the 0.65 threshold
            if sim > 0.65 {
                info!(
                    "finding suppressed: similarity {:.2} to feedback rejected in PR #{}",
                    sim, sample.pull_number
                );
                return (
                    true,
                    Some(format!(
                        "suppressed because of negative team feedback in PR #{}",
                        sample.pull_number
                    )),
                );
            }
        }

        (false, None)
    }

    /// Extracts the forbidden phrase from a rule (e.g. "never suggest Box<dyn Read>" -> "box<dyn read>")
    fn extract_forbidden_phrase(rule: &str) -> Option<String> {
        if let Some(idx) = rule.find("never suggest ") {
            let phrase = rule[idx + 14..]
                .trim_matches(|c: char| c == '.' || c == '"' || c == '\'')
                .trim();
            if !phrase.is_empty() {
                return Some(phrase.to_string());
            }
        }
        if let Some(idx) = rule.find("nie sugeruj ") {
            let phrase = rule[idx + 12..]
                .trim_matches(|c: char| c == '.' || c == '"' || c == '\'')
                .trim();
            if !phrase.is_empty() {
                return Some(phrase.to_string());
            }
        }
        None
    }

    /// Splits text into a set of unique keywords (skipping common words)
    fn tokenize(text: &str) -> HashSet<String> {
        let mut tokens = HashSet::new();
        for word in text.split_whitespace() {
            let clean = word
                .trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase();
            if clean.len() >= 4 && !Self::is_stop_word(&clean) {
                tokens.insert(clean);
            }
        }
        tokens
    }

    /// Jaccard coefficient between two token sets
    fn jaccard_similarity(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
        if a.is_empty() || b.is_empty() {
            return 0.0;
        }
        let intersection = a.intersection(b).count();
        let union = a.union(b).count();
        if union == 0 {
            0.0
        } else {
            intersection as f64 / union as f64
        }
    }

    fn is_stop_word(w: &str) -> bool {
        matches!(
            w,
            "this"
                | "that"
                | "with"
                | "from"
                | "should"
                | "could"
                | "would"
                | "here"
                | "code"
                | "line"
                | "funkcja"
                | "linie"
                | "nalezy"
                | "warto"
                | "przez"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_noise_filter_suppresses_forbidden_rule() {
        let comment = InlineComment {
            file_path: "src/decode.rs".to_string(),
            start_line: 42,
            end_line: 45,
            category: crate::models::CommentCategory::DataScaleRisk,
            severity: crate::models::Severity::High,
            confidence_score: 0.88,
            cwe_id: None,
            cve_or_ghsa_id: None,
            reasoning_chain: "read_to_end wczytuje wszystko do bufora, lepiej uzyc Box<dyn Read>"
                .to_string(),
            comment_body: "Zalecam zmianę strumienia na Box<dyn Read> w celu uogólnienia wejścia."
                .to_string(),
            suggested_code_replacement: Some("Box<dyn Read>".to_string()),
            source: crate::models::FindingSource::Llm,
        };

        let rules = vec![LearnedRule {
            id: "r1".to_string(),
            rule_text: "never suggest Box<dyn Read>".to_string(),
            source: "maintainer".to_string(),
            created_at: chrono::Utc::now(),
        }];

        let (suppress, reason) = SemanticNoiseFilter::should_suppress(&comment, &rules, &[]);
        assert!(suppress);
        assert!(reason.unwrap().contains("never suggest Box<dyn Read>"));
    }

    #[test]
    fn test_noise_filter_suppresses_similar_rejected_feedback() {
        let comment = InlineComment {
            file_path: "src/util.rs".to_string(),
            start_line: 10,
            end_line: 12,
            category: crate::models::CommentCategory::Performance,
            severity: crate::models::Severity::Low,
            confidence_score: 0.82,
            cwe_id: None,
            cve_or_ghsa_id: None,
            reasoning_chain: "Nazewnictwo zmiennych foo_bar jest nieoptymalne.".to_string(),
            comment_body: "Zalecana zmiana nazwy zmiennej foo_bar na bardziej opisową identifier."
                .to_string(),
            suggested_code_replacement: None,
            source: crate::models::FindingSource::Llm,
        };

        let negative_sample = TrainingSample {
            id: "s1".to_string(),
            timestamp: chrono::Utc::now(),
            repo_owner: "org".to_string(),
            repo_name: "repo".to_string(),
            pull_number: 15,
            commit_sha: "abc".to_string(),
            language: "rust".to_string(),
            stage: crate::data_flywheel::TrainingStage::DeepReview,
            system_instruction: "".to_string(),
            context_metadata: crate::data_flywheel::SampleContextMetadata {
                has_repo_context: false,
                ast_relationships_count: 0,
                modified_symbols_count: 0,
                files_count: 1,
                cve_findings_count: 0,
                client_plan: "ACTIVE".to_string(),
            },
            user_input: "".to_string(),
            model_name: "gemini-3.5-flash".to_string(),
            model_output_raw:
                "Zalecana zmiana nazwy zmiennej foo_bar na bardziej opisową identifier.".to_string(),
            confidence_score: 0.80,
            feedback_score: Some(-1.0),
            feedback_notes: vec!["Nitpick - please stop commenting on variable names".to_string()],
        };

        let (suppress, _) = SemanticNoiseFilter::should_suppress(&comment, &[], &[negative_sample]);
        assert!(suppress);
    }
}
