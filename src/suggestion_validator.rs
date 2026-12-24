use crate::repo_memory::LearnedRule;
use tracing::warn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationResult {
    /// Suggestion is syntactically valid and consistent with the project's invariants
    Valid,
    /// Suggestion violates an architectural invariant of the project (e.g. zero-copy vs Box<dyn Read>)
    ViolatesProjectInvariant(String),
    /// Syntax error (e.g. unbalanced delimiters, truncated code)
    SyntaxError(String),
}

pub struct SuggestionValidator;

impl SuggestionValidator {
    /// Validates a proposed code change (code suggestion) before it is posted to GitHub
    pub fn validate(
        file_path: &str,
        suggestion: &str,
        learned_rules: &[LearnedRule],
    ) -> ValidationResult {
        let trimmed = suggestion.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return ValidationResult::Valid;
        }

        // 1. Check that braces, parentheses and brackets are balanced
        if let Err(err_msg) = Self::check_balanced_delimiters(trimmed) {
            return ValidationResult::SyntaxError(err_msg);
        }

        // 2. Check compliance with the invariants remembered for the repository (Neural Repo Memory™)
        let suggestion_lower = trimmed.to_lowercase();
        for rule in learned_rules {
            let rule_lower = rule.rule_text.to_lowercase();

            // Case 1: zero-copy invariant (English or Polish rule text) versus Box<dyn Read> stream allocations
            if (rule_lower.contains("zero-copy") || rule_lower.contains("zerokopiow"))
                && (rule_lower.contains("box<dyn")
                    || rule_lower.contains("read")
                    || rule_lower.contains("never suggest"))
                && (suggestion_lower.contains("box<dyn std::io::read>")
                    || suggestion_lower.contains("box<dyn read>")
                    || suggestion_lower.contains("box<dyn io::read>"))
            {
                warn!(
                    "code suggestion rejected: zero-copy invariant '{}'",
                    rule.rule_text
                );
                return ValidationResult::ViolatesProjectInvariant(format!(
                    "The suggestion violates project rule '{}': it replaces a zero-copy buffer with a Box<dyn Read> allocation",
                    rule.rule_text
                ));
            }

            // Case 2: no cloning in hot loops
            if (rule_lower.contains("no clone") || rule_lower.contains("never clone"))
                && suggestion_lower.contains(".clone()")
            {
                return ValidationResult::ViolatesProjectInvariant(format!(
                    "The suggestion violates project rule '{}': it adds .clone()",
                    rule.rule_text
                ));
            }

            // Case 3: no unwrap() in production code
            if (rule_lower.contains("no unwrap") || rule_lower.contains("never unwrap"))
                && !file_path.contains("test")
                && suggestion_lower.contains(".unwrap()")
            {
                return ValidationResult::ViolatesProjectInvariant(format!(
                    "The suggestion violates project rule '{}': it uses .unwrap() outside tests",
                    rule.rule_text
                ));
            }
        }

        // 3. Rust-specific syntax checks
        if file_path.ends_with(".rs")
            && let Err(e) = Self::validate_rust_syntax(trimmed)
        {
            return ValidationResult::SyntaxError(e);
        }

        ValidationResult::Valid
    }

    /// Checks whether the delimiters in the code snippet are balanced
    fn check_balanced_delimiters(code: &str) -> Result<(), String> {
        let mut brace_stack = Vec::new();
        let mut in_string = false;
        let mut escape = false;

        for ch in code.chars() {
            if escape {
                escape = false;
                continue;
            }
            if ch == '\\' {
                escape = true;
                continue;
            }
            if ch == '"' {
                in_string = !in_string;
                continue;
            }
            if in_string {
                continue;
            }

            match ch {
                '{' => brace_stack.push('}'),
                '(' => brace_stack.push(')'),
                '[' => brace_stack.push(']'),
                '}' | ')' | ']' => {
                    if let Some(expected) = brace_stack.pop() {
                        if expected != ch {
                            return Err(format!(
                                "Unbalanced delimiter: expected '{}', found '{}'",
                                expected, ch
                            ));
                        }
                    } else {
                        // This may be a single line closing a block, which is acceptable in diffs,
                        // but an extra closing delimiter without an opening one in a multi-line suggestion is suspicious
                    }
                }
                _ => {}
            }
        }

        // Unclosed delimiters left in the suggestion
        if !brace_stack.is_empty() {
            return Err(format!(
                "Unclosed block in the suggestion (missing '{}')",
                brace_stack.pop().unwrap()
            ));
        }

        Ok(())
    }

    /// Strict syntax validity checks for Rust
    fn validate_rust_syntax(code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        // 1. Check for a truncated keyword at the end
        if trimmed.ends_with("let")
            || trimmed.ends_with("fn")
            || trimmed.ends_with("struct")
            || trimmed.ends_with("pub")
            || trimmed.ends_with("impl")
            || trimmed.ends_with("match")
        {
            return Err("Suggestion ends in the middle of a keyword".to_string());
        }

        // 2. Check that no logical or arithmetic operator dangles at the end of the suggestion
        if trimmed.ends_with("&&")
            || trimmed.ends_with("||")
            || trimmed.ends_with("==")
            || trimmed.ends_with("!=")
            || trimmed.ends_with("->")
            || trimmed.ends_with("=>")
        {
            return Err("Suggestion ends with a dangling binary operator".to_string());
        }

        // 3. Check that assignment statements end with a semicolon or a brace
        if trimmed.starts_with("let ")
            && !trimmed.ends_with(';')
            && !trimmed.ends_with('}')
            && !trimmed.contains('\n')
        {
            return Err("Missing ';' after a let statement".to_string());
        }

        // 4. Check that macros (e.g. format!, println!) have a balanced invocation parenthesis
        if trimmed.contains("!") && trimmed.ends_with('!') {
            return Err("Unfinished macro invocation (dangling '!')".to_string());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_rust_suggestion() {
        let code = "let mut val = 42;\nval += 1;";
        let res = SuggestionValidator::validate("src/lib.rs", code, &[]);
        assert_eq!(res, ValidationResult::Valid);
    }

    #[test]
    fn test_unbalanced_delimiters_rejected() {
        let code = "fn foo() {\n    if true {\n        println!(\"hi\");\n";
        let res = SuggestionValidator::validate("src/lib.rs", code, &[]);
        assert!(matches!(res, ValidationResult::SyntaxError(_)));
    }

    #[test]
    fn test_violating_zero_copy_rule_rejected() {
        let rules = vec![LearnedRule {
            id: "rule-1".to_string(),
            rule_text: "PacketIter uses strict zero-copy Cow slices; never suggest Box<dyn Read>"
                .to_string(),
            source: "maintainer".to_string(),
            created_at: chrono::Utc::now(),
        }];

        let broken_suggestion = "fn load_stream() -> std::io::Result<Box<dyn std::io::Read>> {\n    Ok(Box::new(std::io::stdin()))\n}";
        let res = SuggestionValidator::validate("src/decode.rs", broken_suggestion, &rules);
        assert!(matches!(res, ValidationResult::ViolatesProjectInvariant(_)));
    }
}
