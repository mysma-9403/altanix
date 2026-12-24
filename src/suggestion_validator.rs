use crate::repo_memory::LearnedRule;
use tracing::warn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationResult {
    /// Sugestia poprawna syntaktycznie i zgodna z inwariantami projektu
    Valid,
    /// Sugestia narusza inwariant architektoniczny projektu (np. zero-copy vs Box<dyn Read>)
    ViolatesProjectInvariant(String),
    /// Błąd składniowy (np. niezbalansowane nawiasy, ucięty kod)
    SyntaxError(String),
}

pub struct SuggestionValidator;

impl SuggestionValidator {
    /// Weryfikuje proponowaną zmianę kodu (code suggestion) przed wysłaniem na GitHuba
    pub fn validate(
        file_path: &str,
        suggestion: &str,
        learned_rules: &[LearnedRule],
    ) -> ValidationResult {
        let trimmed = suggestion.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return ValidationResult::Valid;
        }

        // 1. Sprawdzenie zbalansowania nawiasów klamrowych, okrągłych i kwadratowych
        if let Err(err_msg) = Self::check_balanced_delimiters(trimmed) {
            return ValidationResult::SyntaxError(err_msg);
        }

        // 2. Weryfikacja zgodności z inwariantami zapamiętanymi w repozytorium (Neural Repo Memory™)
        let suggestion_lower = trimmed.to_lowercase();
        for rule in learned_rules {
            let rule_lower = rule.rule_text.to_lowercase();

            // Przypadek 1: Inwariant zero-copy przeciwko alokacjom strumieniowym Box<dyn Read>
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

            // Przypadek 2: Zakaz klonowania w gorących pętlach
            if (rule_lower.contains("no clone") || rule_lower.contains("never clone"))
                && suggestion_lower.contains(".clone()")
            {
                return ValidationResult::ViolatesProjectInvariant(format!(
                    "The suggestion violates project rule '{}': it adds .clone()",
                    rule.rule_text
                ));
            }

            // Przypadek 3: Zakaz unwrap() w kodzie produkcyjnym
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

        // 3. Weryfikacja syntaktyczna specyficzna dla języka Rust
        if file_path.ends_with(".rs") {
            if let Err(e) = Self::validate_rust_syntax(trimmed) {
                return ValidationResult::SyntaxError(e);
            }
        }

        ValidationResult::Valid
    }

    /// Sprawdza czy nawiasy w wycinku kodu są zbalansowane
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
                        // Może to być pojedyncza linia zamykająca blok, co w diffach bywa dopuszczalne,
                        // ale nadmiarowe zamknięcie bez otwarcia w sugestii wielolinijkowej jest podejrzane
                    }
                }
                _ => {}
            }
        }

        // Jeśli w sugestii zostały niezamknięte nawiasy
        if !brace_stack.is_empty() {
            return Err(format!(
                "Unclosed block in the suggestion (missing '{}')",
                brace_stack.pop().unwrap()
            ));
        }

        Ok(())
    }

    /// Rygorystyczna kontrola poprawności składniowej dla Rusta
    fn validate_rust_syntax(code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        // 1. Sprawdź czy nie ma urwanych słów kluczowych na końcu
        if trimmed.ends_with("let")
            || trimmed.ends_with("fn")
            || trimmed.ends_with("struct")
            || trimmed.ends_with("pub")
            || trimmed.ends_with("impl")
            || trimmed.ends_with("match")
        {
            return Err("Suggestion ends in the middle of a keyword".to_string());
        }

        // 2. Sprawdź czy operatory logiczne lub arytmetyczne nie wiszą na końcu sugestii
        if trimmed.ends_with("&&")
            || trimmed.ends_with("||")
            || trimmed.ends_with("==")
            || trimmed.ends_with("!=")
            || trimmed.ends_with("->")
            || trimmed.ends_with("=>")
        {
            return Err("Suggestion ends with a dangling binary operator".to_string());
        }

        // 3. Sprawdź czy instrukcje przypisania są zakończone średnikiem lub klamrą
        if trimmed.starts_with("let ")
            && !trimmed.ends_with(';')
            && !trimmed.ends_with('}')
            && !trimmed.contains('\n')
        {
            return Err("Missing ';' after a let statement".to_string());
        }

        // 4. Sprawdź czy makra (np. format!, println!) mają zbalansowany nawias wywołania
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
