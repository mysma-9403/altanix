//! Output-language handling for review comments, summaries and prompts.
//!
//! Altanix can write its findings in several natural languages. Every other
//! module asks this one for the canonical code and for the instruction that is
//! appended to LLM prompts, so the behaviour stays consistent.

/// Canonical short code for a user supplied language value.
///
/// Unknown values fall back to English, `"auto"` is preserved so the model can
/// pick the dominant language of the repository.
pub fn normalize(lang: &str) -> &'static str {
    match lang.trim().to_ascii_lowercase().as_str() {
        "pl" | "polish" | "polski" => "pl",
        "de" | "german" | "deutsch" => "de",
        "es" | "spanish" | "español" | "espanol" => "es",
        "fr" | "french" | "français" | "francais" => "fr",
        "auto" => "auto",
        _ => "en",
    }
}

pub fn is_polish(lang: &str) -> bool {
    normalize(lang) == "pl"
}

pub fn is_german(lang: &str) -> bool {
    normalize(lang) == "de"
}

/// Picks a localized string: Polish, German, otherwise English.
pub fn pick<'a>(lang: &str, pl: &'a str, de: &'a str, en: &'a str) -> &'a str {
    match normalize(lang) {
        "pl" => pl,
        "de" => de,
        _ => en,
    }
}

/// Instruction appended to every LLM prompt that pins the output language.
pub fn resolve_language_directive(lang: &str) -> &'static str {
    match normalize(lang) {
        "pl" => {
            "STRICT LANGUAGE DIRECTIVE: Write every free-text field (inline comments, reasoning, walkthrough, key_changes, modifications, file reasons, vulnerability descriptions, exploit scenarios, summaries) in POLISH. Keep code, identifiers and JSON keys unchanged."
        }
        "de" => {
            "STRICT LANGUAGE DIRECTIVE: Write every free-text field (inline comments, reasoning, walkthrough, key_changes, modifications, file reasons, vulnerability descriptions, exploit scenarios, summaries) in GERMAN. Keep code, identifiers and JSON keys unchanged."
        }
        "es" => {
            "STRICT LANGUAGE DIRECTIVE: Write every free-text field (inline comments, reasoning, walkthrough, key_changes, modifications, file reasons, vulnerability descriptions, exploit scenarios, summaries) in SPANISH. Keep code, identifiers and JSON keys unchanged."
        }
        "fr" => {
            "STRICT LANGUAGE DIRECTIVE: Write every free-text field (inline comments, reasoning, walkthrough, key_changes, modifications, file reasons, vulnerability descriptions, exploit scenarios, summaries) in FRENCH. Keep code, identifiers and JSON keys unchanged."
        }
        "auto" => {
            "Detect the dominant natural language of the repository and pull request, and write all comments and summaries in that same language. Keep code, identifiers and JSON keys unchanged."
        }
        _ => {
            "Write every free-text field (inline comments, reasoning, vulnerability descriptions, exploit scenarios, code suggestions, walkthroughs) in ENGLISH. Keep code, identifiers and JSON keys unchanged."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_aliases_and_falls_back_to_english() {
        assert_eq!(normalize("Polish"), "pl");
        assert_eq!(normalize(" DE "), "de");
        assert_eq!(normalize("klingon"), "en");
        assert_eq!(normalize("auto"), "auto");
    }

    #[test]
    fn directive_mentions_target_language() {
        assert!(resolve_language_directive("pl").contains("POLISH"));
        assert!(resolve_language_directive("de").contains("GERMAN"));
        assert!(resolve_language_directive("es").contains("SPANISH"));
        assert!(resolve_language_directive("fr").contains("FRENCH"));
        assert!(resolve_language_directive("en").contains("ENGLISH"));
        assert!(resolve_language_directive("auto").contains("Detect"));
    }

    #[test]
    fn pick_selects_localized_variant() {
        assert_eq!(pick("pl", "a", "b", "c"), "a");
        assert_eq!(pick("german", "a", "b", "c"), "b");
        assert_eq!(pick("fr", "a", "b", "c"), "c");
    }
}
