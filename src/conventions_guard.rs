use crate::diff_parser::FileDiff;
use crate::models::{CommentCategory, FindingSource, InlineComment, Severity};
use crate::repo_context::RepoContext;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static JSON_KEY_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*"([^"@$][^"]*)"\s*:\s*"#).unwrap());

static DART_UI_STRING_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:Text|AutoSizeText|SelectableText|labelText:|hintText:|helperText:|errorText:|title:|tooltip:)\s*\(?\s*['"]([^'"$\\]{2,120})['"]"#)
        .unwrap()
});

static JSX_ATTR_STRING_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:placeholder|aria-label|title|label|alt)\s*=\s*["']([^"'{}$]{2,120})["']"#)
        .unwrap()
});

static JSX_TAG_TEXT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#">(?:[A-Z][a-zA-Z0-9 ,!?.'\-:]{2,80})</(?:button|h[1-4]|label|th|Button|Title)>"#)
        .unwrap()
});

static DART_COLOR_HEX_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bColor\(\s*0x[0-9a-fA-F]{8}\s*\)").unwrap());

static CSS_HEX_COLOR_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:color|backgroundColor|background|borderColor)\s*:\s*['"]#[0-9a-fA-F]{3,8}['"]"#,
    )
    .unwrap()
});

static I18N_HELPER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:l10n|applocalizations|s\.of\(|\.tr\(|i18n\.|intl\.|usetranslation|\$t\(|(?:^|[^a-z0-9_])t\(\s*['"])"#)
        .unwrap()
});

pub struct ConventionsGuard;

impl ConventionsGuard {
    /// Deterministically checks consistency with project conventions:
    /// 1) i18n translation keys missing between locales and hardcoded UI strings,
    /// 2) existing reusable UI components / design tokens being bypassed,
    /// 3) violations of layered architecture patterns (e.g. HTTP/SQL directly in a UI view).
    pub fn analyze_diff(
        files: &[FileDiff],
        repo_context: Option<&RepoContext>,
        language: &str,
    ) -> Vec<InlineComment> {
        let mut out = Vec::new();
        out.extend(Self::check_i18n_parity(files, repo_context, language));
        out.extend(Self::check_hardcoded_ui_strings(
            files,
            repo_context,
            language,
        ));
        if let Some(ctx) = repo_context {
            out.extend(Self::check_reusable_components_and_tokens(
                files, ctx, language,
            ));
            out.extend(Self::check_architecture_patterns(files, ctx, language));
        }
        out
    }

    fn loc_text(language: &str, pl: String, de: String, en: String) -> String {
        if language.eq_ignore_ascii_case("pl") || language.eq_ignore_ascii_case("polish") {
            pl
        } else if language.eq_ignore_ascii_case("de") || language.eq_ignore_ascii_case("german") {
            de
        } else {
            en
        }
    }

    pub fn is_translation_data_file(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".arb") {
            return true;
        }
        if lower.ends_with(".json")
            && (lower.contains("/locales/")
                || lower.contains("/locale/")
                || lower.contains("/i18n/")
                || lower.contains("/l10n/")
                || lower.contains("/translations/")
                || lower.contains("/messages/")
                || lower.contains("/lang/")
                || lower.starts_with("locales/")
                || lower.starts_with("i18n/")
                || lower.starts_with("l10n/")
                || lower.starts_with("translations/"))
        {
            return true;
        }
        false
    }

    fn translation_group_key(path: &str) -> String {
        if path.to_ascii_lowercase().ends_with(".arb") {
            let parent = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            return format!("arb:{}", parent);
        }
        let parent = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        format!("json:{}", parent)
    }

    fn check_i18n_parity(
        files: &[FileDiff],
        repo_context: Option<&RepoContext>,
        language: &str,
    ) -> Vec<InlineComment> {
        let mut comments = Vec::new();

        // Collect all translation files per group (from the diff + from RepoContext)
        let mut group_siblings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for f in files {
            if Self::is_translation_data_file(&f.new_path) {
                group_siblings
                    .entry(Self::translation_group_key(&f.new_path))
                    .or_default()
                    .insert(f.new_path.clone());
            }
        }
        if let Some(ctx) = repo_context {
            for known in &ctx.i18n_files {
                if Self::is_translation_data_file(known) {
                    group_siblings
                        .entry(Self::translation_group_key(known))
                        .or_default()
                        .insert(known.clone());
                }
            }
        }

        // Extract the added keys from every translation file in the PR
        let mut added_keys_by_file: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
        for f in files {
            if f.is_deleted || !Self::is_translation_data_file(&f.new_path) {
                continue;
            }
            let mut keys = Vec::new();
            for hunk in &f.hunks {
                for line in &hunk.lines {
                    if line.origin != '+' {
                        continue;
                    }
                    if let Some(caps) = JSON_KEY_REGEX.captures(&line.content)
                        && let Some(m) = caps.get(1)
                    {
                        let key = m.as_str().to_string();
                        keys.push((key, line.new_lineno.unwrap_or(1)));
                    }
                }
            }
            if !keys.is_empty() {
                added_keys_by_file.insert(f.new_path.clone(), keys);
            }
        }

        for (source_file, added) in &added_keys_by_file {
            let group = Self::translation_group_key(source_file);
            let Some(siblings) = group_siblings.get(&group) else {
                continue;
            };
            if siblings.len() < 2 {
                continue;
            }

            let mut missing_summary: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for sibling in siblings {
                if sibling == source_file {
                    continue;
                }
                let sibling_keys: BTreeSet<&str> = added_keys_by_file
                    .get(sibling)
                    .map(|v| v.iter().map(|(k, _)| k.as_str()).collect())
                    .unwrap_or_default();

                for (k, _) in added {
                    if !sibling_keys.contains(k.as_str()) {
                        missing_summary
                            .entry(k.clone())
                            .or_default()
                            .push(sibling.clone());
                    }
                }
            }

            if !missing_summary.is_empty() {
                let first_line = added[0].1;
                let missing_label = Self::loc_text(
                    language,
                    "brak w".to_string(),
                    "fehlt in".to_string(),
                    "missing in".to_string(),
                );
                let missing_items: Vec<String> = missing_summary
                    .iter()
                    .take(5)
                    .map(|(k, locs)| format!("`{}` -> {}: {}", k, missing_label, locs.join(", ")))
                    .collect();
                let extra = if missing_summary.len() > 5 {
                    let rest = missing_summary.len() - 5;
                    Self::loc_text(
                        language,
                        format!(" (+{rest} kolejnych)"),
                        format!(" (+{rest} weitere)"),
                        format!(" (+{rest} more)"),
                    )
                } else {
                    String::new()
                };

                let reasoning = Self::loc_text(
                    language,
                    format!(
                        "Dodano nowe klucze tłumaczeń w `{}`, lecz nie zaktualizowano wszystkich plików językowych projektu.",
                        source_file
                    ),
                    format!(
                        "Neue Übersetzungsschlüssel wurden in `{}` hinzugefügt, aber nicht in alle anderen Sprachdateien übernommen.",
                        source_file
                    ),
                    format!(
                        "New translation keys were added to `{}`, while sibling locale files in the repository were not updated.",
                        source_file
                    ),
                );
                let comment_body = Self::loc_text(
                    language,
                    format!(
                        "🌍 **Brakujące tłumaczenia w pozostałych językach projektu:**\nDodano nowe klucze w `{}`, ale pominięto je w siostrzanych plikach i18n:\n- {}{}",
                        source_file,
                        missing_items.join("\n- "),
                        extra
                    ),
                    format!(
                        "🌍 **Fehlende Übersetzungen in weiteren Sprachdateien:**\nNeue Schlüssel aus `{}` fehlen in den übrigen i18n-Dateien:\n- {}{}",
                        source_file,
                        missing_items.join("\n- "),
                        extra
                    ),
                    format!(
                        "🌍 **Missing translations in sibling locale files:**\nNew keys added to `{}` are missing from sibling locale files in this PR:\n- {}{}",
                        source_file,
                        missing_items.join("\n- "),
                        extra
                    ),
                );

                comments.push(InlineComment {
                    file_path: source_file.clone(),
                    start_line: first_line,
                    end_line: first_line,
                    category: CommentCategory::I18n,
                    severity: Severity::High,
                    confidence_score: 0.94,
                    cwe_id: None,
                    cve_or_ghsa_id: None,
                    reasoning_chain: reasoning,
                    comment_body,
                    suggested_code_replacement: None,
                    source: FindingSource::Convention,
                });
            }
        }

        comments
    }

    fn is_ui_source_file(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        let is_ui_ext = lower.ends_with(".dart")
            || lower.ends_with(".tsx")
            || lower.ends_with(".jsx")
            || lower.ends_with(".vue")
            || lower.ends_with(".svelte");
        if !is_ui_ext {
            return false;
        }
        !lower.contains("_test.")
            && !lower.contains(".test.")
            && !lower.contains(".spec.")
            && !lower.ends_with(".g.dart")
            && !lower.ends_with(".freezed.dart")
            && !lower.starts_with("test/")
            && !lower.contains("/test/")
            && !lower.contains("/__tests__/")
            && !lower.contains("/l10n/")
            && !lower.contains("/locales/")
            && !lower.contains("/i18n/")
    }

    fn looks_like_user_copy(s: &str) -> bool {
        let trimmed = s.trim();
        if trimmed.len() < 2
            || trimmed.starts_with('/')
            || trimmed.starts_with("http")
            || trimmed.starts_with("assets/")
            || trimmed.starts_with('#')
            || trimmed.contains("{{")
            || trimmed.contains("${")
        {
            return false;
        }
        let alpha_count = trimmed.chars().filter(|c| c.is_alphabetic()).count();
        if alpha_count < 2 {
            return false;
        }
        // Reject technical identifiers such as snake_case without spaces
        if !trimmed.contains(' ')
            && (trimmed.contains('_')
                || trimmed
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
        {
            return false;
        }
        true
    }

    fn line_uses_i18n_helper(line: &str) -> bool {
        I18N_HELPER_REGEX.is_match(line)
    }

    fn check_hardcoded_ui_strings(
        files: &[FileDiff],
        repo_context: Option<&RepoContext>,
        language: &str,
    ) -> Vec<InlineComment> {
        let repo_uses_i18n = repo_context
            .map(|c| !c.i18n_files.is_empty())
            .unwrap_or(false)
            || files
                .iter()
                .any(|f| Self::is_translation_data_file(&f.new_path));

        if !repo_uses_i18n {
            return Vec::new();
        }

        let locale_hint = repo_context
            .and_then(|c| c.i18n_usage_hint.clone())
            .unwrap_or_else(|| "i18n / l10n".to_string());

        let mut comments = Vec::new();

        for f in files {
            if f.is_deleted || !Self::is_ui_source_file(&f.new_path) {
                continue;
            }
            let mut per_file_count = 0usize;
            for hunk in &f.hunks {
                for line in &hunk.lines {
                    if per_file_count >= 3 {
                        break;
                    }
                    if line.origin != '+' || Self::line_uses_i18n_helper(&line.content) {
                        continue;
                    }
                    let text_opt = DART_UI_STRING_REGEX
                        .captures(&line.content)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str().to_string())
                        .or_else(|| {
                            JSX_ATTR_STRING_REGEX
                                .captures(&line.content)
                                .and_then(|c| c.get(1))
                                .map(|m| m.as_str().to_string())
                        })
                        .or_else(|| {
                            JSX_TAG_TEXT_REGEX.find(&line.content).map(|m| {
                                let s = m.as_str();
                                let inner = s.trim_start_matches('>');
                                inner.split("</").next().unwrap_or("").trim().to_string()
                            })
                        });

                    if let Some(literal) = text_opt
                        && Self::looks_like_user_copy(&literal)
                    {
                        per_file_count += 1;
                        let ln = line.new_lineno.unwrap_or(1);
                        let reasoning = Self::loc_text(
                            language,
                            format!(
                                "Repozytorium używa i18n ({}), a nowa linia w UI zawiera tekst wpisany na sztywno: \"{}\".",
                                locale_hint, literal
                            ),
                            format!(
                                "Das Projekt verwendet i18n ({}), aber die neue UI-Zeile enthält einen hartkodierten Text: \"{}\".",
                                locale_hint, literal
                            ),
                            format!(
                                "Repository uses i18n ({}), yet new UI line hardcodes user-visible string \"{}\".",
                                locale_hint, literal
                            ),
                        );
                        let body = Self::loc_text(
                            language,
                            format!(
                                "🌍 **Hardkodowany tekst UI zamiast tłumaczenia i18n:**\nTekst `\"{}\"` został wpisany na sztywno, mimo że projekt korzysta z `{}`. Przenieś go do klucza tłumaczeń dla wszystkich obsługiwanych języków.",
                                literal, locale_hint
                            ),
                            format!(
                                "🌍 **Hartkodierter UI-Text statt i18n-Übersetzung:**\n`\"{}\"` ist fest im Code hinterlegt, obwohl das Projekt `{}` nutzt. Bitte als Übersetzungsschlüssel für alle Sprachen auslagern.",
                                literal, locale_hint
                            ),
                            format!(
                                "🌍 **Hardcoded UI string instead of project i18n:**\n`\"{}\"` is hardcoded even though this repository uses `{}`. Extract it into locale files across all supported languages.",
                                literal, locale_hint
                            ),
                        );
                        comments.push(InlineComment {
                            file_path: f.new_path.clone(),
                            start_line: ln,
                            end_line: ln,
                            category: CommentCategory::I18n,
                            severity: Severity::Medium,
                            confidence_score: 0.86,
                            cwe_id: None,
                            cve_or_ghsa_id: None,
                            reasoning_chain: reasoning,
                            comment_body: body,
                            suggested_code_replacement: None,
                            source: FindingSource::Convention,
                        });
                    }
                }
            }
        }

        comments
    }

    fn is_shared_ui_definition_file(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.contains("/widgets/")
            || lower.contains("/shared/")
            || lower.contains("/components/")
            || lower.contains("/ui/")
            || lower.contains("/common/")
            || lower.contains("/design_system/")
            || lower.starts_with("widgets/")
            || lower.starts_with("components/")
            || Self::is_theme_or_token_file(path)
    }

    fn is_theme_or_token_file(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        lower.contains("theme")
            || lower.contains("color")
            || lower.contains("token")
            || lower.contains("palette")
            || lower.contains("typography")
            || lower.contains("style")
            || lower.contains("tailwind.config")
    }

    fn matching_components<'a>(ctx: &'a RepoContext, keywords: &[&str]) -> Vec<&'a str> {
        ctx.reusable_components
            .iter()
            .filter(|comp| {
                let low = comp.to_ascii_lowercase();
                keywords.iter().any(|kw| low.contains(kw))
            })
            .take(3)
            .map(|s| s.as_str())
            .collect()
    }

    fn check_reusable_components_and_tokens(
        files: &[FileDiff],
        ctx: &RepoContext,
        language: &str,
    ) -> Vec<InlineComment> {
        if ctx.reusable_components.is_empty() && ctx.design_tokens.is_empty() {
            return Vec::new();
        }

        let mut comments = Vec::new();

        for f in files {
            if f.is_deleted || !Self::is_ui_source_file(&f.new_path) {
                continue;
            }
            let in_shared_ui = Self::is_shared_ui_definition_file(&f.new_path);
            let in_theme = Self::is_theme_or_token_file(&f.new_path);
            let mut comp_alerts = 0usize;
            let mut token_alerts = 0usize;

            for hunk in &f.hunks {
                for line in &hunk.lines {
                    if line.origin != '+' {
                        continue;
                    }
                    let txt = &line.content;
                    let ln = line.new_lineno.unwrap_or(1);

                    if !in_shared_ui && comp_alerts < 2 && !ctx.reusable_components.is_empty() {
                        let candidate_match: Option<(&str, Vec<&str>)> = if txt
                            .contains("ElevatedButton(")
                            || txt.contains("TextButton(")
                            || txt.contains("OutlinedButton(")
                            || txt.contains("<button")
                        {
                            let hits = Self::matching_components(ctx, &["button", "btn"]);
                            if hits.is_empty() {
                                None
                            } else {
                                Some(("button", hits))
                            }
                        } else if txt.contains("TextField(")
                            || txt.contains("TextFormField(")
                            || txt.contains("<input")
                        {
                            let hits = Self::matching_components(
                                ctx,
                                &["input", "field", "text_field", "textfield"],
                            );
                            if hits.is_empty() {
                                None
                            } else {
                                Some(("input field", hits))
                            }
                        } else if txt.contains("AlertDialog(") || txt.contains("showDialog(") {
                            let hits =
                                Self::matching_components(ctx, &["dialog", "modal", "sheet"]);
                            if hits.is_empty() {
                                None
                            } else {
                                Some(("dialog/modal", hits))
                            }
                        } else {
                            None
                        };

                        if let Some((primitive_kind, existing)) = candidate_match {
                            comp_alerts += 1;
                            let list = existing.join("`, `");
                            let reasoning = Self::loc_text(
                                language,
                                format!(
                                    "Użyto surowego prymitywu ({}), mimo że repozytorium ma gotowe reużywalne komponenty: `{}`.",
                                    primitive_kind, list
                                ),
                                format!(
                                    "Ein Basis-UI-Element ({}) wird direkt verwendet, obwohl im Projekt wiederverwendbare Komponenten existieren: `{}`.",
                                    primitive_kind, list
                                ),
                                format!(
                                    "Raw UI primitive ({}) used despite existing reusable components in repo: `{}`.",
                                    primitive_kind, list
                                ),
                            );
                            let body = Self::loc_text(
                                language,
                                format!(
                                    "🧩 **Możliwe pominięcie istniejącego komponentu reużywalnego:**\nW tym miejscu użyto surowego elementu UI (`{}`), a w projekcie istnieją już współdzielone komponenty: `{}`. Rozważ ich użycie, aby zachować spójny design system i zachowanie.",
                                    primitive_kind, list
                                ),
                                format!(
                                    "🧩 **Bestehende wiederverwendbare Komponente nutzen:**\nHier wird direkt ein Basis-Element (`{}`) verwendet, obwohl im Repository bereits gemeinsame Komponenten existieren: `{}`.",
                                    primitive_kind, list
                                ),
                                format!(
                                    "🧩 **Consider reusing existing shared UI component:**\nRaw `{}` primitive added here while the repository already defines reusable components: `{}`.",
                                    primitive_kind, list
                                ),
                            );
                            comments.push(InlineComment {
                                file_path: f.new_path.clone(),
                                start_line: ln,
                                end_line: ln,
                                category: CommentCategory::ComponentReuse,
                                severity: Severity::Medium,
                                confidence_score: 0.85,
                                cwe_id: None,
                                cve_or_ghsa_id: None,
                                reasoning_chain: reasoning,
                                comment_body: body,
                                suggested_code_replacement: None,
                                source: FindingSource::Convention,
                            });
                            continue;
                        }
                    }

                    if !in_theme
                        && token_alerts < 1
                        && !ctx.design_tokens.is_empty()
                        && (DART_COLOR_HEX_REGEX.is_match(txt) || CSS_HEX_COLOR_REGEX.is_match(txt))
                    {
                        token_alerts += 1;
                        let tokens = ctx
                            .design_tokens
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("`, `");
                        let reasoning = Self::loc_text(
                            language,
                            format!(
                                "Hardkodowany kolor hex w widoku zamiast tokenów z `{}`.",
                                tokens
                            ),
                            format!(
                                "Hartkodierter Hex-Farbwert statt Design-Tokens aus `{}`.",
                                tokens
                            ),
                            format!(
                                "Hardcoded hex color added outside theme/token files (`{}`).",
                                tokens
                            ),
                        );
                        let body = Self::loc_text(
                            language,
                            format!(
                                "🎨 **Hardkodowany kolor zamiast tokenów designu:**\nW kodzie wpisano kolor na sztywno mimo istniejących plików motywu/tokenów: `{}`. Użyj zdefiniowanej palety projektu.",
                                tokens
                            ),
                            format!(
                                "🎨 **Hartkodierter Farbwert statt Theme-Tokens:**\nBitte Farb-Tokens aus `{}` verwenden, um das Design einheitlich zu halten.",
                                tokens
                            ),
                            format!(
                                "🎨 **Hardcoded color instead of design tokens:**\nUse tokens from the repository theme files (`{}`) instead of inline hex color literals.",
                                tokens
                            ),
                        );
                        comments.push(InlineComment {
                            file_path: f.new_path.clone(),
                            start_line: ln,
                            end_line: ln,
                            category: CommentCategory::ComponentReuse,
                            severity: Severity::Medium,
                            confidence_score: 0.83,
                            cwe_id: None,
                            cve_or_ghsa_id: None,
                            reasoning_chain: reasoning,
                            comment_body: body,
                            suggested_code_replacement: None,
                            source: FindingSource::Convention,
                        });
                    }
                }
            }
        }

        comments
    }

    fn is_presentation_ui_file(path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        if !Self::is_ui_source_file(path) {
            return false;
        }
        // Exclude data/logic layers that live under a similar prefix
        if lower.contains("/repositories/")
            || lower.contains("/repository/")
            || lower.contains("/services/")
            || lower.contains("/service/")
            || lower.contains("/data/")
            || lower.contains("/api/")
            || lower.contains("/bloc/")
            || lower.contains("/cubit/")
            || lower.contains("/providers/")
            || lower.contains("/usecases/")
            || lower.contains("/domain/")
        {
            return false;
        }
        lower.contains("/screens/")
            || lower.contains("/screen/")
            || lower.contains("/pages/")
            || lower.contains("/page/")
            || lower.contains("/views/")
            || lower.contains("/widgets/")
            || lower.contains("/components/")
            || lower.contains("/presentation/")
            || lower.ends_with("_screen.dart")
            || lower.ends_with("_page.dart")
            || lower.ends_with("_view.dart")
            || lower.ends_with(".tsx")
            || lower.ends_with(".jsx")
            || lower.ends_with(".vue")
    }

    fn check_architecture_patterns(
        files: &[FileDiff],
        ctx: &RepoContext,
        language: &str,
    ) -> Vec<InlineComment> {
        let has_layered_pattern = ctx.detected_patterns.iter().any(|p| {
            let low = p.to_ascii_lowercase();
            low.contains("bloc")
                || low.contains("riverpod")
                || low.contains("provider")
                || low.contains("clean architecture")
                || low.contains("repository")
                || low.contains("service")
                || low.contains("api client")
                || low.contains("usecase")
        });
        if !has_layered_pattern {
            return Vec::new();
        }

        let patterns_summary = ctx.detected_patterns.join(", ");
        let mut comments = Vec::new();

        for f in files {
            if f.is_deleted || !Self::is_presentation_ui_file(&f.new_path) {
                continue;
            }
            let mut per_file = 0usize;
            for hunk in &f.hunks {
                for line in &hunk.lines {
                    if line.origin != '+' || per_file >= 2 {
                        break;
                    }
                    let low = line.content.to_ascii_lowercase();
                    let is_direct_io = low.contains("http.get(")
                        || low.contains("http.post(")
                        || low.contains("http.put(")
                        || low.contains("http.delete(")
                        || low.contains("dio().")
                        || low.contains("dio.get(")
                        || low.contains("dio.post(")
                        || low.contains("fetch('http")
                        || low.contains("fetch(\"http")
                        || low.contains("axios.get(")
                        || low.contains("axios.post(")
                        || (low.contains("select ") && low.contains(" from "));

                    if is_direct_io {
                        per_file += 1;
                        let ln = line.new_lineno.unwrap_or(1);
                        let reasoning = Self::loc_text(
                            language,
                            format!(
                                "Bezpośrednie zapytanie sieciowe lub SQL w warstwie prezentacji (`{}`), mimo wykrytych wzorców projektu: {}.",
                                f.new_path, patterns_summary
                            ),
                            format!(
                                "Direkter Netzwerk-/SQL-Aufruf in der Präsentationsschicht (`{}`), obwohl das Projekt diese Muster nutzt: {}.",
                                f.new_path, patterns_summary
                            ),
                            format!(
                                "Direct network/SQL call inside presentation file `{}` despite repository patterns: {}.",
                                f.new_path, patterns_summary
                            ),
                        );
                        let body = Self::loc_text(
                            language,
                            format!(
                                "🏛️ **Naruszenie wzorców architektonicznych ({patterns_summary}):**\nBezpośrednie wywołanie HTTP/SQL w pliku UI (`{}`) omija warstwę danych i zarządzania stanem projektu. Przenieś komunikację do warstwy Repository / Service / BLoC / API Client.",
                                f.new_path
                            ),
                            format!(
                                "🏛️ **Verstoß gegen Architektur-Muster ({patterns_summary}):**\nDirekter HTTP-/SQL-Aufruf in der UI-Datei (`{}`) umgeht die Projektarchitektur. Bitte in Repository / Service / BLoC / API-Client verschieben.",
                                f.new_path
                            ),
                            format!(
                                "🏛️ **Architectural Pattern Violation ({patterns_summary}):**\nDirect HTTP/SQL I/O inside UI component `{}` bypasses the repository's layered architecture. Move data access into the Repository / Service / State layer.",
                                f.new_path
                            ),
                        );
                        comments.push(InlineComment {
                            file_path: f.new_path.clone(),
                            start_line: ln,
                            end_line: ln,
                            category: CommentCategory::ArchitecturePattern,
                            severity: Severity::High,
                            confidence_score: 0.88,
                            cwe_id: None,
                            cve_or_ghsa_id: None,
                            reasoning_chain: reasoning,
                            comment_body: body,
                            suggested_code_replacement: None,
                            source: FindingSource::Convention,
                        });
                    }
                }
            }
        }

        comments
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    fn sample_flutter_ctx() -> RepoContext {
        let mut ctx = RepoContext {
            owner: "org".into(),
            repo: "ejourney_mobile".into(),
            primary_language: Some("Dart".into()),
            ..Default::default()
        };
        ctx.populate_conventions_from_paths(&[
            "lib/l10n/app_en.arb".into(),
            "lib/l10n/app_pl.arb".into(),
            "lib/l10n/app_de.arb".into(),
            "lib/shared/widgets/app_primary_button.dart".into(),
            "lib/shared/widgets/app_text_field.dart".into(),
            "lib/core/theme/app_colors.dart".into(),
            "lib/features/trips/bloc/trip_bloc.dart".into(),
            "lib/data/repositories/trip_repository.dart".into(),
        ]);
        ctx
    }

    #[test]
    fn test_detects_missing_i18n_translations_and_hardcoded_ui_strings() {
        let ctx = sample_flutter_ctx();
        let diff = r#"diff --git a/lib/l10n/app_en.arb b/lib/l10n/app_en.arb
--- a/lib/l10n/app_en.arb
+++ b/lib/l10n/app_en.arb
@@ -10,1 +10,3 @@
   "existing": "Ok",
+  "bookTripTitle": "Book your trip",
+  "@bookTripTitle": { "description": "Button label" }
diff --git a/lib/features/trips/screens/trip_screen.dart b/lib/features/trips/screens/trip_screen.dart
--- a/lib/features/trips/screens/trip_screen.dart
+++ b/lib/features/trips/screens/trip_screen.dart
@@ -20,0 +21,3 @@
+Widget buildTitle() {
+  return const Text('Reserve your seat now');
+}
"#;
        let parsed = DiffParser::parse(diff);
        let findings = ConventionsGuard::analyze_diff(&parsed, Some(&ctx), "pl");
        let i18n_findings: Vec<&InlineComment> = findings
            .iter()
            .filter(|c| c.category == CommentCategory::I18n)
            .collect();
        assert!(i18n_findings.len() >= 2);
        assert!(
            i18n_findings
                .iter()
                .any(|c| c.comment_body.contains("bookTripTitle")
                    && c.comment_body.contains("app_pl.arb"))
        );
        assert!(
            i18n_findings
                .iter()
                .any(|c| c.comment_body.contains("Reserve your seat now"))
        );
    }

    #[test]
    fn test_detects_skipped_reusable_component_tokens_and_architecture_bypass() {
        let ctx = sample_flutter_ctx();
        let diff = r#"diff --git a/lib/features/trips/screens/checkout_screen.dart b/lib/features/trips/screens/checkout_screen.dart
--- a/lib/features/trips/screens/checkout_screen.dart
+++ b/lib/features/trips/screens/checkout_screen.dart
@@ -12,0 +13,5 @@
+ElevatedButton(onPressed: () async {
+  final res = await http.post(Uri.parse('https://api.example.com/pay'));
+}, child: Text(l10n.payNow));
+final c = Color(0xFF123456);
"#;
        let parsed = DiffParser::parse(diff);
        let findings = ConventionsGuard::analyze_diff(&parsed, Some(&ctx), "en");

        assert!(
            findings
                .iter()
                .any(|c| c.category == CommentCategory::ComponentReuse
                    && c.comment_body.contains("app_primary_button"))
        );
        assert!(
            findings
                .iter()
                .any(|c| c.category == CommentCategory::ComponentReuse
                    && c.comment_body.contains("app_colors.dart"))
        );
        assert!(
            findings
                .iter()
                .any(|c| c.category == CommentCategory::ArchitecturePattern)
        );
    }

    #[test]
    fn test_no_false_positives_inside_shared_components_and_theme_files() {
        let ctx = sample_flutter_ctx();
        let diff = r#"diff --git a/lib/shared/widgets/app_primary_button.dart b/lib/shared/widgets/app_primary_button.dart
--- a/lib/shared/widgets/app_primary_button.dart
+++ b/lib/shared/widgets/app_primary_button.dart
@@ -5,0 +6,2 @@
+return ElevatedButton(onPressed: onTap, child: Text(label));
diff --git a/lib/core/theme/app_colors.dart b/lib/core/theme/app_colors.dart
--- a/lib/core/theme/app_colors.dart
+++ b/lib/core/theme/app_colors.dart
@@ -2,0 +3,2 @@
+static const primary = Color(0xFF06B6D4);
diff --git a/lib/data/repositories/trip_repository.dart b/lib/data/repositories/trip_repository.dart
--- a/lib/data/repositories/trip_repository.dart
+++ b/lib/data/repositories/trip_repository.dart
@@ -8,0 +9,2 @@
+final res = await http.get(Uri.parse('/trips'));
"#;
        let parsed = DiffParser::parse(diff);
        let findings = ConventionsGuard::analyze_diff(&parsed, Some(&ctx), "en");
        assert!(findings.is_empty(), "Unexpected findings: {:?}", findings);
    }
}
