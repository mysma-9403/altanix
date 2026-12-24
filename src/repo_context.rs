use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Reprezentuje pełny kontekst architektoniczny i domenowy repozytorium
/// (Altanix Deep Project Intelligence™)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoContext {
    pub owner: String,
    pub repo: String,
    pub description: Option<String>,
    pub primary_language: Option<String>,
    pub topics: Vec<String>,
    pub readme_summary: Option<String>,
    pub custom_guidelines: Option<String>,
    pub manifest_summary: Option<String>,
    pub pr_title: Option<String>,
    pub pr_description: Option<String>,
    #[serde(default)]
    pub i18n_files: Vec<String>,
    #[serde(default)]
    pub i18n_locales: Vec<String>,
    #[serde(default)]
    pub i18n_usage_hint: Option<String>,
    #[serde(default)]
    pub reusable_components: Vec<String>,
    #[serde(default)]
    pub design_tokens: Vec<String>,
    #[serde(default)]
    pub detected_patterns: Vec<String>,
}

impl RepoContext {
    /// Formatuje kontekst architektoniczny jako sekcję wstrzykiwaną do promptów LLM
    pub fn format_for_prompt(&self) -> String {
        let mut out = String::new();
        out.push_str("=================================================================\n");
        out.push_str("🏛️ [PROJECT ARCHITECTURE AND REPOSITORY CONTEXT]\n");
        out.push_str(&format!("Project: {}/{}\n", self.owner, self.repo));

        if let Some(lang) = &self.primary_language {
            out.push_str(&format!("Primary language: {}\n", lang));
        }
        if let Some(desc) = &self.description {
            out.push_str(&format!("Project purpose: {}\n", desc));
        }
        if let Some(title) = &self.pr_title {
            out.push_str(&format!("Pull request title: {}\n", title));
        }
        if let Some(pr_desc) = &self.pr_description {
            out.push_str(&format!(
                "Author's intent from the PR description:\n{}\n",
                pr_desc.trim()
            ));
            out.push_str("⚠️ INTENT VALIDATION: compare the author's declaration with the actual code changes. Report undocumented side changes, broken backward compatibility or promises from the description that the code does not keep as an architectural remark.\n");
        }
        if !self.topics.is_empty() {
            out.push_str(&format!("Keywords / domain: {}\n", self.topics.join(", ")));
        }
        if let Some(manifest) = &self.manifest_summary {
            out.push_str(&format!("Project manifest: {}\n", manifest));
        }
        if let Some(readme) = &self.readme_summary {
            out.push_str("\n--- ARCHITECTURE AND FEATURE SUMMARY (from README.md) ---\n");
            out.push_str(readme.trim());
            out.push('\n');
        }
        if let Some(guidelines) = &self.custom_guidelines {
            out.push_str("\n--- ENGINEERING GUIDELINES AND REPOSITORY INVARIANTS (.altanix.yml / CLAUDE.md / AGENTS.md) ---\n");
            out.push_str(guidelines.trim());
            out.push('\n');
        }
        if !self.i18n_files.is_empty()
            || !self.reusable_components.is_empty()
            || !self.design_tokens.is_empty()
            || !self.detected_patterns.is_empty()
        {
            out.push_str("\n--- [PROJECT CONVENTIONS]: I18N, REUSABLE COMPONENTS AND ARCHITECTURE PATTERNS ---\n");
            if !self.i18n_files.is_empty() {
                let sample_files: Vec<&str> = self
                    .i18n_files
                    .iter()
                    .take(12)
                    .map(|s| s.as_str())
                    .collect();
                out.push_str(&format!(
                    "i18n / translation system (locales: {} | files: {}): {}\n",
                    if self.i18n_locales.is_empty() {
                        "detected".to_string()
                    } else {
                        self.i18n_locales.join(", ")
                    },
                    sample_files.join(", "),
                    self.i18n_usage_hint
                        .as_deref()
                        .unwrap_or("check for missing keys and hard-coded UI text")
                ));
            }
            if !self.reusable_components.is_empty() {
                let sample_comps: Vec<&str> = self
                    .reusable_components
                    .iter()
                    .take(30)
                    .map(|s| s.as_str())
                    .collect();
                out.push_str(&format!(
                    "Existing reusable UI components (use them instead of raw primitives): {}\n",
                    sample_comps.join(", ")
                ));
            }
            if !self.design_tokens.is_empty() {
                out.push_str(&format!(
                    "Theme and design token files (instead of hard-coded hex colours): {}\n",
                    self.design_tokens.join(", ")
                ));
            }
            if !self.detected_patterns.is_empty() {
                out.push_str(&format!(
                    "Detected architecture patterns: {}\n",
                    self.detected_patterns.join(", ")
                ));
            }
        }
        out.push_str("=================================================================\n\n");
        out
    }

    /// Analizuje drzewo ścieżek repozytorium i wypełnia wykryte systemy i18n, komponenty UI oraz wzorce architektoniczne.
    pub fn populate_conventions_from_paths(&mut self, paths: &[String]) {
        use std::collections::BTreeSet;

        let mut i18n_files = BTreeSet::new();
        let mut locales = BTreeSet::new();
        let mut components = BTreeSet::new();
        let mut tokens = BTreeSet::new();
        let mut patterns = BTreeSet::new();

        let mut has_arb = false;
        let mut has_domain = false;
        let mut has_data = false;
        let mut has_presentation = false;
        let mut has_bloc = false;
        let mut has_riverpod = false;
        let mut has_repo_pattern = false;
        let mut has_usecase = false;
        let mut has_service_layer = false;
        let mut has_hooks = false;
        let mut has_api_client = false;

        let known_locales = [
            "en", "pl", "de", "fr", "es", "it", "pt", "nl", "cs", "sk", "uk", "ro", "sv", "no",
            "da", "fi", "ja", "ko", "zh",
        ];

        for raw_path in paths {
            let norm = raw_path.replace('\\', "/");
            let low = norm.to_ascii_lowercase();
            let file_name = norm.rsplit('/').next().unwrap_or(&norm);
            let file_low = file_name.to_ascii_lowercase();

            // 1. Pliki i18n & języki
            let is_locale_dir = low.contains("/locales/")
                || low.contains("/locale/")
                || low.contains("/i18n/")
                || low.contains("/l10n/")
                || low.contains("/translations/")
                || low.contains("/messages/")
                || low.contains("/lang/")
                || low.starts_with("locales/")
                || low.starts_with("i18n/")
                || low.starts_with("l10n/")
                || low.starts_with("translations/")
                || low.starts_with("lang/");

            if file_low.ends_with(".arb") {
                has_arb = true;
                i18n_files.insert(norm.clone());
                let stem = file_low.trim_end_matches(".arb");
                if let Some(loc) = stem.rsplit('_').next() {
                    if (2..=5).contains(&loc.len()) {
                        locales.insert(loc.to_string());
                    }
                }
            } else if is_locale_dir
                && (file_low.ends_with(".json")
                    || file_low.ends_with(".yaml")
                    || file_low.ends_with(".yml")
                    || file_low.ends_with(".ts")
                    || file_low.ends_with(".php"))
            {
                i18n_files.insert(norm.clone());
                let stem = file_low.split('.').next().unwrap_or("");
                if known_locales.contains(&stem) {
                    locales.insert(stem.to_string());
                } else {
                    for seg in low.split('/') {
                        if known_locales.contains(&seg) {
                            locales.insert(seg.to_string());
                        }
                    }
                }
            }

            // 2. Reużywalne komponenty UI
            let is_ui_code = file_low.ends_with(".dart")
                || file_low.ends_with(".tsx")
                || file_low.ends_with(".jsx")
                || file_low.ends_with(".vue")
                || file_low.ends_with(".svelte");
            let is_test_or_gen = file_low.contains("_test.")
                || file_low.contains(".test.")
                || file_low.contains(".spec.")
                || file_low.ends_with(".g.dart")
                || file_low.ends_with(".freezed.dart")
                || file_low.starts_with("index.")
                || low.contains("/test/")
                || low.contains("/__tests__/");

            let in_shared_ui = low.contains("/widgets/")
                || low.contains("/shared/")
                || low.contains("/components/")
                || low.contains("/common/")
                || low.contains("/design_system/")
                || low.contains("/core/ui/")
                || low.starts_with("widgets/")
                || low.starts_with("components/");

            if is_ui_code && !is_test_or_gen && in_shared_ui {
                let stem = file_name.split('.').next().unwrap_or(file_name);
                if stem.len() > 2 && components.len() < 40 {
                    components.insert(norm.clone());
                }
            }

            // 3. Tokeny designu / motyw
            if (file_low.contains("color")
                || file_low.contains("theme")
                || file_low.contains("token")
                || file_low.contains("palette")
                || file_low.contains("typography")
                || file_low.starts_with("tailwind.config"))
                && !is_test_or_gen
                && tokens.len() < 15
            {
                tokens.insert(norm.clone());
            }

            // 4. Wzorce architektoniczne
            if low.contains("/bloc/")
                || file_low.ends_with("_bloc.dart")
                || file_low.ends_with("_cubit.dart")
            {
                has_bloc = true;
            }
            if low.contains("/providers/")
                || file_low.ends_with("_provider.dart")
                || file_low.ends_with("_notifier.dart")
            {
                has_riverpod = true;
            }
            if low.contains("/domain/") {
                has_domain = true;
            }
            if low.contains("/data/") {
                has_data = true;
            }
            if low.contains("/presentation/")
                || low.contains("/screens/")
                || low.contains("/pages/")
                || low.contains("/views/")
            {
                has_presentation = true;
            }
            if low.contains("/repositories/")
                || low.contains("/repository/")
                || file_low.contains("_repository.")
                || file_low.contains("repository.")
            {
                has_repo_pattern = true;
            }
            if low.contains("/usecases/")
                || low.contains("/use_cases/")
                || file_low.contains("_usecase.")
            {
                has_usecase = true;
            }
            if low.contains("/services/")
                || file_low.ends_with("_service.dart")
                || file_low.ends_with(".service.ts")
            {
                has_service_layer = true;
            }
            if low.contains("/hooks/") && (file_low.ends_with(".ts") || file_low.ends_with(".tsx"))
            {
                has_hooks = true;
            }
            if low.contains("/api_client")
                || low.contains("/network/")
                || file_low.contains("api_client")
            {
                has_api_client = true;
            }
        }

        if has_bloc {
            patterns.insert("BLoC / Cubit State Management".to_string());
        }
        if has_riverpod {
            patterns.insert("Riverpod / Provider State Management".to_string());
        }
        if has_domain && has_data && has_presentation {
            patterns.insert("Clean Architecture (domain/data/presentation)".to_string());
        } else if has_domain && has_data {
            patterns.insert("Layered Clean Architecture (domain/data)".to_string());
        }
        if has_repo_pattern {
            patterns.insert("Repository Pattern".to_string());
        }
        if has_usecase {
            patterns.insert("UseCase / Interactor Layer".to_string());
        }
        if has_service_layer {
            patterns.insert("Service Layer".to_string());
        }
        if has_hooks {
            patterns.insert("React Custom Hooks".to_string());
        }
        if has_api_client {
            patterns.insert("Dedicated API Client Layer".to_string());
        }

        self.i18n_files = i18n_files.into_iter().collect();
        self.i18n_locales = locales.into_iter().collect();
        if self.i18n_usage_hint.is_none() && !self.i18n_files.is_empty() {
            self.i18n_usage_hint = Some(if has_arb {
                "Flutter AppLocalizations / ARB (sprawdzaj parytet kluczy w *.arb oraz brakujące context.l10n/AppLocalizations.of)".to_string()
            } else {
                "JSON/YAML/PHP locale files (sprawdzaj spójność kluczy między plikami językowymi oraz t()/i18n)".to_string()
            });
        }
        self.reusable_components = components.into_iter().collect();
        self.design_tokens = tokens.into_iter().collect();
        for p in patterns {
            if !self.detected_patterns.contains(&p) {
                self.detected_patterns.push(p);
            }
        }
    }

    /// Próbuje wykryć kontekst lokalnego repozytorium z bieżącego katalogu roboczego
    pub async fn detect_from_local_dir(dir: &Path) -> Self {
        let mut ctx = Self {
            owner: "local".to_string(),
            repo: dir
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or("project")
                .to_string(),
            ..Default::default()
        };

        // 1. Sprawdź README.md
        let readme_candidates = ["README.md", "readme.md", "README.MD"];
        for candidate in &readme_candidates {
            let readme_path = dir.join(candidate);
            if let Ok(content) = tokio::fs::read_to_string(&readme_path).await {
                let trimmed = content.chars().take(2500).collect::<String>();
                ctx.readme_summary = Some(trimmed);
                break;
            }
        }

        // 2. Sprawdź manifest (Cargo.toml, pubspec.yaml, package.json, composer.json, go.mod)
        let cargo_path = dir.join("Cargo.toml");
        if let Ok(content) = tokio::fs::read_to_string(&cargo_path).await {
            ctx.primary_language = Some("Rust".to_string());
            for line in content.lines() {
                if let Some(desc) = line.strip_prefix("description = ") {
                    ctx.description = Some(desc.trim_matches('"').trim_matches('\'').to_string());
                    break;
                }
            }
        } else if let Ok(content) = tokio::fs::read_to_string(dir.join("pubspec.yaml")).await {
            ctx.primary_language = Some("Dart / Flutter".to_string());
            let mut dep_hints = Vec::new();
            for line in content.lines() {
                let trim = line.trim();
                if let Some(desc) = trim.strip_prefix("description:") {
                    ctx.description =
                        Some(desc.trim().trim_matches('"').trim_matches('\'').to_string());
                }
                if trim.starts_with("flutter_bloc:") {
                    ctx.detected_patterns
                        .push("BLoC / Cubit State Management".to_string());
                    dep_hints.push("flutter_bloc");
                } else if trim.starts_with("flutter_riverpod:") || trim.starts_with("riverpod:") {
                    ctx.detected_patterns
                        .push("Riverpod State Management".to_string());
                    dep_hints.push("riverpod");
                } else if trim.starts_with("provider:") {
                    ctx.detected_patterns
                        .push("Provider State Management".to_string());
                    dep_hints.push("provider");
                } else if trim.starts_with("intl:") || trim.starts_with("easy_localization:") {
                    dep_hints.push(trim.split(':').next().unwrap_or("intl"));
                } else if trim.starts_with("dio:") {
                    dep_hints.push("dio");
                }
            }
            if !dep_hints.is_empty() {
                ctx.manifest_summary =
                    Some(format!("pubspec.yaml packages: {}", dep_hints.join(", ")));
            }
        } else if let Ok(content) = tokio::fs::read_to_string(dir.join("package.json")).await {
            ctx.primary_language = Some("TypeScript/JavaScript".to_string());
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(desc) = v["description"].as_str() {
                    ctx.description = Some(desc.to_string());
                }
            }
        } else if tokio::fs::try_exists(dir.join("composer.json"))
            .await
            .unwrap_or(false)
        {
            ctx.primary_language = Some("PHP".to_string());
        } else if tokio::fs::try_exists(dir.join("go.mod"))
            .await
            .unwrap_or(false)
        {
            ctx.primary_language = Some("Go".to_string());
        }

        // 3. Sprawdź i scal wytyczne inżynierskie (.altanix.yml, CLAUDE.md, AGENTS.md, .cursorrules, itd.)
        let guide_candidates = [
            ".altanix.yml",
            "CLAUDE.md",
            "AGENTS.md",
            ".cursorrules",
            ".github/copilot-instructions.md",
            "ARCHITECTURE.md",
            "CONTRIBUTING.md",
        ];
        let mut merged_guidelines = String::new();
        for candidate in &guide_candidates {
            if merged_guidelines.chars().count() >= 2500 {
                break;
            }
            let guide_path = dir.join(candidate);
            if let Ok(content) = tokio::fs::read_to_string(&guide_path).await {
                let remaining = 2500usize.saturating_sub(merged_guidelines.chars().count());
                let snippet: String = content.chars().take(remaining.min(1200)).collect();
                merged_guidelines.push_str(&format!(
                    "[Plik: {}]\n{}\n\n",
                    candidate,
                    snippet.trim()
                ));
            }
        }
        if !merged_guidelines.is_empty() {
            ctx.custom_guidelines = Some(merged_guidelines);
        }

        // 4. Przeskanuj drzewo plików projektu pod kątem i18n, komponentów UI i wzorców
        let mut collected_paths = Vec::new();
        collect_local_paths(dir, dir, 0, &mut collected_paths);
        if !collected_paths.is_empty() {
            ctx.populate_conventions_from_paths(&collected_paths);
        }

        ctx
    }
}

fn collect_local_paths(root: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > 5 || out.len() >= 1500 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= 1500 {
            break;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                ".git"
                    | "node_modules"
                    | "target"
                    | "build"
                    | ".dart_tool"
                    | "vendor"
                    | ".next"
                    | "dist"
                    | "Pods"
                    | ".gradle"
            ) || name.starts_with('.') && name != ".github"
            {
                continue;
            }
            collect_local_paths(root, &path, depth + 1, out);
        } else if let Ok(rel) = path.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// Pamięć podręczna kontekstu repozytoriów w pamięci RAM (TTL: 1 godzina)
#[derive(Clone)]
pub struct RepoContextCache {
    entries: Arc<RwLock<HashMap<String, (RepoContext, Instant)>>>,
    ttl: Duration,
}

impl RepoContextCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            ttl,
        }
    }

    pub async fn get(&self, key: &str) -> Option<RepoContext> {
        let read = self.entries.read().await;
        if let Some((ctx, timestamp)) = read.get(key) {
            if timestamp.elapsed() < self.ttl {
                return Some(ctx.clone());
            }
        }
        None
    }

    pub async fn insert(&self, key: String, ctx: RepoContext) {
        let mut write = self.entries.write().await;
        write.insert(key, (ctx, Instant::now()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_repo_context_formatting() {
        let ctx = RepoContext {
            owner: "RustSpaceLab".to_string(),
            repo: "xtce-rs".to_string(),
            description: Some("Fast zero-copy XTCE packet decode".to_string()),
            primary_language: Some("Rust".to_string()),
            topics: vec![
                "space".to_string(),
                "telemetry".to_string(),
                "zero-copy".to_string(),
            ],
            readme_summary: Some("xtce-decode uses arena-backed zero-copy IR + &[u8]".to_string()),
            custom_guidelines: Some("Strict zero-allocation policy in decode loops".to_string()),
            manifest_summary: None,
            pr_title: None,
            pr_description: None,
            ..Default::default()
        };

        let formatted = ctx.format_for_prompt();
        assert!(formatted.contains("RustSpaceLab/xtce-rs"));
        assert!(formatted.contains("Fast zero-copy XTCE packet decode"));
        assert!(formatted.contains("Strict zero-allocation policy"));
        assert!(formatted.contains("zero-copy IR + &[u8]"));
    }

    #[test]
    fn test_repo_context_conventions_detection() {
        let mut ctx = RepoContext {
            owner: "org".into(),
            repo: "mobile-app".into(),
            ..Default::default()
        };
        ctx.populate_conventions_from_paths(&[
            "lib/l10n/app_en.arb".into(),
            "lib/l10n/app_pl.arb".into(),
            "lib/l10n/app_de.arb".into(),
            "lib/shared/widgets/app_primary_button.dart".into(),
            "lib/core/theme/app_colors.dart".into(),
            "lib/features/trips/bloc/trip_bloc.dart".into(),
            "lib/features/trips/domain/trip.dart".into(),
            "lib/features/trips/data/repositories/trip_repository.dart".into(),
            "lib/features/trips/presentation/screens/trip_screen.dart".into(),
            "src/locales/en.json".into(),
            "src/components/ui/Button.tsx".into(),
        ]);

        assert!(ctx.i18n_files.iter().any(|p| p.ends_with("app_pl.arb")));
        assert!(ctx.i18n_locales.contains(&"en".to_string()));
        assert!(ctx.i18n_locales.contains(&"pl".to_string()));
        assert!(ctx.i18n_locales.contains(&"de".to_string()));
        assert!(
            ctx.reusable_components
                .iter()
                .any(|c| c.contains("app_primary_button.dart"))
        );
        assert!(
            ctx.reusable_components
                .iter()
                .any(|c| c.contains("Button.tsx"))
        );
        assert!(
            ctx.design_tokens
                .iter()
                .any(|t| t.contains("app_colors.dart"))
        );
        assert!(ctx.detected_patterns.iter().any(|p| p.contains("BLoC")));
        assert!(
            ctx.detected_patterns
                .iter()
                .any(|p| p.contains("Clean Architecture"))
        );
        assert!(
            ctx.detected_patterns
                .iter()
                .any(|p| p.contains("Repository Pattern"))
        );

        let prompt_block = ctx.format_for_prompt();
        assert!(prompt_block.contains("PROJECT CONVENTIONS"));
        assert!(prompt_block.contains("app_primary_button.dart"));
    }

    #[tokio::test]
    async fn test_repo_context_cache() {
        let cache = RepoContextCache::new(Duration::from_secs(60));
        let ctx = RepoContext {
            owner: "org".to_string(),
            repo: "app".to_string(),
            description: Some("Test App".to_string()),
            ..Default::default()
        };

        cache.insert("org/app".to_string(), ctx.clone()).await;
        let cached = cache.get("org/app").await;
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().description.as_deref(), Some("Test App"));
    }
}
