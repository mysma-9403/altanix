//! Deterministic guards that keep the review honest.
//!
//! * [`partition_noise`] drops generated, vendored, binary, minified and lock
//!   files before anything is sent to a model.
//! * [`apply_budget`] enforces a size budget on the diff that reaches the model
//!   and reports exactly which files were left out.
//! * [`LineIndex`] and [`anchor_all`] make sure every inline finding points at a
//!   line that really exists in the new version of the diff. Findings that
//!   cannot be anchored are demoted to file-level notes instead of being lost
//!   (or rejected by the GitHub API, which used to take every other inline
//!   comment down with them).

use crate::diff_parser::{DiffParser, FileDiff};
use crate::models::InlineComment;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::{BTreeMap, BTreeSet};

/// Lock files never carry reviewable logic.
const NOISE_FILE_NAMES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "bun.lock",
    "poetry.lock",
    "Pipfile.lock",
    "pdm.lock",
    "uv.lock",
    "composer.lock",
    "Gemfile.lock",
    "go.sum",
    "flake.lock",
    "pubspec.lock",
    "mix.lock",
    "packages.lock.json",
    "Podfile.lock",
    "gradle.lockfile",
    "deno.lock",
    ".terraform.lock.hcl",
];

/// Binary, bundled or otherwise non-reviewable artefacts (extension without the dot).
const NOISE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "svg", "woff", "woff2", "ttf", "otf", "eot",
    "pdf", "zip", "gz", "tgz", "tar", "7z", "rar", "jar", "war", "class", "pyc", "pyo", "so",
    "dll", "dylib", "exe", "bin", "wasm", "o", "a", "lib", "min.js", "min.css", "map", "snap",
    "lock",
];

/// Directories whose contents are vendored or generated.
const NOISE_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "third_party",
    "third-party",
    "dist",
    "target",
    ".next",
    ".nuxt",
    "__snapshots__",
    ".yarn",
    "coverage",
    "Pods",
    "bower_components",
];

/// File-name fragments typical for generated code.
const GENERATED_MARKERS: &[&str] = &[
    ".generated.",
    "_generated.",
    ".g.dart",
    ".freezed.dart",
    ".pb.go",
    ".pb.rs",
    "_pb2.py",
    "_pb2_grpc.py",
    ".pb.cc",
    ".pb.h",
    ".gen.go",
    ".gen.ts",
    ".d.ts.map",
];

/// Source-like extensions get priority when the diff has to be trimmed.
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "go", "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "java", "kt", "kts", "swift", "c",
    "cc", "cpp", "h", "hpp", "cs", "rb", "php", "dart", "scala", "ex", "exs", "sql", "sh", "bash",
    "ps1", "tf", "vue", "svelte", "m", "mm", "zig", "lua", "pl", "r", "jl",
];

pub const DEFAULT_MAX_DIFF_CHARS: usize = 160_000;
pub const DEFAULT_MAX_SNAP_DISTANCE: usize = 5;
/// GitHub renders very long multi-line suggestions poorly; collapse anything bigger to one line.
const MAX_RANGE_LINES: usize = 60;

/// True when a path points at a file that never carries reviewable logic.
pub fn is_noise_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());

    if NOISE_FILE_NAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(file_name))
    {
        return true;
    }
    if NOISE_EXTENSIONS
        .iter()
        .any(|ext| file_name.ends_with(&format!(".{ext}")))
    {
        return true;
    }
    let segments: Vec<&str> = lower.split('/').collect();
    let dirs = &segments[..segments.len().saturating_sub(1)];
    if dirs
        .iter()
        .any(|d| NOISE_DIRS.iter().any(|n| n.eq_ignore_ascii_case(d)))
    {
        return true;
    }
    GENERATED_MARKERS.iter().any(|m| file_name.contains(m))
}

/// Compiles user supplied ignore patterns (`.altanix.yml` → `ignore:`).
///
/// A trailing slash means "everything below this directory" and a pattern
/// without a slash matches at any depth, so `*.snap` and `fixtures/` behave as
/// people expect from `.gitignore`.
pub fn compile_ignore_globs(patterns: &[String]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let pattern = raw.trim();
        if pattern.is_empty() {
            continue;
        }
        let pattern = if pattern.ends_with('/') {
            format!("{pattern}**")
        } else {
            pattern.to_string()
        };
        builder
            .add(Glob::new(&pattern).map_err(|e| format!("invalid ignore pattern '{raw}': {e}"))?);
        if !pattern.contains('/') {
            builder.add(
                Glob::new(&format!("**/{pattern}"))
                    .map_err(|e| format!("invalid ignore pattern '{raw}': {e}"))?,
            );
        }
    }
    builder.build().map_err(|e| e.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedFile {
    pub path: String,
    pub reason: &'static str,
}

#[derive(Debug, Default)]
pub struct NoisePartition {
    pub reviewable: Vec<FileDiff>,
    pub skipped: Vec<SkippedFile>,
}

/// Splits parsed files into the ones worth reviewing and the ones to skip.
pub fn partition_noise(files: Vec<FileDiff>, ignore: Option<&GlobSet>) -> NoisePartition {
    let mut partition = NoisePartition::default();
    for file in files {
        let path = if file.is_deleted {
            file.old_path.clone()
        } else {
            file.new_path.clone()
        };
        let reason = if file.hunks.is_empty() {
            Some("binary or metadata-only change")
        } else if is_noise_path(&path) {
            Some("generated, vendored, binary or lock file")
        } else if ignore.is_some_and(|g| g.is_match(&path)) {
            Some("matched an ignore pattern from the configuration")
        } else if looks_minified(&file) {
            Some("minified or machine-generated content")
        } else {
            None
        };
        match reason {
            Some(reason) => partition.skipped.push(SkippedFile { path, reason }),
            None => partition.reviewable.push(file),
        }
    }
    partition
}

fn looks_minified(file: &FileDiff) -> bool {
    let mut total = 0usize;
    let mut count = 0usize;
    for hunk in &file.hunks {
        for line in &hunk.lines {
            if line.origin != '+' {
                continue;
            }
            let len = line.content.len();
            if len > 5_000 {
                return true;
            }
            total += len;
            count += 1;
        }
    }
    count >= 3 && total / count > 600
}

#[derive(Debug, Clone, Copy)]
pub struct DiffBudget {
    pub max_chars: usize,
}

impl Default for DiffBudget {
    fn default() -> Self {
        Self {
            max_chars: DEFAULT_MAX_DIFF_CHARS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmittedFile {
    pub path: String,
    pub added: usize,
    pub removed: usize,
}

#[derive(Debug, Default)]
pub struct BudgetedDiff {
    /// Decorated diff text that fits the budget.
    pub text: String,
    /// Files that were left out entirely.
    pub omitted: Vec<OmittedFile>,
    /// True when anything was cut.
    pub truncated: bool,
}

fn is_source_like(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower
        .rsplit('.')
        .next()
        .is_some_and(|ext| SOURCE_EXTENSIONS.contains(&ext))
}

fn priority(file: &FileDiff) -> usize {
    let changed = (file.added_lines() + file.removed_lines()).min(400);
    let bonus = if is_source_like(&file.new_path) {
        1_000
    } else {
        0
    };
    bonus + changed
}

fn truncate_at_char_boundary(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Renders the decorated diff for the model, keeping the most relevant files
/// whole and listing the ones that did not fit.
pub fn apply_budget(files: &[FileDiff], budget: &DiffBudget) -> BudgetedDiff {
    let rendered: Vec<String> = files
        .iter()
        .map(DiffParser::format_decorated_file)
        .collect();
    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by(|a, b| {
        priority(&files[*b])
            .cmp(&priority(&files[*a]))
            .then(a.cmp(b))
    });

    let mut remaining = budget.max_chars;
    let mut included: Vec<usize> = Vec::new();
    let mut partial: Option<String> = None;
    let mut result = BudgetedDiff::default();

    for idx in order {
        let len = rendered[idx].len();
        if len <= remaining {
            included.push(idx);
            remaining -= len;
        } else if included.is_empty() && partial.is_none() && remaining > 200 {
            let head = truncate_at_char_boundary(&rendered[idx], remaining.saturating_sub(200));
            partial = Some(format!(
                "{head}\n  [... remainder of this file omitted by the diff size budget ...]\n"
            ));
            remaining = 0;
            result.truncated = true;
        } else {
            result.omitted.push(OmittedFile {
                path: files[idx].new_path.clone(),
                added: files[idx].added_lines(),
                removed: files[idx].removed_lines(),
            });
            result.truncated = true;
        }
    }

    included.sort_unstable();
    for idx in included {
        result.text.push_str(&rendered[idx]);
    }
    if let Some(partial) = partial {
        result.text.push_str(&partial);
    }
    if !result.omitted.is_empty() {
        result
            .text
            .push_str("\n=== Files omitted from the AI review because of the size budget ===\n");
        for omitted in &result.omitted {
            result.text.push_str(&format!(
                "  {} (+{}/-{})\n",
                omitted.path, omitted.added, omitted.removed
            ));
        }
        result.text.push_str(
            "  Do not comment on these files; deterministic analyzers still cover them.\n",
        );
    }
    result
}

/// Which lines of which files can carry an inline comment.
#[derive(Debug, Default)]
pub struct LineIndex {
    commentable: BTreeMap<String, BTreeSet<usize>>,
    added: BTreeMap<String, BTreeSet<usize>>,
}

impl LineIndex {
    pub fn build(files: &[FileDiff]) -> Self {
        let mut index = Self::default();
        for file in files {
            if file.is_deleted {
                continue;
            }
            let commentable = index.commentable.entry(file.new_path.clone()).or_default();
            let added = index.added.entry(file.new_path.clone()).or_default();
            for hunk in &file.hunks {
                for line in &hunk.lines {
                    if let Some(n) = line.new_lineno {
                        commentable.insert(n);
                        if line.origin == '+' {
                            added.insert(n);
                        }
                    }
                }
            }
        }
        index
    }

    pub fn is_commentable(&self, path: &str, line: usize) -> bool {
        self.commentable
            .get(path)
            .is_some_and(|set| set.contains(&line))
    }

    #[cfg(test)]
    pub fn is_added(&self, path: &str, line: usize) -> bool {
        self.added.get(path).is_some_and(|set| set.contains(&line))
    }

    /// Maps a model-reported path onto a path that is really in the diff.
    pub fn resolve_path(&self, raw: &str) -> Option<String> {
        let normalized = normalize_path(raw);
        if normalized.is_empty() {
            return None;
        }
        let mut candidates: Vec<String> = vec![normalized.clone()];
        for prefix in ["a/", "b/"] {
            if let Some(rest) = normalized.strip_prefix(prefix) {
                candidates.push(rest.to_string());
            }
        }
        for candidate in &candidates {
            if self.commentable.contains_key(candidate) {
                return Some(candidate.clone());
            }
        }
        for candidate in &candidates {
            let suffix: Vec<&String> = self
                .commentable
                .keys()
                .filter(|k| {
                    k.ends_with(&format!("/{candidate}")) || candidate.ends_with(&format!("/{k}"))
                })
                .collect();
            if suffix.len() == 1 {
                return Some(suffix[0].clone());
            }
        }
        let base = normalized.rsplit('/').next().unwrap_or(&normalized);
        let by_base: Vec<&String> = self
            .commentable
            .keys()
            .filter(|k| k.rsplit('/').next() == Some(base))
            .collect();
        if by_base.len() == 1 {
            return Some(by_base[0].clone());
        }
        None
    }

    /// Nearest line that can carry a comment, preferring added lines.
    pub fn nearest_commentable(
        &self,
        path: &str,
        line: usize,
        max_distance: usize,
    ) -> Option<usize> {
        let pick = |set: &BTreeSet<usize>| -> Option<usize> {
            let below = set.range(..=line).next_back().copied();
            let above = set.range(line..).next().copied();
            let mut best: Option<usize> = None;
            for candidate in [below, above].into_iter().flatten() {
                let distance = candidate.abs_diff(line);
                if distance <= max_distance && best.is_none_or(|b| distance < b.abs_diff(line)) {
                    best = Some(candidate);
                }
            }
            best
        };
        if let Some(found) = self.added.get(path).and_then(pick) {
            return Some(found);
        }
        self.commentable.get(path).and_then(pick)
    }
}

/// True for paths that hold tests or specs in the common layouts.
pub fn is_test_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    p.starts_with("test/")
        || p.starts_with("tests/")
        || p.starts_with("spec/")
        || p.contains("/test/")
        || p.contains("/tests/")
        || p.contains("/__tests__/")
        || p.contains("/spec/")
        || p.contains("/testing/")
        || p.contains("/androidtest/")
        || name.starts_with("test_")
        || name.ends_with("_test.go")
        || name.ends_with("_test.py")
        || name.ends_with("_test.rs")
        || name.ends_with("_spec.rb")
        || name.ends_with("test.java")
        || name.ends_with("tests.java")
        || name.ends_with("test.kt")
        || name.ends_with("tests.cs")
        || name.ends_with("test.cs")
        || name.ends_with("test.php")
        || name.contains(".test.")
        || name.contains(".spec.")
}

/// Extensions of files that carry behaviour worth testing.
fn is_source_path(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "rs" | "py"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "go"
            | "java"
            | "kt"
            | "kts"
            | "cs"
            | "php"
            | "rb"
            | "cpp"
            | "cc"
            | "c"
            | "swift"
            | "dart"
            | "scala"
    )
}

/// Minimum number of added source lines before the missing-tests notice fires.
pub const TEST_GAP_MIN_ADDED_LINES: usize = 30;

/// A notice when a change adds a meaningful amount of source code and touches
/// no test file at all. Deterministic, language-agnostic, never a finding.
pub fn test_gap_notice(files: &[FileDiff]) -> Option<String> {
    if files.iter().any(|f| is_test_path(&f.new_path)) {
        return None;
    }
    let (count, added) = files
        .iter()
        .filter(|f| !f.is_deleted && is_source_path(&f.new_path))
        .fold((0usize, 0usize), |(c, a), f| (c + 1, a + f.added_lines()));
    (added >= TEST_GAP_MIN_ADDED_LINES).then(|| {
        format!(
            "{added} line(s) were added across {count} source file(s) without touching any test file; consider covering the new behaviour."
        )
    })
}

/// Normalizes a path reported by a model or taken from a diff header.
pub fn normalize_path(raw: &str) -> String {
    let mut path = raw.trim().replace('\\', "/");
    path = path
        .trim_matches(|c| c == '`' || c == '"' || c == '\'')
        .to_string();
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.to_string();
    }
    path
}

/// Result of anchoring a single comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchorReport {
    pub rerouted: Option<(String, String)>,
    pub snapped: Option<(usize, usize)>,
    pub unanchored: Option<String>,
}

impl AnchorReport {
    #[cfg(test)]
    pub fn is_anchored(&self) -> bool {
        self.unanchored.is_none()
    }
}

/// Moves a comment onto a line that exists in the diff, or explains why it cannot.
pub fn anchor_comment(
    comment: &mut InlineComment,
    index: &LineIndex,
    max_snap: usize,
) -> AnchorReport {
    let mut report = AnchorReport::default();
    let Some(path) = index.resolve_path(&comment.file_path) else {
        report.unanchored = Some(format!(
            "file `{}` is not part of the diff",
            comment.file_path
        ));
        return report;
    };
    if path != comment.file_path {
        report.rerouted = Some((comment.file_path.clone(), path.clone()));
        comment.file_path = path;
    }

    if comment.end_line == 0 {
        comment.end_line = comment.start_line;
    }
    if comment.start_line == 0 {
        comment.start_line = comment.end_line;
    }
    if comment.start_line > comment.end_line {
        std::mem::swap(&mut comment.start_line, &mut comment.end_line);
    }
    if comment.end_line == 0 {
        report.unanchored = Some("the finding has no line number".to_string());
        return report;
    }

    if !index.is_commentable(&comment.file_path, comment.end_line) {
        match index.nearest_commentable(&comment.file_path, comment.end_line, max_snap) {
            Some(line) => {
                report.snapped = Some((comment.end_line, line));
                let shift = line as i64 - comment.end_line as i64;
                comment.end_line = line;
                let new_start = (comment.start_line as i64 + shift).max(1) as usize;
                comment.start_line = new_start.min(comment.end_line);
            }
            None => {
                report.unanchored = Some(format!(
                    "line {} of `{}` is not part of the diff",
                    comment.end_line, comment.file_path
                ));
                return report;
            }
        }
    }

    if comment.start_line < comment.end_line {
        let contiguous = (comment.start_line..=comment.end_line)
            .all(|l| index.is_commentable(&comment.file_path, l));
        if !contiguous || comment.end_line - comment.start_line > MAX_RANGE_LINES {
            comment.start_line = comment.end_line;
        }
    }
    report
}

/// Outcome of anchoring a whole batch of comments.
#[derive(Debug, Default)]
pub struct AnchoringSummary {
    pub anchored: Vec<InlineComment>,
    pub unanchored: Vec<(InlineComment, String)>,
    pub snapped: usize,
    pub rerouted: usize,
}

pub fn anchor_all(
    comments: Vec<InlineComment>,
    index: &LineIndex,
    max_snap: usize,
) -> AnchoringSummary {
    let mut summary = AnchoringSummary::default();
    for mut comment in comments {
        let report = anchor_comment(&mut comment, index, max_snap);
        if report.snapped.is_some() {
            summary.snapped += 1;
        }
        if report.rerouted.is_some() {
            summary.rerouted += 1;
        }
        match report.unanchored {
            Some(reason) => summary.unanchored.push((comment, reason)),
            None => summary.anchored.push(comment),
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gap_notice_fires_only_for_untested_source_changes() {
        fn diff(path: &str, lines: usize) -> String {
            let body: String = (0..lines).map(|i| format!("+let x{i} = {i};\n")).collect();
            format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,{lines} @@\n{body}"
            )
        }
        let big = crate::diff_parser::DiffParser::parse(&diff("src/service.rs", 40));
        assert!(test_gap_notice(&big).unwrap().contains("40 line(s)"));
        let small = crate::diff_parser::DiffParser::parse(&diff("src/service.rs", 10));
        assert!(
            test_gap_notice(&small).is_none(),
            "small changes stay quiet"
        );
        let with_tests = crate::diff_parser::DiffParser::parse(&format!(
            "{}{}",
            diff("src/service.rs", 40),
            diff("tests/service_test.rs", 5)
        ));
        assert!(test_gap_notice(&with_tests).is_none());
        let docs_only = crate::diff_parser::DiffParser::parse(&diff("README.md", 80));
        assert!(test_gap_notice(&docs_only).is_none());
        assert!(is_test_path("app/__tests__/x.test.ts") && is_test_path("pkg/a_test.go"));
        assert!(
            is_test_path("src/main/test/java/AppTest.java")
                && is_test_path("spec/models/user_spec.rb")
        );
        assert!(!is_test_path("src/testimonials.rs") && !is_test_path("src/contest.rs"));
    }
    use crate::models::{CommentCategory, FindingSource, Severity};

    const SAMPLE_DIFF: &str = r#"diff --git a/src/auth.rs b/src/auth.rs
--- a/src/auth.rs
+++ b/src/auth.rs
@@ -10,4 +10,6 @@ pub fn verify(token: &str) -> bool {
     let secret = get_secret();
-    validate(token, secret)
+    let validation = Validation::default();
+    validate(token, secret, &validation)
+    // trailing
 }
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -1,2 +1,3 @@
+name = "x"
+version = "1"
diff --git a/assets/logo.png b/assets/logo.png
Binary files differ
"#;

    fn comment(path: &str, start: usize, end: usize) -> InlineComment {
        InlineComment {
            file_path: path.to_string(),
            start_line: start,
            end_line: end,
            category: CommentCategory::Bug,
            severity: Severity::High,
            confidence_score: 0.9,
            cwe_id: None,
            cve_or_ghsa_id: None,
            reasoning_chain: "r".into(),
            comment_body: "b".into(),
            suggested_code_replacement: None,
            source: FindingSource::Llm,
        }
    }

    #[test]
    fn noise_paths_are_recognized() {
        assert!(is_noise_path("Cargo.lock"));
        assert!(is_noise_path("web/package-lock.json"));
        assert!(is_noise_path("dist/app.min.js"));
        assert!(is_noise_path("node_modules/left-pad/index.js"));
        assert!(is_noise_path("lib/models/user.g.dart"));
        assert!(is_noise_path("docs/diagram.png"));
        assert!(!is_noise_path("src/main.rs"));
        assert!(!is_noise_path("build_tools/release.py"));
        assert!(!is_noise_path("src/locking.rs"));
    }

    #[test]
    fn partition_skips_lockfiles_binaries_and_ignored_globs() {
        let files = DiffParser::parse(SAMPLE_DIFF);
        assert_eq!(files.len(), 3);
        let globs = compile_ignore_globs(&["src/auth.rs".to_string()]).unwrap();
        let partition = partition_noise(files.clone(), Some(&globs));
        assert!(partition.reviewable.is_empty());
        assert_eq!(partition.skipped.len(), 3);

        let partition = partition_noise(files, None);
        assert_eq!(partition.reviewable.len(), 1);
        assert_eq!(partition.reviewable[0].new_path, "src/auth.rs");
        assert!(partition.skipped.iter().any(|s| s.path == "Cargo.lock"));
        assert!(
            partition
                .skipped
                .iter()
                .any(|s| s.path == "assets/logo.png")
        );
    }

    #[test]
    fn ignore_globs_match_at_any_depth_and_directories() {
        let globs = compile_ignore_globs(&["*.snap".to_string(), "fixtures/".to_string()]).unwrap();
        assert!(globs.is_match("tests/__snapshots__/a.snap"));
        assert!(globs.is_match("fixtures/data.json"));
        assert!(!globs.is_match("src/lib.rs"));
        assert!(compile_ignore_globs(&["[".to_string()]).is_err());
    }

    #[test]
    fn budget_keeps_source_files_and_lists_omissions() {
        let files = DiffParser::parse(SAMPLE_DIFF);
        let full = apply_budget(&files, &DiffBudget::default());
        assert!(!full.truncated);
        assert!(full.text.contains("=== File: src/auth.rs ==="));

        let tight = apply_budget(&files, &DiffBudget { max_chars: 300 });
        assert!(tight.truncated);
        assert!(
            tight.text.contains("src/auth.rs"),
            "source file should win the budget"
        );
        assert!(tight.omitted.iter().any(|o| o.path == "Cargo.lock"));
        assert!(tight.text.contains("omitted from the AI review"));
    }

    #[test]
    fn line_index_anchors_snaps_and_demotes() {
        let files = DiffParser::parse(SAMPLE_DIFF);
        let index = LineIndex::build(&files);
        assert!(index.is_commentable("src/auth.rs", 11));
        assert!(index.is_added("src/auth.rs", 12));
        assert!(!index.is_added("src/auth.rs", 10));

        let mut exact = comment("src/auth.rs", 11, 12);
        let report = anchor_comment(&mut exact, &index, DEFAULT_MAX_SNAP_DISTANCE);
        assert!(report.is_anchored());
        assert_eq!((exact.start_line, exact.end_line), (11, 12));

        let mut snapped = comment("b/src/auth.rs", 15, 15);
        let report = anchor_comment(&mut snapped, &index, DEFAULT_MAX_SNAP_DISTANCE);
        assert!(report.is_anchored());
        assert_eq!(snapped.file_path, "src/auth.rs");
        assert_eq!(
            report.snapped,
            Some((15, 13)),
            "added lines are preferred over context lines"
        );
        assert_eq!(snapped.end_line, 13);

        let mut far = comment("src/auth.rs", 400, 400);
        let report = anchor_comment(&mut far, &index, DEFAULT_MAX_SNAP_DISTANCE);
        assert!(!report.is_anchored());

        let mut missing = comment("src/other.rs", 11, 11);
        let report = anchor_comment(&mut missing, &index, DEFAULT_MAX_SNAP_DISTANCE);
        assert!(report.unanchored.unwrap().contains("not part of the diff"));

        let mut by_name = comment("auth.rs", 12, 12);
        let report = anchor_comment(&mut by_name, &index, DEFAULT_MAX_SNAP_DISTANCE);
        assert!(report.is_anchored());
        assert_eq!(by_name.file_path, "src/auth.rs");

        let mut swapped = comment("src/auth.rs", 12, 11);
        anchor_comment(&mut swapped, &index, DEFAULT_MAX_SNAP_DISTANCE);
        assert_eq!((swapped.start_line, swapped.end_line), (11, 12));
    }

    #[test]
    fn anchor_all_separates_anchored_from_unanchored() {
        let files = DiffParser::parse(SAMPLE_DIFF);
        let index = LineIndex::build(&files);
        let summary = anchor_all(
            vec![
                comment("src/auth.rs", 12, 12),
                comment("src/auth.rs", 999, 999),
            ],
            &index,
            DEFAULT_MAX_SNAP_DISTANCE,
        );
        assert_eq!(summary.anchored.len(), 1);
        assert_eq!(summary.unanchored.len(), 1);
    }
}
