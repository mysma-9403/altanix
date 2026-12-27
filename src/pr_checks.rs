//! Deterministic pull request hygiene checks in the spirit of Danger: a size
//! label and a change-size threshold, a title pattern, a minimum description
//! length, a changelog requirement, binary files and oversized additions.
//!
//! Everything runs offline on the parsed diff and the pull request metadata.
//! The outcome feeds the review's notices and the labels applied to the pull
//! request; nothing here blocks a merge on its own.

use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Extensions that count as source code for the changelog requirement.
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "ts", "tsx", "go", "java", "kt", "cs", "php", "rb", "cpp", "c", "swift",
    "dart",
];

/// Extensions of files reported as binary when the diff carries no hunks for them.
const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "gz", "tar", "jar", "exe", "dll",
    "so", "dylib", "wasm", "woff", "woff2", "ttf", "otf", "mp3", "mp4", "mov", "bin", "class",
    "pyc",
];

/// File names listed in full in one notice; the remainder becomes a count.
const MAX_LISTED_FILES: usize = 10;

/// Settings of the hygiene checks (the `pr_checks:` section of `.altanix.yml`).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default)]
pub struct PrChecksConfig {
    /// Apply a `size/XS` to `size/XL` label derived from the number of changed lines.
    pub size_labels: bool,
    /// Add a notice when the change has more changed lines than this; `null` disables it.
    pub max_changed_lines: Option<usize>,
    /// Regular expression the pull request title has to match, for example
    /// `^(feat|fix|docs|chore|refactor|test|perf|ci|build)(\(.+\))?!?: .+`.
    pub title_pattern: Option<String>,
    /// Minimum length of the description in characters; `0` disables the check.
    pub description_min_chars: usize,
    /// Add a notice when source files changed but no changelog file did.
    pub require_changelog: bool,
    /// Add a notice for added files larger than this many bytes. Needs the
    /// file sizes from the checkout; `null` disables it.
    pub max_file_bytes_added: Option<u64>,
    /// Add a notice listing the binary files added or modified by the change.
    pub flag_binary_files: bool,
}

impl Default for PrChecksConfig {
    fn default() -> Self {
        Self {
            size_labels: true,
            max_changed_lines: Some(800),
            title_pattern: None,
            description_min_chars: 0,
            require_changelog: false,
            max_file_bytes_added: Some(1_000_000),
            flag_binary_files: true,
        }
    }
}

/// What the checks know about the pull request.
pub struct PrFacts<'a> {
    pub title: Option<&'a str>,
    pub body: Option<&'a str>,
    pub is_draft: bool,
    pub files: &'a [FileDiff],
    /// Sizes of added files when known (path → bytes), e.g. from the checkout; empty when unknown.
    pub added_file_sizes: &'a HashMap<String, u64>,
}

/// Result of the checks: notices for the review and labels for the pull request.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct PrCheckOutcome {
    /// Human-readable sentences for the review's notices.
    pub notices: Vec<String>,
    /// Labels to apply (`size/*`); empty when size labels are off.
    pub labels: Vec<String>,
    /// Added plus removed lines over the whole diff.
    pub changed_lines: usize,
}

/// Size bucket of a change: XS below 10 changed lines, S below 50, M below
/// 200, L below 500 and XL from 500 on.
pub fn size_label(changed_lines: usize) -> &'static str {
    match changed_lines {
        0..10 => "size/XS",
        10..50 => "size/S",
        50..200 => "size/M",
        200..500 => "size/L",
        _ => "size/XL",
    }
}

/// Runs every enabled check and collects the notices and labels.
pub fn run_pr_checks(config: &PrChecksConfig, facts: &PrFacts<'_>) -> PrCheckOutcome {
    let changed_lines: usize = facts
        .files
        .iter()
        .map(|file| file.added_lines() + file.removed_lines())
        .sum();
    let mut outcome = PrCheckOutcome {
        changed_lines,
        ..PrCheckOutcome::default()
    };

    if config.size_labels {
        outcome.labels.push(size_label(changed_lines).to_string());
    }

    if let Some(max) = config.max_changed_lines
        && changed_lines > max
    {
        outcome.notices.push(format!(
            "This change touches {} across {} (threshold {max}); consider splitting it.",
            plural(changed_lines, "line"),
            plural(facts.files.len(), "file")
        ));
    }

    // Drafts are work in progress: their title and description are not final yet.
    if !facts.is_draft {
        if let Some(pattern) = config
            .title_pattern
            .as_deref()
            .map(str::trim)
            .filter(|pattern| !pattern.is_empty())
        {
            match Regex::new(pattern) {
                Ok(regex) => {
                    let title = facts.title.unwrap_or("").trim();
                    if !regex.is_match(title) {
                        outcome.notices.push(format!(
                            "The pull request title does not match the required pattern `{pattern}`."
                        ));
                    }
                }
                Err(_) => outcome.notices.push(format!(
                    "The configured title_pattern is not a valid regex (`{pattern}`); the title check was skipped."
                )),
            }
        }

        if config.description_min_chars > 0 {
            let length = facts.body.unwrap_or("").trim().chars().count();
            if length < config.description_min_chars {
                let measured = if length == 0 {
                    "empty".to_string()
                } else {
                    format!("{} long", plural(length, "character"))
                };
                outcome.notices.push(format!(
                    "The description is {measured}; a short explanation of the why helps reviewers."
                ));
            }
        }
    }

    if config.require_changelog {
        let source_changed = facts
            .files
            .iter()
            .any(|file| is_source_file(changed_path(file)));
        let changelog_changed = facts
            .files
            .iter()
            .any(|file| is_changelog_file(&file.new_path) || is_changelog_file(&file.old_path));
        if source_changed && !changelog_changed {
            outcome
                .notices
                .push("Source files changed but no CHANGELOG entry was added.".to_string());
        }
    }

    if config.flag_binary_files {
        let binaries: Vec<&str> = facts
            .files
            .iter()
            .filter(|file| !file.is_deleted && is_binary_file(file))
            .map(|file| file.new_path.as_str())
            .collect();
        if !binaries.is_empty() {
            outcome.notices.push(format!(
                "Binary file(s) in the change: {}.",
                list_files(&binaries)
            ));
        }
    }

    if let Some(max) = config.max_file_bytes_added {
        for file in facts.files.iter().filter(|file| !file.is_deleted) {
            if let Some(&size) = facts.added_file_sizes.get(&file.new_path)
                && size > max
            {
                outcome.notices.push(format!(
                    "Added file {} is {} (limit {}); consider Git LFS or leaving it out of the repository.",
                    file.new_path,
                    human_bytes(size),
                    human_bytes(max)
                ));
            }
        }
    }

    outcome
}

/// `1 file`, `14 files`.
fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// Up to [`MAX_LISTED_FILES`] names, then `and N more`.
fn list_files(paths: &[&str]) -> String {
    let mut listed = paths
        .iter()
        .take(MAX_LISTED_FILES)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > MAX_LISTED_FILES {
        listed.push_str(&format!(", and {} more", paths.len() - MAX_LISTED_FILES));
    }
    listed
}

/// Path a change is known by after it is applied; deleted files keep their old path.
fn changed_path(file: &FileDiff) -> &str {
    if file.is_deleted {
        &file.old_path
    } else {
        &file.new_path
    }
}

/// Last path component, whichever separator the diff used.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Lower-case extension without the dot; `None` for dot-files and files without one.
fn extension(path: &str) -> Option<String> {
    file_name(path)
        .rsplit_once('.')
        .filter(|(stem, ext)| !stem.is_empty() && !ext.is_empty())
        .map(|(_, ext)| ext.to_ascii_lowercase())
}

fn is_source_file(path: &str) -> bool {
    extension(path).is_some_and(|ext| SOURCE_EXTENSIONS.contains(&ext.as_str()))
}

/// `CHANGELOG`, `CHANGELOG.md`, `changelog.rst`, `CHANGES.md` or `HISTORY.md`, in any case.
fn is_changelog_file(path: &str) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    name.starts_with("changelog") || name == "changes.md" || name == "history.md"
}

/// The parser keeps no binary flag and drops `Binary files ... differ` lines,
/// so a binary change is a file without hunks whose extension is a known
/// binary type. Mode-only changes and renames of text files stay unflagged.
fn is_binary_file(file: &FileDiff) -> bool {
    file.hunks.is_empty()
        && extension(&file.new_path).is_some_and(|ext| BINARY_EXTENSIONS.contains(&ext.as_str()))
}

/// `512 B`, `1.5 kB`, `2.3 MB`, `1.0 GB`.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "kB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    /// A text file with `added` new lines and `removed` old lines in one hunk.
    fn text_diff(path: &str, added: usize, removed: usize) -> String {
        let mut diff = format!(
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,{removed} +1,{added} @@\n"
        );
        for i in 0..removed {
            diff.push_str(&format!("-old line {i}\n"));
        }
        for i in 0..added {
            diff.push_str(&format!("+new line {i}\n"));
        }
        diff
    }

    /// A binary file the way `git diff` and the GitHub API describe it.
    fn binary_diff(path: &str, status: &str) -> String {
        let mode = match status {
            "added" => "new file mode 100644\n",
            "deleted" => "deleted file mode 100644\n",
            _ => "",
        };
        format!(
            "diff --git a/{path} b/{path}\n{mode}index 0000000..1111111\nBinary files a/{path} and b/{path} differ\n"
        )
    }

    fn parse(parts: &[String]) -> Vec<FileDiff> {
        DiffParser::parse(&parts.concat())
    }

    fn facts<'a>(files: &'a [FileDiff], sizes: &'a HashMap<String, u64>) -> PrFacts<'a> {
        PrFacts {
            title: Some("feat(api): add cursor pagination"),
            body: Some(
                "Adds cursor pagination to the list endpoints because offset paging timed out.",
            ),
            is_draft: false,
            files,
            added_file_sizes: sizes,
        }
    }

    /// Every check off; a test switches on the one it exercises.
    fn quiet() -> PrChecksConfig {
        PrChecksConfig {
            size_labels: false,
            max_changed_lines: None,
            title_pattern: None,
            description_min_chars: 0,
            require_changelog: false,
            max_file_bytes_added: None,
            flag_binary_files: false,
        }
    }

    #[test]
    fn size_buckets_and_label_names() {
        assert_eq!(size_label(0), "size/XS");
        assert_eq!(size_label(9), "size/XS");
        assert_eq!(size_label(10), "size/S");
        assert_eq!(size_label(49), "size/S");
        assert_eq!(size_label(50), "size/M");
        assert_eq!(size_label(199), "size/M");
        assert_eq!(size_label(200), "size/L");
        assert_eq!(size_label(499), "size/L");
        assert_eq!(size_label(500), "size/XL");
        assert_eq!(size_label(10_000), "size/XL");
    }

    #[test]
    fn labels_follow_the_changed_lines_and_can_be_switched_off() {
        let files = parse(&[text_diff("src/a.rs", 20, 5), text_diff("src/b.rs", 4, 1)]);
        let sizes = HashMap::new();

        let outcome = run_pr_checks(&PrChecksConfig::default(), &facts(&files, &sizes));
        assert_eq!(outcome.changed_lines, 30);
        assert_eq!(outcome.labels, vec!["size/S".to_string()]);
        assert!(outcome.notices.is_empty(), "{:?}", outcome.notices);

        let outcome = run_pr_checks(&quiet(), &facts(&files, &sizes));
        assert!(outcome.labels.is_empty());
        assert_eq!(outcome.changed_lines, 30);
    }

    #[test]
    fn oversized_changes_get_a_threshold_notice() {
        let files = parse(&[text_diff("src/a.rs", 20, 5), text_diff("src/b.rs", 4, 1)]);
        let sizes = HashMap::new();

        let config = PrChecksConfig {
            max_changed_lines: Some(20),
            ..quiet()
        };
        assert_eq!(
            run_pr_checks(&config, &facts(&files, &sizes)).notices,
            vec![
                "This change touches 30 lines across 2 files (threshold 20); consider splitting it."
                    .to_string()
            ]
        );

        let config = PrChecksConfig {
            max_changed_lines: Some(30),
            ..quiet()
        };
        assert!(
            run_pr_checks(&config, &facts(&files, &sizes))
                .notices
                .is_empty(),
            "reaching the threshold exactly is fine"
        );
    }

    #[test]
    fn title_pattern_is_enforced_unless_invalid_or_draft() {
        let files = parse(&[text_diff("src/a.rs", 1, 0)]);
        let sizes = HashMap::new();
        let pattern = r"^(feat|fix|docs|chore|refactor|test|perf|ci|build)(\(.+\))?!?: .+";
        let config = PrChecksConfig {
            title_pattern: Some(pattern.to_string()),
            ..quiet()
        };

        assert!(
            run_pr_checks(&config, &facts(&files, &sizes))
                .notices
                .is_empty()
        );

        let bad = PrFacts {
            title: Some("Added pagination"),
            ..facts(&files, &sizes)
        };
        let outcome = run_pr_checks(&config, &bad);
        assert_eq!(outcome.notices.len(), 1);
        assert!(
            outcome.notices[0].starts_with(
                "The pull request title does not match the required pattern `^(feat|fix"
            ),
            "{}",
            outcome.notices[0]
        );

        let missing = PrFacts {
            title: None,
            ..facts(&files, &sizes)
        };
        assert_eq!(
            run_pr_checks(&config, &missing).notices.len(),
            1,
            "a missing title cannot match"
        );

        let draft = PrFacts {
            is_draft: true,
            ..bad
        };
        assert!(
            run_pr_checks(&config, &draft).notices.is_empty(),
            "drafts skip the title check"
        );

        let invalid = PrChecksConfig {
            title_pattern: Some("^(feat|fix".to_string()),
            ..quiet()
        };
        let outcome = run_pr_checks(&invalid, &facts(&files, &sizes));
        assert_eq!(outcome.notices.len(), 1);
        assert!(
            outcome.notices[0].contains("title_pattern is not a valid regex"),
            "{}",
            outcome.notices[0]
        );
    }

    #[test]
    fn short_descriptions_get_a_notice() {
        let files = parse(&[text_diff("src/a.rs", 1, 0)]);
        let sizes = HashMap::new();
        let config = PrChecksConfig {
            description_min_chars: 20,
            ..quiet()
        };

        assert!(
            run_pr_checks(&config, &facts(&files, &sizes))
                .notices
                .is_empty()
        );

        let short = PrFacts {
            body: Some("Fix the bug."),
            ..facts(&files, &sizes)
        };
        assert_eq!(
            run_pr_checks(&config, &short).notices,
            vec![
                "The description is 12 characters long; a short explanation of the why helps reviewers."
                    .to_string()
            ]
        );

        let empty = PrFacts {
            body: None,
            ..facts(&files, &sizes)
        };
        assert_eq!(
            run_pr_checks(&config, &empty).notices,
            vec![
                "The description is empty; a short explanation of the why helps reviewers."
                    .to_string()
            ]
        );

        let draft = PrFacts {
            is_draft: true,
            ..short
        };
        assert!(run_pr_checks(&config, &draft).notices.is_empty());

        assert!(
            run_pr_checks(&quiet(), &short).notices.is_empty(),
            "0 disables the check"
        );
    }

    #[test]
    fn changelog_requirement_looks_for_a_changelog_change() {
        let sizes = HashMap::new();
        let config = PrChecksConfig {
            require_changelog: true,
            ..quiet()
        };

        let without = parse(&[text_diff("src/lib.rs", 3, 1), text_diff("README.md", 2, 0)]);
        assert_eq!(
            run_pr_checks(&config, &facts(&without, &sizes)).notices,
            vec!["Source files changed but no CHANGELOG entry was added.".to_string()]
        );

        let with = parse(&[
            text_diff("src/lib.rs", 3, 1),
            text_diff("CHANGELOG.md", 2, 0),
        ]);
        assert!(
            run_pr_checks(&config, &facts(&with, &sizes))
                .notices
                .is_empty()
        );

        let lower = parse(&[
            text_diff("app/main.py", 3, 1),
            text_diff("docs/changes.md", 1, 0),
        ]);
        assert!(
            run_pr_checks(&config, &facts(&lower, &sizes))
                .notices
                .is_empty()
        );

        let docs_only = parse(&[
            text_diff("README.md", 2, 0),
            text_diff("docs/guide.md", 2, 0),
        ]);
        assert!(
            run_pr_checks(&config, &facts(&docs_only, &sizes))
                .notices
                .is_empty(),
            "no source change, no changelog needed"
        );

        assert!(
            run_pr_checks(&quiet(), &facts(&without, &sizes))
                .notices
                .is_empty(),
            "the check is opt-in"
        );
    }

    #[test]
    fn binary_files_are_listed() {
        let sizes = HashMap::new();
        let files = parse(&[
            binary_diff("assets/logo.png", "added"),
            binary_diff("assets/favicon.ico", "modified"),
            binary_diff("assets/old.jpg", "deleted"),
            text_diff("src/a.rs", 1, 0),
        ]);
        assert_eq!(files.len(), 4);
        assert!(files[0].hunks.is_empty() && files[0].is_new);

        let config = PrChecksConfig {
            flag_binary_files: true,
            ..quiet()
        };
        assert_eq!(
            run_pr_checks(&config, &facts(&files, &sizes)).notices,
            vec!["Binary file(s) in the change: assets/logo.png, assets/favicon.ico.".to_string()]
        );
        assert!(
            run_pr_checks(&quiet(), &facts(&files, &sizes))
                .notices
                .is_empty()
        );

        let mode_only =
            DiffParser::parse("diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n");
        assert!(
            run_pr_checks(&config, &facts(&mode_only, &sizes))
                .notices
                .is_empty(),
            "a text file without hunks is a mode change, not a binary"
        );
    }

    #[test]
    fn long_binary_lists_are_summarised() {
        let paths: Vec<String> = (0..12).map(|i| format!("img/{i}.png")).collect();
        let parts: Vec<String> = paths.iter().map(|p| binary_diff(p, "added")).collect();
        let files = parse(&parts);
        let sizes = HashMap::new();
        let config = PrChecksConfig {
            flag_binary_files: true,
            ..quiet()
        };
        let outcome = run_pr_checks(&config, &facts(&files, &sizes));
        assert!(
            outcome.notices[0].ends_with("img/9.png, and 2 more."),
            "{}",
            outcome.notices[0]
        );
    }

    #[test]
    fn large_added_files_are_reported_from_provided_sizes() {
        let files = parse(&[
            binary_diff("data/model.bin", "added"),
            text_diff("src/big.rs", 5, 0),
            text_diff("src/small.rs", 1, 0),
        ]);
        let sizes: HashMap<String, u64> = [
            ("data/model.bin".to_string(), 12_400_000),
            ("src/big.rs".to_string(), 2_500_000),
            ("src/small.rs".to_string(), 900),
            ("not/in/diff.bin".to_string(), 99_000_000),
        ]
        .into_iter()
        .collect();
        let config = PrChecksConfig {
            max_file_bytes_added: Some(1_000_000),
            ..quiet()
        };

        assert_eq!(
            run_pr_checks(&config, &facts(&files, &sizes)).notices,
            vec![
                "Added file data/model.bin is 12.4 MB (limit 1.0 MB); consider Git LFS or leaving it out of the repository.".to_string(),
                "Added file src/big.rs is 2.5 MB (limit 1.0 MB); consider Git LFS or leaving it out of the repository.".to_string(),
            ]
        );

        let unknown = HashMap::new();
        assert!(
            run_pr_checks(&config, &facts(&files, &unknown))
                .notices
                .is_empty(),
            "no sizes, no notices"
        );
        assert!(
            run_pr_checks(&quiet(), &facts(&files, &sizes))
                .notices
                .is_empty(),
            "null disables the check"
        );
    }

    #[test]
    fn defaults_apply_to_missing_config_keys() {
        let config: PrChecksConfig =
            serde_yaml_ng::from_str("title_pattern: '^feat'\nmax_changed_lines: null\n").unwrap();
        assert_eq!(config.title_pattern.as_deref(), Some("^feat"));
        assert_eq!(config.max_changed_lines, None);
        assert!(config.size_labels);
        assert_eq!(config.max_file_bytes_added, Some(1_000_000));
        assert!(config.flag_binary_files);
        assert!(!config.require_changelog);
        assert_eq!(config.description_min_chars, 0);

        let defaults = PrChecksConfig::default();
        assert_eq!(defaults.max_changed_lines, Some(800));
        assert_eq!(
            serde_yaml_ng::from_str::<PrChecksConfig>("{}").unwrap(),
            defaults
        );
    }

    #[test]
    fn human_sizes_read_naturally() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1_500), "1.5 kB");
        assert_eq!(human_bytes(1_000_000), "1.0 MB");
        assert_eq!(human_bytes(2_300_000_000), "2.3 GB");
    }
}
