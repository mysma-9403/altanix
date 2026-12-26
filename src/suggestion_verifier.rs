//! Syntax verification of code suggestions before they are published.
//!
//! A GitHub "suggestion" block replaces lines `start_line..=end_line` of a
//! file. On the user's CI runner the repository is checked out and the language
//! toolchains are usually installed, so before publishing we apply the
//! suggestion to a *copy* of the file in a temporary directory and ask the
//! language's own syntax checker (`rustfmt`, `python3 -m py_compile`,
//! `node --check`, ...) whether the result still parses.
//!
//! Guarantees: the repository is never modified, nothing panics, every tool
//! invocation is bounded by [`CHECK_TIMEOUT`], and when no checker is available
//! the verdict is [`SuggestionVerdict::NotChecked`] rather than a guess.

use serde::Serialize;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Upper bound for a single syntax-checker invocation.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
/// Interval between `try_wait` polls while a checker is running.
const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Maximum number of output lines kept in [`SuggestionCheck::detail`].
const DETAIL_MAX_LINES: usize = 6;
/// Maximum length of [`SuggestionCheck::detail`], in characters.
const DETAIL_MAX_CHARS: usize = 600;
/// Captured tool output beyond this many bytes is ignored.
const OUTPUT_CAP_BYTES: u64 = 256 * 1024;

const RUSTFMT_ARGS: &[&str] = &["--edition", "2024", "--check"];
const PY_COMPILE_ARGS: &[&str] = &["-m", "py_compile"];
const NODE_CHECK_ARGS: &[&str] = &["--check"];
const RUBY_CHECK_ARGS: &[&str] = &["-c"];
const PHP_LINT_ARGS: &[&str] = &["-l"];
const GOFMT_ARGS: &[&str] = &["-e"];

/// Outcome of a syntax check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SuggestionVerdict {
    /// The file still parses with the suggestion applied.
    Valid,
    /// The syntax checker rejected the patched file.
    Invalid,
    /// No verdict: unknown language, tool not installed, file unavailable or timeout.
    NotChecked,
}

/// Result of [`check_suggestion`].
#[derive(Debug, Clone, Serialize)]
pub struct SuggestionCheck {
    pub verdict: SuggestionVerdict,
    /// Tool that produced the verdict, e.g. "rustfmt", "python3 -m py_compile"; None when not checked.
    pub tool: Option<String>,
    /// First lines of the tool's error output when Invalid; why it was skipped when NotChecked.
    pub detail: Option<String>,
}

impl SuggestionCheck {
    fn valid(tool: String) -> Self {
        Self {
            verdict: SuggestionVerdict::Valid,
            tool: Some(tool),
            detail: None,
        }
    }

    fn invalid(tool: String, detail: String) -> Self {
        Self {
            verdict: SuggestionVerdict::Invalid,
            tool: Some(tool),
            detail: Some(detail),
        }
    }

    fn not_checked(detail: impl Into<String>) -> Self {
        Self {
            verdict: SuggestionVerdict::NotChecked,
            tool: None,
            detail: Some(detail.into()),
        }
    }
}

/// Pure helper: replaces lines `start_line..=end_line` (1-based, inclusive) of `original` with `suggestion`.
/// Preserves the file's line ending style (CRLF or LF) and a trailing newline if the original had one.
/// Out-of-range lines clamp to the file; an empty suggestion deletes the range.
///
/// Clamping: `start_line` is limited to `1..=line_count` and `end_line` to
/// `start_line..=line_count`, so a range entirely past the end replaces the last
/// line and an inverted range replaces the single line `start_line`. One trailing
/// newline of `suggestion` is not an extra line (`"x\n"` is the single line `x`),
/// while a suggestion consisting of just a newline inserts one blank line.
pub fn apply_suggestion(
    original: &str,
    start_line: usize,
    end_line: usize,
    suggestion: &str,
) -> String {
    let newline = if uses_crlf(original) { "\r\n" } else { "\n" };
    let trailing_newline = original.ends_with('\n');

    let mut lines = split_lines(original);
    let replacement = if suggestion.is_empty() {
        Vec::new()
    } else {
        split_lines(suggestion)
    };
    let (start, end) = clamp_range(start_line, end_line, lines.len());
    lines.splice(start..end, replacement);

    if lines.is_empty() {
        return String::new();
    }
    let mut patched = lines.join(newline);
    if trailing_newline {
        patched.push_str(newline);
    }
    patched
}

/// CRLF wins when it is the majority line ending (a stray `\r\n` does not flip an LF file).
fn uses_crlf(text: &str) -> bool {
    let crlf = text.matches("\r\n").count();
    crlf > 0 && crlf * 2 >= text.matches('\n').count()
}

/// Splits into lines without terminators; one trailing newline does not produce an extra empty line.
fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    let body = body.strip_suffix('\r').unwrap_or(body);
    body.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect()
}

/// Converts a 1-based inclusive line range into 0-based `start..end` indices clamped to `total` lines.
fn clamp_range(start_line: usize, end_line: usize, total: usize) -> (usize, usize) {
    if total == 0 {
        return (0, 0);
    }
    // `total >= 1` here and `start + 1 <= total`, so neither clamp can panic.
    let start = start_line.clamp(1, total) - 1;
    let end = end_line.clamp(start + 1, total);
    (start, end)
}

/// The checker command for a file extension, if we know one: (program, args before the file path).
///
/// A leading dot and upper-case letters are accepted (`".PY"` works like `"py"`).
pub fn checker_for_extension(ext: &str) -> Option<(&'static str, &'static [&'static str])> {
    let normalized = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    match normalized.as_str() {
        "rs" => Some(("rustfmt", RUSTFMT_ARGS)),
        "py" => Some(("python3", PY_COMPILE_ARGS)),
        "js" | "mjs" | "cjs" => Some(("node", NODE_CHECK_ARGS)),
        "rb" => Some(("ruby", RUBY_CHECK_ARGS)),
        "php" => Some(("php", PHP_LINT_ARGS)),
        "go" => Some(("gofmt", GOFMT_ARGS)),
        _ => None,
    }
}

/// Applies the suggestion to a copy of `repo_root/file_path` in a temporary directory (same file name
/// and extension, so tools pick the right language) and runs the syntax checker for the extension.
///
/// Never modifies the repository and never panics; the checker is killed after [`CHECK_TIMEOUT`].
pub fn check_suggestion(
    repo_root: &Path,
    file_path: &str,
    start_line: usize,
    end_line: usize,
    suggestion: &str,
) -> SuggestionCheck {
    let relative = Path::new(file_path);
    let Some(file_name) = relative.file_name().and_then(|name| name.to_str()) else {
        return SuggestionCheck::not_checked("file path has no file name");
    };
    let Some(ext) = relative.extension().and_then(|ext| ext.to_str()) else {
        return SuggestionCheck::not_checked(format!(
            "no syntax checker for `{file_name}` (no file extension)"
        ));
    };
    let Some((program, args)) = checker_for_extension(ext) else {
        return SuggestionCheck::not_checked(format!("no syntax checker for .{ext}"));
    };
    let tool = describe_tool(program, args);

    if !is_safe_relative_path(file_path) {
        return SuggestionCheck::not_checked("file not available in the checkout");
    }
    // `read_to_string` also fails for files that are not valid UTF-8.
    let Ok(original) = fs::read_to_string(repo_root.join(relative)) else {
        return SuggestionCheck::not_checked("file not available in the checkout");
    };
    let original = original.strip_prefix('\u{feff}').unwrap_or(&original);
    let patched = apply_suggestion(original, start_line, end_line, suggestion);

    let Some(workspace) = Workspace::create() else {
        return SuggestionCheck::not_checked("could not create a temporary directory");
    };
    if fs::write(workspace.dir.join(file_name), &patched).is_err() {
        return SuggestionCheck::not_checked("could not write the temporary copy");
    }
    prepare_context(
        &workspace.dir,
        repo_root,
        relative,
        &ext.to_ascii_lowercase(),
        &patched,
    );

    let outcome = run_checker(program, args, file_name, &workspace.dir);
    interpret(program, tool, outcome)
}

/// Human-readable tool name: the program and its fixed arguments.
fn describe_tool(program: &str, args: &[&str]) -> String {
    std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A relative path made only of normal components (no root, no drive prefix, no `..`).
fn is_safe_relative_path(path: &str) -> bool {
    if path.trim().is_empty() || (cfg!(not(windows)) && path.contains('\\')) {
        return false;
    }
    let mut has_component = false;
    for component in Path::new(path).components() {
        match component {
            Component::Normal(_) => has_component = true,
            Component::CurDir => {}
            _ => return false,
        }
    }
    has_component
}

/// Gives the checker the surrounding context some tools need.
fn prepare_context(workdir: &Path, repo_root: &Path, file_path: &Path, ext: &str, patched: &str) {
    match ext {
        "rs" => {
            let file_name = file_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            create_rust_module_stubs(workdir, file_name, patched);
        }
        "js" | "mjs" | "cjs" => copy_package_type(workdir, repo_root, file_path),
        _ => {}
    }
}

/// rustfmt treats a file given on the command line as a crate root and refuses to run when an
/// out-of-line `mod foo;` has no `foo.rs` next to it; stub files keep it going.
fn create_rust_module_stubs(workdir: &Path, file_name: &str, source: &str) {
    for module in source.lines().filter_map(out_of_line_module) {
        let stub_name = format!("{module}.rs");
        if stub_name == file_name {
            continue;
        }
        let stub = workdir.join(stub_name);
        if !stub.exists() {
            // rustfmt wants even an empty file to end with a newline.
            let _ = fs::write(stub, "\n");
        }
    }
}

/// Returns the module name when `line` is an out-of-line module declaration such as `pub(crate) mod foo;`.
fn out_of_line_module(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    while let Some(after_attr) = rest.strip_prefix("#[") {
        let close = after_attr.find(']')?;
        rest = after_attr[close + 1..].trim_start();
    }
    if let Some(after_pub) = rest.strip_prefix("pub") {
        rest = after_pub.trim_start();
        if let Some(after_paren) = rest.strip_prefix('(') {
            let close = after_paren.find(')')?;
            rest = after_paren[close + 1..].trim_start();
        }
    }
    let after_mod = rest.strip_prefix("mod")?;
    if !after_mod.starts_with(char::is_whitespace) {
        return None;
    }
    let after_mod = after_mod.trim_start();
    let name_len = after_mod
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(after_mod.len());
    let name = &after_mod[..name_len];
    if name.is_empty() || !after_mod[name_len..].trim_start().starts_with(';') {
        return None;
    }
    Some(name)
}

/// `node --check` decides between CommonJS and ES modules from the nearest `package.json`;
/// mirror its `"type"` field next to the temporary copy so the verdict matches the real project.
fn copy_package_type(workdir: &Path, repo_root: &Path, file_path: &Path) {
    let mut dir = file_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    loop {
        let candidate = repo_root.join(&dir).join("package.json");
        if let Ok(text) = fs::read_to_string(&candidate) {
            // The nearest package.json wins even without a "type" field (CommonJS by default).
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
                && let Some(kind) = json.get("type").and_then(serde_json::Value::as_str)
            {
                let _ = fs::write(
                    workdir.join("package.json"),
                    serde_json::json!({ "type": kind }).to_string(),
                );
            }
            return;
        }
        if !dir.pop() {
            return;
        }
    }
}

/// Unique temporary directory under `std::env::temp_dir()`, removed on drop.
struct Workspace {
    dir: PathBuf,
}

static WORKSPACE_SEQ: AtomicU64 = AtomicU64::new(0);

impl Workspace {
    fn create() -> Option<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..8 {
            let seq = WORKSPACE_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let dir = base.join(format!("altanix-verify-{pid}-{seq}-{nanos}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Some(Self { dir }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// How a checker invocation ended.
enum Outcome {
    Finished {
        status: ExitStatus,
        stdout: String,
        stderr: String,
    },
    TimedOut,
    NotInstalled,
    Failed(String),
}

/// Runs `program args file_name` inside `workdir`, capturing stdout and stderr into files there
/// (so a chatty tool can never block on a full pipe) and killing it after [`CHECK_TIMEOUT`].
fn run_checker(program: &str, args: &[&str], file_name: &str, workdir: &Path) -> Outcome {
    let stdout_path = workdir.join(".altanix-stdout.log");
    let stderr_path = workdir.join(".altanix-stderr.log");
    let (Ok(stdout_file), Ok(stderr_file)) =
        (File::create(&stdout_path), File::create(&stderr_path))
    else {
        return Outcome::Failed("could not capture the checker output".to_string());
    };

    let mut child = match Command::new(program)
        .args(args)
        .arg(file_name)
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == ErrorKind::NotFound => return Outcome::NotInstalled,
        Err(e) => return Outcome::Failed(format!("failed to start {program}: {e}")),
    };

    let deadline = Instant::now() + CHECK_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Outcome::Finished {
                    status,
                    stdout: read_capped(&stdout_path),
                    stderr: read_capped(&stderr_path),
                };
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::TimedOut;
            }
            Ok(None) => std::thread::sleep(POLL_INTERVAL),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::Failed(format!("failed to wait for {program}: {e}"));
            }
        }
    }
}

/// Reads at most [`OUTPUT_CAP_BYTES`] of a capture file; missing or unreadable files read as empty.
fn read_capped(path: &Path) -> String {
    let mut buf = Vec::new();
    if let Ok(file) = File::open(path) {
        let _ = file.take(OUTPUT_CAP_BYTES).read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Turns the checker's exit status and output into a verdict.
fn interpret(program: &str, tool: String, outcome: Outcome) -> SuggestionCheck {
    match outcome {
        Outcome::NotInstalled => SuggestionCheck::not_checked(format!("{program} not installed")),
        Outcome::TimedOut => SuggestionCheck::not_checked("timed out"),
        Outcome::Failed(reason) => SuggestionCheck::not_checked(reason),
        Outcome::Finished {
            status,
            stdout,
            stderr,
        } => {
            if status.success() {
                return SuggestionCheck::valid(tool);
            }
            if program == "rustfmt" {
                // rustfmt exits 1 both for parse errors (reported on stderr) and for mere
                // formatting differences (a diff on stdout); only the former is a syntax problem.
                let lowered = stderr.to_ascii_lowercase();
                if lowered.contains("is not installed for the toolchain") {
                    // A rustup proxy without the rustfmt component.
                    return SuggestionCheck::not_checked(format!("{program} not installed"));
                }
                if lowered.contains("failed to resolve mod") {
                    return SuggestionCheck::not_checked(
                        "rustfmt could not resolve a module declaration in the file",
                    );
                }
                if !lowered.contains("error") {
                    return SuggestionCheck::valid(tool);
                }
            }
            let output = if stderr.trim().is_empty() {
                stdout
            } else {
                stderr
            };
            let mut detail = summarize(&output);
            if detail.is_empty() {
                detail = format!("{tool} failed with {status}");
            }
            SuggestionCheck::invalid(tool, detail)
        }
    }
}

/// First non-empty lines of a tool's output, bounded in lines and characters.
fn summarize(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .take(DETAIL_MAX_LINES)
        .collect();
    truncate_chars(&lines.join("\n"), DETAIL_MAX_CHARS)
}

/// Keeps the first `max` characters, marking the cut with an ellipsis.
fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((idx, _)) => format!("{}…", &text[..idx]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_available(program: &str, args: &[&str]) -> bool {
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn repo_with(file: &str, content: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(file);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent dir");
        }
        fs::write(path, content).expect("write fixture");
        dir
    }

    #[test]
    fn apply_replaces_a_single_lf_line() {
        assert_eq!(apply_suggestion("a\nb\nc\n", 2, 2, "B"), "a\nB\nc\n");
    }

    #[test]
    fn apply_replaces_a_range_with_a_multiline_suggestion() {
        assert_eq!(
            apply_suggestion("a\nb\nc\nd\n", 2, 3, "x\ny\nz\n"),
            "a\nx\ny\nz\nd\n"
        );
    }

    #[test]
    fn apply_preserves_crlf_line_endings() {
        assert_eq!(
            apply_suggestion("a\r\nb\r\nc\r\n", 2, 3, "X\nY"),
            "a\r\nX\r\nY\r\n"
        );
    }

    #[test]
    fn apply_normalizes_crlf_suggestions_for_lf_files() {
        assert_eq!(apply_suggestion("a\nb\n", 1, 1, "X\r\nY\r\n"), "X\nY\nb\n");
    }

    #[test]
    fn apply_empty_suggestion_deletes_the_range() {
        assert_eq!(apply_suggestion("a\nb\nc\n", 2, 3, ""), "a\n");
        assert_eq!(apply_suggestion("a\n", 1, 1, ""), "");
    }

    #[test]
    fn apply_blank_line_suggestion_is_not_a_deletion() {
        assert_eq!(apply_suggestion("a\nb\n", 1, 1, "\n"), "\nb\n");
    }

    #[test]
    fn apply_keeps_a_missing_trailing_newline() {
        assert_eq!(apply_suggestion("a\nb", 2, 2, "X"), "a\nX");
        assert_eq!(apply_suggestion("a\nb", 1, 1, "X\n"), "X\nb");
    }

    #[test]
    fn apply_clamps_out_of_range_lines() {
        assert_eq!(apply_suggestion("a\nb\n", 0, 99, "X"), "X\n");
        // entirely past the end: the last line is replaced
        assert_eq!(apply_suggestion("a\nb\n", 5, 9, "X"), "a\nX\n");
        // inverted range: the single line `start_line` is replaced
        assert_eq!(apply_suggestion("a\nb\nc\n", 3, 1, "X"), "a\nb\nX\n");
    }

    #[test]
    fn apply_on_an_empty_file_inserts_the_suggestion() {
        assert_eq!(apply_suggestion("", 1, 1, "X"), "X");
        assert_eq!(apply_suggestion("", 3, 7, ""), "");
    }

    #[test]
    fn checker_mapping_covers_known_languages_only() {
        assert_eq!(checker_for_extension("rs"), Some(("rustfmt", RUSTFMT_ARGS)));
        assert_eq!(
            checker_for_extension("py"),
            Some(("python3", PY_COMPILE_ARGS))
        );
        for js in ["js", "mjs", "cjs"] {
            assert_eq!(checker_for_extension(js), Some(("node", NODE_CHECK_ARGS)));
        }
        assert_eq!(checker_for_extension("rb"), Some(("ruby", RUBY_CHECK_ARGS)));
        assert_eq!(checker_for_extension("php"), Some(("php", PHP_LINT_ARGS)));
        assert_eq!(checker_for_extension("go"), Some(("gofmt", GOFMT_ARGS)));
        assert_eq!(checker_for_extension(".PY"), checker_for_extension("py"));
        for unsupported in [
            "ts", "tsx", "java", "kt", "cs", "cpp", "c", "h", "dart", "toml", "",
        ] {
            assert_eq!(checker_for_extension(unsupported), None, "{unsupported}");
        }
    }

    #[test]
    fn describe_tool_joins_program_and_arguments() {
        assert_eq!(
            describe_tool("python3", PY_COMPILE_ARGS),
            "python3 -m py_compile"
        );
        assert_eq!(
            describe_tool("rustfmt", RUSTFMT_ARGS),
            "rustfmt --edition 2024 --check"
        );
    }

    #[test]
    fn unknown_extension_is_not_checked() {
        let repo = repo_with("App.kt", "fun main() {}\n");
        let check = check_suggestion(repo.path(), "App.kt", 1, 1, "fun main() { }");
        assert_eq!(check.verdict, SuggestionVerdict::NotChecked);
        assert_eq!(check.tool, None);
        assert_eq!(check.detail.as_deref(), Some("no syntax checker for .kt"));
    }

    #[test]
    fn missing_or_escaping_files_are_not_checked() {
        let repo = tempfile::tempdir().expect("temp dir");
        let missing = check_suggestion(repo.path(), "src/missing.py", 1, 1, "x = 1");
        assert_eq!(missing.verdict, SuggestionVerdict::NotChecked);
        assert_eq!(
            missing.detail.as_deref(),
            Some("file not available in the checkout")
        );
        let escaping = check_suggestion(repo.path(), "../outside.py", 1, 1, "x = 1");
        assert_eq!(escaping.verdict, SuggestionVerdict::NotChecked);
        assert_eq!(
            escaping.detail.as_deref(),
            Some("file not available in the checkout")
        );
    }

    #[test]
    fn safe_relative_paths_are_recognized() {
        assert!(is_safe_relative_path("src/main.rs"));
        assert!(is_safe_relative_path("./src/main.rs"));
        assert!(!is_safe_relative_path(""));
        assert!(!is_safe_relative_path("/etc/passwd"));
        assert!(!is_safe_relative_path("../x.py"));
        assert!(!is_safe_relative_path("src/../../x.py"));
    }

    #[test]
    fn python_suggestions_end_to_end() {
        let repo = repo_with("app.py", "def f():\n    return 1\n");
        let valid = check_suggestion(repo.path(), "app.py", 2, 2, "    return 2");
        if !tool_available("python3", &["--version"]) {
            assert_eq!(valid.verdict, SuggestionVerdict::NotChecked, "{valid:?}");
            return;
        }
        assert_eq!(valid.verdict, SuggestionVerdict::Valid, "{valid:?}");
        assert_eq!(valid.tool.as_deref(), Some("python3 -m py_compile"));
        assert_eq!(valid.detail, None);

        let invalid = check_suggestion(repo.path(), "app.py", 2, 2, "    return (");
        assert_eq!(invalid.verdict, SuggestionVerdict::Invalid, "{invalid:?}");
        assert_eq!(invalid.tool.as_deref(), Some("python3 -m py_compile"));
        assert!(
            invalid
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("line 2")),
            "{invalid:?}"
        );

        // The checkout itself is untouched.
        assert_eq!(
            fs::read_to_string(repo.path().join("app.py")).expect("fixture"),
            "def f():\n    return 1\n"
        );
    }

    #[test]
    fn utf8_bom_does_not_break_the_check() {
        let repo = repo_with("bom.py", "\u{feff}def f():\n    return 1\n");
        let check = check_suggestion(repo.path(), "bom.py", 2, 2, "    return 2");
        let expected = if tool_available("python3", &["--version"]) {
            SuggestionVerdict::Valid
        } else {
            SuggestionVerdict::NotChecked
        };
        assert_eq!(check.verdict, expected, "{check:?}");
    }

    #[test]
    fn javascript_suggestions_end_to_end() {
        let repo = repo_with("src/index.js", "function add(a, b) {\n  return a + b;\n}\n");
        let valid = check_suggestion(repo.path(), "src/index.js", 2, 2, "  return a - b;");
        if !tool_available("node", &["--version"]) {
            assert_eq!(valid.verdict, SuggestionVerdict::NotChecked, "{valid:?}");
            return;
        }
        assert_eq!(valid.verdict, SuggestionVerdict::Valid, "{valid:?}");
        assert_eq!(valid.tool.as_deref(), Some("node --check"));

        let invalid = check_suggestion(repo.path(), "src/index.js", 2, 2, "  return a +;");
        assert_eq!(invalid.verdict, SuggestionVerdict::Invalid, "{invalid:?}");
        assert!(
            invalid
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("SyntaxError")),
            "{invalid:?}"
        );
    }

    #[test]
    fn javascript_module_type_follows_the_nearest_package_json() {
        let repo = repo_with("lib/esm.js", "import fs from 'fs';\nexport const x = 1;\n");
        fs::write(repo.path().join("package.json"), "{\"type\": \"module\"}\n").expect("package");
        let check = check_suggestion(repo.path(), "lib/esm.js", 2, 2, "export const x = 2;");
        let expected = if tool_available("node", &["--version"]) {
            SuggestionVerdict::Valid
        } else {
            SuggestionVerdict::NotChecked
        };
        assert_eq!(check.verdict, expected, "{check:?}");
    }

    #[test]
    fn ruby_suggestions_end_to_end() {
        let repo = repo_with("lib/calc.rb", "def add(a, b)\n  a + b\nend\n");
        let valid = check_suggestion(repo.path(), "lib/calc.rb", 2, 2, "  a - b");
        if !tool_available("ruby", &["--version"]) {
            assert_eq!(valid.verdict, SuggestionVerdict::NotChecked, "{valid:?}");
            return;
        }
        assert_eq!(valid.verdict, SuggestionVerdict::Valid, "{valid:?}");
        assert_eq!(valid.tool.as_deref(), Some("ruby -c"));

        // Replacing the body and the `end` leaves an unterminated method.
        let invalid = check_suggestion(repo.path(), "lib/calc.rb", 2, 3, "  a +");
        assert_eq!(invalid.verdict, SuggestionVerdict::Invalid, "{invalid:?}");
        assert!(invalid.detail.is_some(), "{invalid:?}");
    }

    #[test]
    fn php_suggestions_end_to_end() {
        let repo = repo_with(
            "src/calc.php",
            "<?php\nfunction add($a, $b) {\n    return $a + $b;\n}\n",
        );
        let valid = check_suggestion(repo.path(), "src/calc.php", 3, 3, "    return $a - $b;");
        if !tool_available("php", &["--version"]) {
            assert_eq!(valid.verdict, SuggestionVerdict::NotChecked, "{valid:?}");
            return;
        }
        assert_eq!(valid.verdict, SuggestionVerdict::Valid, "{valid:?}");
        assert_eq!(valid.tool.as_deref(), Some("php -l"));

        let invalid = check_suggestion(repo.path(), "src/calc.php", 3, 3, "    return $a +;");
        assert_eq!(invalid.verdict, SuggestionVerdict::Invalid, "{invalid:?}");
        assert!(invalid.detail.is_some(), "{invalid:?}");
    }

    #[test]
    fn rust_suggestions_end_to_end() {
        let repo = repo_with(
            "src/lib.rs",
            "mod helpers;\npub fn f( x: i32 ) -> i32 { x+1 }\n",
        );
        // Misformatted but valid: rustfmt exits 1 with a diff and nothing on stderr.
        let valid = check_suggestion(
            repo.path(),
            "src/lib.rs",
            2,
            2,
            "pub fn f( x: i32 ) -> i32 { x+2 }",
        );
        if !tool_available("rustfmt", &["--version"]) {
            assert_eq!(valid.verdict, SuggestionVerdict::NotChecked, "{valid:?}");
            return;
        }
        assert_eq!(valid.verdict, SuggestionVerdict::Valid, "{valid:?}");
        assert_eq!(
            valid.tool.as_deref(),
            Some("rustfmt --edition 2024 --check")
        );

        let invalid = check_suggestion(
            repo.path(),
            "src/lib.rs",
            2,
            2,
            "pub fn f(x: i32) -> i32 { x + }",
        );
        assert_eq!(invalid.verdict, SuggestionVerdict::Invalid, "{invalid:?}");
        assert!(
            invalid
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("expected")),
            "{invalid:?}"
        );
    }

    #[test]
    fn out_of_line_module_declarations_are_recognized() {
        assert_eq!(out_of_line_module("mod foo;"), Some("foo"));
        assert_eq!(out_of_line_module("    pub mod bar;"), Some("bar"));
        assert_eq!(out_of_line_module("pub(crate) mod baz ;"), Some("baz"));
        assert_eq!(out_of_line_module("#[cfg(test)] mod tests;"), Some("tests"));
        assert_eq!(out_of_line_module("mod inline { fn f() {} }"), None);
        assert_eq!(out_of_line_module("module x;"), None);
        assert_eq!(out_of_line_module("// mod commented;"), None);
        assert_eq!(out_of_line_module("let modulo = 1;"), None);
    }

    #[test]
    fn workspace_is_removed_on_drop() {
        let workspace = Workspace::create().expect("workspace");
        let dir = workspace.dir.clone();
        fs::write(dir.join("x.txt"), "x").expect("write");
        assert!(dir.is_dir());
        drop(workspace);
        assert!(!dir.exists());
    }

    #[test]
    fn summarize_keeps_the_first_lines_only() {
        let output = "\n\nline 1\nline 2\n\nline 3\nline 4\nline 5\nline 6\nline 7\n";
        assert_eq!(
            summarize(output),
            "line 1\nline 2\nline 3\nline 4\nline 5\nline 6"
        );
        assert_eq!(truncate_chars("héllo", 3), "hél…");
        assert_eq!(truncate_chars("hi", 3), "hi");
    }
}
