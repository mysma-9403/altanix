//! Opt-in execution of a model-generated test inside the user's checkout.
//!
//! When the user asks for it, the test file proposed by the reviewer is written
//! into the repository, the framework's runner is executed and the tree is
//! restored afterwards: the file and any directories created for it are removed
//! even when the run fails or times out, and an existing file is never
//! overwritten. The run is bounded by the caller's timeout; on timeout the child
//! is killed and the outcome is [`TestRunStatus::NotRun`], because a hung test
//! tells us nothing about whether it would pass.

use serde::Serialize;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How many characters of the combined output are kept in [`GeneratedTestRun::output_tail`].
const OUTPUT_TAIL_CHARS: usize = 2000;
/// Interval between `try_wait` polls while the test command is running.
const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Upper bound for the `python3 -m pytest --version` probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// Only this many trailing bytes of the capture file are read back.
const TAIL_READ_BYTES: u64 = 64 * 1024;
/// `npx` is a `.cmd` shim on Windows and cannot be spawned by its bare name there.
const NPX: &str = if cfg!(windows) { "npx.cmd" } else { "npx" };

/// Outcome of a generated test run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum TestRunStatus {
    /// The framework command exited successfully.
    Passed,
    /// The framework command exited with a failure status.
    Failed,
    /// Nothing conclusive happened; see [`GeneratedTestRun::output_tail`] for the reason.
    NotRun,
}

/// Result of [`run_generated_test`].
#[derive(Debug, Clone, Serialize)]
pub struct GeneratedTestRun {
    pub status: TestRunStatus,
    /// The command line that was (or would have been) executed; empty when no command exists for the framework.
    pub command: String,
    /// Last ~2000 characters of combined stdout/stderr, or the reason it was not run.
    pub output_tail: String,
}

impl GeneratedTestRun {
    fn not_run(command: String, reason: impl Into<String>) -> Self {
        Self {
            status: TestRunStatus::NotRun,
            command,
            output_tail: reason.into(),
        }
    }
}

/// Test frameworks we know how to invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framework {
    Pytest,
    Jest,
    Vitest,
    Mocha,
    GoTest,
    CargoTest,
    Rspec,
    Phpunit,
}

/// Framework ids as the model emits them (lower-cased, matched loosely): "pytest", "unittest", "jest", "vitest", "mocha",
/// "go_test"/"go test"/"testing", "rust_test"/"cargo test", "rspec", "phpunit", "junit", "xunit", ...
///
/// Returns the program and its arguments (test file included) for frameworks that can be run without
/// looking at the repository; `None` for unsupported frameworks (junit, xunit, ...) and for Rust tests
/// outside `tests/`. [`run_generated_test`] additionally prefers `bundle exec rspec` when a Gemfile
/// exists and refuses phpunit when `vendor/bin/phpunit` is missing.
pub fn command_for(framework: &str, test_file_path: &str) -> Option<(String, Vec<String>)> {
    resolve_command(framework, test_file_path, None).ok()
}

/// Writes `test_code` to `repo_root/test_file_path` (NotRun if the file already exists or the path escapes the
/// root), runs the framework command with the given timeout, captures the tail, then deletes the file and any
/// directories it had to create. Returns NotRun with a reason when the framework is unknown or the tool is missing.
pub fn run_generated_test(
    repo_root: &Path,
    framework: &str,
    test_file_path: &str,
    test_code: &str,
    timeout: Duration,
) -> GeneratedTestRun {
    let planned = command_for(framework, test_file_path)
        .map(|(program, args)| render_command(&program, &args))
        .unwrap_or_default();

    if !is_safe_relative_path(test_file_path) {
        return GeneratedTestRun::not_run(
            planned,
            format!(
                "refusing to write `{test_file_path}`: the test file path must be relative to the repository and must not contain `..`"
            ),
        );
    }
    if !repo_root.is_dir() {
        return GeneratedTestRun::not_run(
            planned,
            format!(
                "repository root `{}` is not a directory",
                repo_root.display()
            ),
        );
    }
    let target = repo_root.join(test_file_path);
    if target.symlink_metadata().is_ok() {
        return GeneratedTestRun::not_run(
            planned,
            format!("refusing to overwrite the existing file `{test_file_path}`"),
        );
    }

    let (program, args) = match resolve_command(framework, test_file_path, Some(repo_root)) {
        Ok(command) => command,
        Err(reason) => return GeneratedTestRun::not_run(planned, reason),
    };
    let command_line = render_command(&program, &args);
    if program == "python3"
        && let Err(reason) = probe_pytest(repo_root)
    {
        return GeneratedTestRun::not_run(command_line, reason);
    }

    let mut restore = Restore::default();
    if let Err(reason) = restore.create_test_file(&target, test_code) {
        return GeneratedTestRun::not_run(command_line, reason);
    }
    let Some(scratch) = ScratchDir::create() else {
        return GeneratedTestRun::not_run(
            command_line,
            "could not create a temporary directory for the test output",
        );
    };

    let mut command = Command::new(&program);
    command
        .args(&args)
        .current_dir(repo_root)
        .stdin(Stdio::null());
    if program == "python3" {
        // Keep `__pycache__` out of the user's checkout.
        command.env("PYTHONDONTWRITEBYTECODE", "1");
    }
    let outcome = run_with_timeout(
        &program,
        &mut command,
        &scratch.dir.join("output.log"),
        timeout,
    );
    // Restore the tree before reporting, whatever happened.
    drop(restore);
    drop(scratch);

    match outcome {
        Outcome::NotInstalled => {
            GeneratedTestRun::not_run(command_line, format!("{program} not installed"))
        }
        Outcome::Failed(reason) => GeneratedTestRun::not_run(command_line, reason),
        Outcome::TimedOut { output } => {
            let mut reason = format!(
                "timed out after {} (cannot tell whether the test would pass)",
                format_seconds(timeout)
            );
            let partial = tail(&output, OUTPUT_TAIL_CHARS / 2);
            if !partial.trim().is_empty() {
                reason.push('\n');
                reason.push_str(&partial);
            }
            GeneratedTestRun::not_run(command_line, reason)
        }
        Outcome::Finished { status, output } => {
            if status.success() {
                return GeneratedTestRun {
                    status: TestRunStatus::Passed,
                    command: command_line,
                    output_tail: tail(&output, OUTPUT_TAIL_CHARS),
                };
            }
            if program == NPX && npx_found_no_package(&output) {
                let tool = args.get(1).map_or("the test runner", String::as_str);
                return GeneratedTestRun::not_run(
                    command_line,
                    format!("{tool} not installed (npx --no-install found no local package)"),
                );
            }
            GeneratedTestRun {
                status: TestRunStatus::Failed,
                command: command_line,
                output_tail: tail(&output, OUTPUT_TAIL_CHARS),
            }
        }
    }
}

/// Loose framework detection; `_` and `-` count as spaces.
fn detect_framework(framework: &str) -> Option<Framework> {
    let key = framework
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], " ");
    let key = key.as_str();
    if key.is_empty() {
        return None;
    }
    if key.contains("pytest") || key.contains("unittest") {
        return Some(Framework::Pytest);
    }
    if key.contains("vitest") {
        return Some(Framework::Vitest);
    }
    if key.contains("jest") {
        return Some(Framework::Jest);
    }
    if key.contains("mocha") {
        return Some(Framework::Mocha);
    }
    if key.contains("rspec") {
        return Some(Framework::Rspec);
    }
    if key.contains("phpunit") {
        return Some(Framework::Phpunit);
    }
    if ["junit", "xunit", "nunit", "mstest"]
        .iter()
        .any(|unsupported| key.contains(unsupported))
    {
        return None;
    }
    if key.contains("cargo") || key.contains("rust") {
        return Some(Framework::CargoTest);
    }
    if key == "go"
        || key.starts_with("go ")
        || key.contains("golang")
        || key.contains("gotest")
        || key.contains("testing")
    {
        return Some(Framework::GoTest);
    }
    None
}

/// The command for a framework; `repo_root` enables the repository-aware variants (Bundler, vendored phpunit).
fn resolve_command(
    framework: &str,
    test_file_path: &str,
    repo_root: Option<&Path>,
) -> Result<(String, Vec<String>), String> {
    let kind =
        detect_framework(framework).ok_or_else(|| "framework not supported yet".to_string())?;
    let file = test_file_path.to_string();
    let (program, args) = match kind {
        // `-p no:cacheprovider` keeps `.pytest_cache` out of the user's checkout.
        Framework::Pytest => (
            "python3",
            with_file(&["-m", "pytest", "-q", "-p", "no:cacheprovider"], file),
        ),
        Framework::Jest => (NPX, with_file(&["--no-install", "jest", "--ci"], file)),
        Framework::Vitest => (NPX, with_file(&["--no-install", "vitest", "run"], file)),
        Framework::Mocha => (NPX, with_file(&["--no-install", "mocha"], file)),
        Framework::GoTest => (
            "go",
            vec!["test".to_string(), go_package_dir(test_file_path)],
        ),
        Framework::CargoTest => {
            let name = integration_test_name(test_file_path)
                .ok_or_else(|| "inline Rust tests need a module declaration".to_string())?;
            (
                "cargo",
                vec!["test".to_string(), "--test".to_string(), name],
            )
        }
        Framework::Rspec => {
            if repo_root.is_some_and(|root| root.join("Gemfile").is_file()) {
                ("bundle", with_file(&["exec", "rspec"], file))
            } else {
                ("rspec", vec![file])
            }
        }
        Framework::Phpunit => {
            if repo_root
                .is_some_and(|root| !root.join("vendor").join("bin").join("phpunit").exists())
            {
                return Err("phpunit not installed (vendor/bin/phpunit not found)".to_string());
            }
            ("vendor/bin/phpunit", vec![file])
        }
    };
    Ok((program.to_string(), args))
}

fn with_file(fixed: &[&str], file: String) -> Vec<String> {
    fixed
        .iter()
        .map(|arg| (*arg).to_string())
        .chain(std::iter::once(file))
        .collect()
}

/// `./dir/` form of the package containing `test_file_path`, as `go test` expects it.
fn go_package_dir(test_file_path: &str) -> String {
    let dir = Path::new(test_file_path)
        .parent()
        .map(|parent| {
            parent
                .components()
                .filter_map(|component| match component {
                    Component::Normal(segment) => segment.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default();
    if dir.is_empty() {
        "./".to_string()
    } else {
        format!("./{dir}/")
    }
}

/// `<name>` for a path of exactly the form `tests/<name>.rs` (Cargo's integration test layout).
fn integration_test_name(test_file_path: &str) -> Option<String> {
    let mut components = Path::new(test_file_path)
        .components()
        .filter(|component| !matches!(component, Component::CurDir));
    let first = components.next()?;
    let second = components.next()?;
    if components.next().is_some() || first != Component::Normal(OsStr::new("tests")) {
        return None;
    }
    let Component::Normal(file_name) = second else {
        return None;
    };
    let file = Path::new(file_name);
    if file.extension() != Some(OsStr::new("rs")) {
        return None;
    }
    file.file_stem().and_then(OsStr::to_str).map(str::to_string)
}

/// Shell-style rendering of a command line for display.
fn render_command(program: &str, args: &[String]) -> String {
    std::iter::once(shell_quote(program))
        .chain(args.iter().map(|arg| shell_quote(arg)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c));
    if plain {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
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

/// Checks that pytest is importable; distinguishes a missing interpreter from a missing plugin.
fn probe_pytest(repo_root: &Path) -> Result<(), String> {
    let Some(scratch) = ScratchDir::create() else {
        return Err("could not create a temporary directory".to_string());
    };
    let mut command = Command::new("python3");
    command
        .args(["-m", "pytest", "--version"])
        .current_dir(repo_root)
        .stdin(Stdio::null());
    match run_with_timeout(
        "python3",
        &mut command,
        &scratch.dir.join("probe.log"),
        PROBE_TIMEOUT,
    ) {
        Outcome::Finished { status, .. } if status.success() => Ok(()),
        Outcome::Finished { .. } => Err("pytest not installed".to_string()),
        Outcome::NotInstalled => Err("python3 not installed".to_string()),
        Outcome::TimedOut { .. } => {
            Err("pytest not installed (version probe timed out)".to_string())
        }
        Outcome::Failed(reason) => Err(reason),
    }
}

/// npm's message when `npx --no-install` finds no local package (wording differs between npm versions).
fn npx_found_no_package(output: &str) -> bool {
    output.contains("could not determine executable to run")
        || output.contains("canceled due to missing packages")
}

/// Undoes what [`run_generated_test`] wrote into the checkout: the test file and the directories
/// created for it (removed recursively, so caches the test tool wrote inside them disappear too).
#[derive(Default)]
struct Restore {
    file: Option<PathBuf>,
    created_dir: Option<PathBuf>,
}

impl Restore {
    /// Creates `target` (and missing parent directories) with `code`; fails without touching an existing file.
    fn create_test_file(&mut self, target: &Path, code: &str) -> Result<(), String> {
        if let Some(parent) = target.parent()
            && !parent.exists()
        {
            // The highest ancestor that does not exist yet is what we will remove again.
            let topmost = parent
                .ancestors()
                .take_while(|dir| !dir.exists())
                .last()
                .unwrap_or(parent)
                .to_path_buf();
            self.created_dir = Some(topmost);
            fs::create_dir_all(parent)
                .map_err(|e| format!("could not create `{}`: {e}", parent.display()))?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)
            .map_err(|e| {
                if e.kind() == ErrorKind::AlreadyExists {
                    format!(
                        "refusing to overwrite the existing file `{}`",
                        target.display()
                    )
                } else {
                    format!("could not create `{}`: {e}", target.display())
                }
            })?;
        self.file = Some(target.to_path_buf());
        file.write_all(code.as_bytes())
            .map_err(|e| format!("could not write `{}`: {e}", target.display()))
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let _ = fs::remove_file(file);
        }
        if let Some(dir) = &self.created_dir {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Unique temporary directory under `std::env::temp_dir()` for output capture, removed on drop.
struct ScratchDir {
    dir: PathBuf,
}

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

impl ScratchDir {
    fn create() -> Option<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..8 {
            let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let dir = base.join(format!("altanix-testrun-{pid}-{seq}-{nanos}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Some(Self { dir }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            }
        }
        None
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// How a command invocation ended.
enum Outcome {
    Finished { status: ExitStatus, output: String },
    TimedOut { output: String },
    NotInstalled,
    Failed(String),
}

/// Spawns `command` with stdout and stderr both appended to `output_path` (interleaved like `2>&1`,
/// and never blocking on a full pipe), polls `try_wait` and kills the child once `timeout` elapses.
fn run_with_timeout(
    program: &str,
    command: &mut Command,
    output_path: &Path,
    timeout: Duration,
) -> Outcome {
    let Ok(stdout) = File::create(output_path) else {
        return Outcome::Failed("could not capture the test output".to_string());
    };
    let Ok(stderr) = stdout.try_clone() else {
        return Outcome::Failed("could not capture the test output".to_string());
    };
    command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == ErrorKind::NotFound => return Outcome::NotInstalled,
        Err(e) => return Outcome::Failed(format!("failed to start {program}: {e}")),
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Outcome::Finished {
                    status,
                    output: read_tail_bytes(output_path),
                };
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::TimedOut {
                    output: read_tail_bytes(output_path),
                };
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

/// Reads the last [`TAIL_READ_BYTES`] of a capture file; missing or unreadable files read as empty.
fn read_tail_bytes(path: &Path) -> String {
    let mut buf = Vec::new();
    if let Ok(mut file) = File::open(path) {
        let len = file.metadata().map_or(0, |meta| meta.len());
        if len > TAIL_READ_BYTES {
            let _ = file.seek(SeekFrom::Start(len - TAIL_READ_BYTES));
        }
        let _ = file.read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Last `max_chars` characters of `text`, marked when something was cut off.
fn tail(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let start = text
        .char_indices()
        .nth(total - max_chars)
        .map_or(0, |(idx, _)| idx);
    format!("[... output truncated ...]\n{}", &text[start..])
}

fn format_seconds(duration: Duration) -> String {
    if duration >= Duration::from_secs(1) {
        format!("{}s", duration.as_secs())
    } else {
        format!("{:.1}s", duration.as_secs_f64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn python_frameworks_map_to_pytest() {
        let (program, args) = command_for("pytest", "tests/test_gen.py").expect("pytest");
        assert_eq!(program, "python3");
        assert_eq!(
            args,
            strings(&[
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "tests/test_gen.py"
            ])
        );
        for alias in ["unittest", "PyTest", "python-unittest"] {
            assert_eq!(
                command_for(alias, "t.py").map(|(program, _)| program),
                Some("python3".to_string()),
                "{alias}"
            );
        }
    }

    #[test]
    fn javascript_frameworks_map_to_npx() {
        assert_eq!(
            command_for("jest", "src/a.test.js"),
            Some((
                NPX.to_string(),
                strings(&["--no-install", "jest", "--ci", "src/a.test.js"])
            ))
        );
        assert_eq!(
            command_for("Vitest", "src/a.test.ts"),
            Some((
                NPX.to_string(),
                strings(&["--no-install", "vitest", "run", "src/a.test.ts"])
            ))
        );
        assert_eq!(
            command_for("mocha", "test/a.spec.js"),
            Some((
                NPX.to_string(),
                strings(&["--no-install", "mocha", "test/a.spec.js"])
            ))
        );
    }

    #[test]
    fn go_frameworks_map_to_the_package_directory() {
        assert_eq!(
            command_for("go_test", "pkg/util/util_test.go"),
            Some(("go".to_string(), strings(&["test", "./pkg/util/"])))
        );
        assert_eq!(
            command_for("go test", "main_test.go"),
            Some(("go".to_string(), strings(&["test", "./"])))
        );
        assert_eq!(
            command_for("testing", "./internal/x/x_test.go"),
            Some(("go".to_string(), strings(&["test", "./internal/x/"])))
        );
    }

    #[test]
    fn rust_frameworks_only_accept_integration_tests() {
        assert_eq!(
            command_for("rust_test", "tests/generated_test.rs"),
            Some((
                "cargo".to_string(),
                strings(&["test", "--test", "generated_test"])
            ))
        );
        assert_eq!(
            command_for("cargo test", "tests/other.rs").map(|(program, _)| program),
            Some("cargo".to_string())
        );
        assert_eq!(command_for("rust_test", "src/lib.rs"), None);
        assert_eq!(command_for("rust_test", "tests/nested/gen.rs"), None);
        assert_eq!(command_for("rust_test", "tests/gen.txt"), None);
    }

    #[test]
    fn ruby_and_php_frameworks_map_to_their_runners() {
        assert_eq!(
            command_for("rspec", "spec/gen_spec.rb"),
            Some(("rspec".to_string(), strings(&["spec/gen_spec.rb"])))
        );
        assert_eq!(
            command_for("PHPUnit", "tests/GenTest.php"),
            Some((
                "vendor/bin/phpunit".to_string(),
                strings(&["tests/GenTest.php"])
            ))
        );
    }

    #[test]
    fn unsupported_frameworks_have_no_command() {
        for framework in ["junit", "JUnit5", "xunit", "nunit", "mstest", "", "banana"] {
            assert_eq!(command_for(framework, "x"), None, "{framework}");
        }
    }

    #[test]
    fn rspec_prefers_bundler_when_a_gemfile_exists() {
        let repo = tempfile::tempdir().expect("temp dir");
        let plain = resolve_command("rspec", "spec/a_spec.rb", Some(repo.path())).expect("rspec");
        assert_eq!(plain.0, "rspec");
        fs::write(
            repo.path().join("Gemfile"),
            "source 'https://rubygems.org'\n",
        )
        .expect("Gemfile");
        let bundled =
            resolve_command("rspec", "spec/a_spec.rb", Some(repo.path())).expect("bundle exec");
        assert_eq!(
            bundled,
            (
                "bundle".to_string(),
                strings(&["exec", "rspec", "spec/a_spec.rb"])
            )
        );
    }

    #[test]
    fn phpunit_requires_the_vendored_binary() {
        let repo = tempfile::tempdir().expect("temp dir");
        let err = resolve_command("phpunit", "tests/ATest.php", Some(repo.path()))
            .expect_err("no vendor/bin/phpunit");
        assert!(err.contains("phpunit not installed"), "{err}");
        let run = run_generated_test(
            repo.path(),
            "phpunit",
            "tests/ATest.php",
            "<?php\n",
            Duration::from_secs(5),
        );
        assert_eq!(run.status, TestRunStatus::NotRun);
        assert!(
            run.output_tail.contains("phpunit not installed"),
            "{}",
            run.output_tail
        );
        assert!(!repo.path().join("tests").exists());
    }

    #[test]
    fn commands_render_with_shell_quoting() {
        assert_eq!(
            render_command("python3", &strings(&["-q", "tests/my test.py"])),
            "python3 -q 'tests/my test.py'"
        );
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn unsafe_paths_are_rejected_without_writing() {
        assert!(is_safe_relative_path("tests/test_x.py"));
        assert!(is_safe_relative_path("./tests/test_x.py"));
        for unsafe_path in [
            "",
            "/tmp/test_x.py",
            "../test_x.py",
            "tests/../../test_x.py",
        ] {
            assert!(!is_safe_relative_path(unsafe_path), "{unsafe_path}");
        }

        let repo = tempfile::tempdir().expect("temp dir");
        for unsafe_path in ["/tmp/altanix_test_x.py", "../altanix_test_x.py"] {
            let run = run_generated_test(
                repo.path(),
                "pytest",
                unsafe_path,
                "def test_x():\n    pass\n",
                Duration::from_secs(5),
            );
            assert_eq!(run.status, TestRunStatus::NotRun, "{unsafe_path}");
            assert!(run.output_tail.contains("relative"), "{}", run.output_tail);
        }
        assert!(
            fs::read_dir(repo.path())
                .expect("read dir")
                .next()
                .is_none(),
            "nothing may be written for an unsafe path"
        );
        assert!(!Path::new("/tmp/altanix_test_x.py").exists());
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let repo = tempfile::tempdir().expect("temp dir");
        let existing = repo.path().join("tests").join("test_existing.py");
        fs::create_dir_all(existing.parent().expect("parent")).expect("tests dir");
        fs::write(&existing, "ORIGINAL\n").expect("fixture");

        let run = run_generated_test(
            repo.path(),
            "pytest",
            "tests/test_existing.py",
            "def test_x():\n    pass\n",
            Duration::from_secs(5),
        );
        assert_eq!(run.status, TestRunStatus::NotRun);
        assert!(
            run.output_tail.contains("refusing to overwrite"),
            "{}",
            run.output_tail
        );
        assert_eq!(fs::read_to_string(&existing).expect("read"), "ORIGINAL\n");

        // The low-level guard refuses as well and does not delete the file on drop.
        let mut restore = Restore::default();
        let err = restore
            .create_test_file(&existing, "REPLACED\n")
            .expect_err("must not overwrite");
        assert!(err.contains("refusing to overwrite"), "{err}");
        drop(restore);
        assert_eq!(fs::read_to_string(&existing).expect("read"), "ORIGINAL\n");
    }

    #[test]
    fn unsupported_framework_writes_nothing() {
        let repo = tempfile::tempdir().expect("temp dir");
        let run = run_generated_test(
            repo.path(),
            "junit",
            "src/test/java/GenTest.java",
            "class GenTest {}\n",
            Duration::from_secs(5),
        );
        assert_eq!(run.status, TestRunStatus::NotRun);
        assert_eq!(run.command, "");
        assert_eq!(run.output_tail, "framework not supported yet");
        assert!(!repo.path().join("src").exists());
    }

    #[test]
    fn inline_rust_tests_are_not_run() {
        let repo = tempfile::tempdir().expect("temp dir");
        let run = run_generated_test(
            repo.path(),
            "rust_test",
            "src/gen_test.rs",
            "#[test]\nfn t() {}\n",
            Duration::from_secs(5),
        );
        assert_eq!(run.status, TestRunStatus::NotRun);
        assert_eq!(
            run.output_tail,
            "inline Rust tests need a module declaration"
        );
        assert!(!repo.path().join("src").exists());
    }

    #[test]
    fn restore_removes_only_what_it_created() {
        let repo = tempfile::tempdir().expect("temp dir");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).expect("tests dir");
        let target = tests_dir.join("generated").join("deep").join("test_gen.py");

        let mut restore = Restore::default();
        restore
            .create_test_file(&target, "def test_x():\n    pass\n")
            .expect("create");
        assert_eq!(
            fs::read_to_string(&target).expect("read"),
            "def test_x():\n    pass\n"
        );
        // Something a test tool might leave behind inside the created directories.
        fs::write(target.with_file_name("junk.pyc"), "junk").expect("junk");
        drop(restore);

        assert!(!target.exists());
        assert!(!tests_dir.join("generated").exists());
        assert!(tests_dir.is_dir(), "pre-existing directories stay");
    }

    #[test]
    fn tail_keeps_the_last_characters() {
        assert_eq!(tail("short", 10), "short");
        assert_eq!(tail("héllo wörld", 5), "[... output truncated ...]\nwörld");
        assert_eq!(format_seconds(Duration::from_secs(300)), "300s");
        assert_eq!(format_seconds(Duration::from_millis(100)), "0.1s");
    }

    #[test]
    fn missing_programs_are_reported_as_not_installed() {
        let scratch = ScratchDir::create().expect("scratch");
        let mut command = Command::new("altanix-definitely-missing-test-runner");
        command.stdin(Stdio::null());
        let outcome = run_with_timeout(
            "altanix-definitely-missing-test-runner",
            &mut command,
            &scratch.dir.join("o.log"),
            Duration::from_secs(5),
        );
        assert!(matches!(outcome, Outcome::NotInstalled));
    }

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_captures_interleaved_output_and_status() {
        let scratch = ScratchDir::create().expect("scratch");
        let mut command = Command::new("sh");
        command
            .args(["-c", "echo out; echo err 1>&2; echo more; exit 3"])
            .stdin(Stdio::null());
        match run_with_timeout(
            "sh",
            &mut command,
            &scratch.dir.join("o.log"),
            Duration::from_secs(10),
        ) {
            Outcome::Finished { status, output } => {
                assert_eq!(status.code(), Some(3));
                assert_eq!(output, "out\nerr\nmore\n");
            }
            _ => panic!("expected the command to finish"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_kills_slow_processes() {
        let scratch = ScratchDir::create().expect("scratch");
        let mut command = Command::new("sleep");
        command.arg("5").stdin(Stdio::null());
        let started = Instant::now();
        let outcome = run_with_timeout(
            "sleep",
            &mut command,
            &scratch.dir.join("o.log"),
            Duration::from_millis(100),
        );
        assert!(matches!(outcome, Outcome::TimedOut { .. }));
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "child must be killed promptly"
        );
    }

    #[test]
    fn pytest_end_to_end() {
        let repo = tempfile::tempdir().expect("temp dir");
        let available = probe_pytest(repo.path()).is_ok();

        let passing = run_generated_test(
            repo.path(),
            "pytest",
            "tests/generated/test_altanix_pass.py",
            "def test_ok():\n    assert 1 + 1 == 2\n",
            Duration::from_secs(120),
        );
        assert!(
            !repo.path().join("tests").exists(),
            "created directories must be removed"
        );
        assert!(!repo.path().join(".pytest_cache").exists());
        if !available {
            assert_eq!(
                passing.status,
                TestRunStatus::NotRun,
                "{}",
                passing.output_tail
            );
            assert!(
                passing.output_tail.contains("not installed"),
                "{}",
                passing.output_tail
            );
            return;
        }
        assert_eq!(
            passing.status,
            TestRunStatus::Passed,
            "{}",
            passing.output_tail
        );
        assert!(
            passing.command.starts_with("python3 -m pytest -q"),
            "{}",
            passing.command
        );

        let failing = run_generated_test(
            repo.path(),
            "pytest",
            "tests/generated/test_altanix_fail.py",
            "def test_bad():\n    assert 1 + 1 == 3\n",
            Duration::from_secs(120),
        );
        assert_eq!(
            failing.status,
            TestRunStatus::Failed,
            "{}",
            failing.output_tail
        );
        assert!(
            failing.output_tail.contains("failed") || failing.output_tail.contains("assert"),
            "{}",
            failing.output_tail
        );
        assert!(!repo.path().join("tests").exists());
        assert!(!repo.path().join(".pytest_cache").exists());
    }
}
