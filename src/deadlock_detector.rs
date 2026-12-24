//! Deterministic concurrency hazard detection over the added lines of a diff.
//!
//! Tracks lock guards that are *bound to a variable* (a temporary guard such as
//! `counter.lock().unwrap().push(x);` is released at the end of the statement
//! and is deliberately ignored) and reports:
//!
//! * a synchronous guard (`std::sync::Mutex`, `RwLock`, `parking_lot`) held across an `.await`,
//! * an asynchronous guard (`tokio::sync::Mutex`) held across another `.await`
//!   that performs I/O, which serialises every task and deadlocks when the
//!   awaited code re-acquires the same lock,
//! * re-acquiring a lock whose guard is still alive in the same scope,
//! * inconsistent acquisition order of two locks between functions (AB-BA).

use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConcurrencyHazardKind {
    /// Two locks are acquired as A -> B in one place and B -> A in another.
    LockOrderInversion,
    /// A synchronous guard (`std::sync::Mutex`, `RwLock`) is held across an `.await`.
    SyncMutexAcrossAwait,
    /// An asynchronous guard (`tokio::sync::Mutex`) is held across an awaited I/O call.
    AsyncMutexHeldAcrossAwait,
    /// The same lock is acquired again while its guard is still alive.
    DoubleLockingSelf,
}

impl ConcurrencyHazardKind {
    pub fn severity(&self) -> &'static str {
        match self {
            ConcurrencyHazardKind::LockOrderInversion
            | ConcurrencyHazardKind::SyncMutexAcrossAwait
            | ConcurrencyHazardKind::DoubleLockingSelf => "HIGH",
            ConcurrencyHazardKind::AsyncMutexHeldAcrossAwait => "MEDIUM",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcurrencyHazard {
    pub file_path: String,
    pub line_number: usize,
    pub hazard_kind: ConcurrencyHazardKind,
    pub locks_involved: Vec<String>,
    pub severity: String,
    pub description: String,
    pub remediation: String,
}

/// `let guard = target.lock().await;`, `let g = m.lock().unwrap();`, `let w = rw.write()?;`
static GUARD_BINDING_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*let\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?=\s*(?:&(?:mut\s+)?)?([A-Za-z_][A-Za-z0-9_.()]*?)\.(lock|write|read|lock_arc|write_arc|read_arc)\(\)(\.await)?(?:\.(?:unwrap|expect)\([^)]*\)|\?)?(\.await)?\s*;",
    )
    .unwrap()
});

/// Go style explicit locking: `mu.Lock()`, `mu.RLock()`, `mu.Unlock()`, `defer mu.Unlock()`.
static GO_LOCK_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(defer\s+)?([A-Za-z_][A-Za-z0-9_.]*)\.(Lock|RLock|Unlock|RUnlock)\(\)\s*$")
        .unwrap()
});

/// Block-scoped, reentrant locks: Java/Kotlin `synchronized (x) {`, C# `lock (x) {`.
/// Re-entering the same monitor is legal, so only the acquisition order matters.
static BLOCK_LOCK_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:synchronized|lock)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)\s*\{?\s*$")
        .unwrap()
});

/// Explicit acquire/release calls: Java `ReentrantLock`, Python `threading.Lock`,
/// C++ `std::mutex` (`x.lock()`, `x.acquire()`, `x.unlock()`, `x.release()`).
static EXPLICIT_LOCK_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\.(lock|acquire|unlock|release)\(\)\s*;?\s*$")
        .unwrap()
});

/// Python `with lock:` blocks; the name must look like a lock so arbitrary context
/// managers (files, sessions) are not mistaken for one. Scoped by indentation.
static PY_WITH_LOCK_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*with\s+([A-Za-z_][A-Za-z0-9_.]*(?i:lock|mutex|mutex|sem|guard|latch)[A-Za-z0-9_.]*)\s*(?:as\s+[A-Za-z_][A-Za-z0-9_]*\s*)?:\s*$").unwrap()
});

/// C++ RAII guards: `std::lock_guard<std::mutex> g(m);`, `std::unique_lock<std::mutex> lk(m);`.
static CPP_GUARD_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:std::)?(?:lock_guard|unique_lock|shared_lock|scoped_lock)(?:<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z_][A-Za-z0-9_.>-]*)\s*\)",
    )
    .unwrap()
});

#[derive(Clone, Copy, PartialEq, Eq)]
enum LockDialect {
    /// Rust and Go: guard bindings and `Lock()/Unlock()` pairs handled by the dedicated regexes.
    Native,
    /// Java, Kotlin, Scala, C#: monitors are reentrant.
    Reentrant,
    /// Python, C/C++ and everything else: explicit locks are not reentrant.
    Explicit,
}

fn dialect_of(path: &str) -> LockDialect {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "rs" | "go" => LockDialect::Native,
        "java" | "kt" | "kts" | "scala" | "cs" => LockDialect::Reentrant,
        _ => LockDialect::Explicit,
    }
}

static FN_START_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)|^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap()
});

static DROP_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bdrop\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)").unwrap());

#[derive(Debug, Clone)]
struct HeldGuard {
    guard_var: String,
    target: String,
    op: String,
    line: usize,
    depth: i32,
    is_async: bool,
}

fn brace_delta(line: &str) -> i32 {
    // Ignore braces inside string literals and comments in a rough but safe way.
    let code = line.split("//").next().unwrap_or(line);
    let mut delta = 0i32;
    let mut in_string = false;
    let mut prev = '\0';
    for ch in code.chars() {
        if ch == '"' && prev != '\\' {
            in_string = !in_string;
        } else if !in_string {
            match ch {
                '{' => delta += 1,
                '}' => delta -= 1,
                _ => {}
            }
        }
        prev = ch;
    }
    delta
}

fn is_io_await(content: &str) -> bool {
    // An `.await` that is not just the lock acquisition itself.
    content.contains(".await")
        && !GUARD_BINDING_REGEX.is_match(content)
        && !content.trim_start().starts_with("//")
}

pub struct DeadlockDetector;

impl DeadlockDetector {
    pub fn analyze_diff(files: &[FileDiff]) -> Vec<ConcurrencyHazard> {
        let mut hazards = Vec::new();
        // (first, second, file, line) pairs where `second` was acquired while `first` was held
        let mut nested_pairs: Vec<(String, String, String, usize)> = Vec::new();

        for file in files {
            let mut current_fn = "global".to_string();
            let mut in_async_fn = false;
            let dialect = dialect_of(&file.new_path);

            for hunk in &file.hunks {
                if hunk.header_comment.contains("async fn ") {
                    in_async_fn = true;
                }
                if let Some(caps) = FN_START_REGEX.captures(&hunk.header_comment) {
                    current_fn = caps
                        .get(1)
                        .or(caps.get(2))
                        .map(|m| m.as_str().to_string())
                        .unwrap_or(current_fn);
                }
                let mut held: Vec<HeldGuard> = Vec::new();
                let mut depth: i32 = 0;

                for line in &hunk.lines {
                    // Removed lines no longer exist; context lines shape the state,
                    // only added lines can produce a finding.
                    if line.origin == '-' {
                        continue;
                    }
                    let is_added = line.origin == '+';
                    let line_num = line.new_lineno.unwrap_or(hunk.new_start);
                    let content = line.content.trim();

                    if let Some(caps) = FN_START_REGEX.captures(content) {
                        current_fn = caps
                            .get(1)
                            .or(caps.get(2))
                            .map(|m| m.as_str().to_string())
                            .unwrap_or_default();
                        in_async_fn = content.contains("async fn ");
                        held.clear();
                        depth = 0;
                    }

                    let delta = brace_delta(content);
                    if delta < 0 {
                        depth += delta;
                        held.retain(|g| g.depth <= depth);
                    }

                    // Python `with` blocks end when a line returns to the same or a smaller indentation.
                    if !content.is_empty() {
                        let indent = (line.content.len() - line.content.trim_start().len()) as i32;
                        held.retain(|g| !(g.op == "with" && indent <= g.depth));
                    }

                    for caps in DROP_REGEX.captures_iter(content) {
                        let dropped = caps[1].to_string();
                        held.retain(|g| g.guard_var != dropped);
                    }

                    if dialect == LockDialect::Explicit
                        && file.new_path.ends_with(".py")
                        && let Some(caps) = PY_WITH_LOCK_REGEX.captures(content)
                    {
                        let target = caps[1].to_string();
                        let indent = (line.content.len() - line.content.trim_start().len()) as i32;
                        if is_added {
                            if !target.to_ascii_lowercase().contains("rlock") {
                                Self::check_reacquire(
                                    &mut hazards,
                                    file,
                                    line_num,
                                    &held,
                                    &target,
                                    "with",
                                );
                            }
                            for g in &held {
                                nested_pairs.push((
                                    g.target.clone(),
                                    target.clone(),
                                    file.new_path.clone(),
                                    line_num,
                                ));
                            }
                        }
                        held.push(HeldGuard {
                            guard_var: target.clone(),
                            target,
                            op: "with".to_string(),
                            line: line_num,
                            depth: indent,
                            is_async: false,
                        });
                    } else if dialect != LockDialect::Native
                        && let Some(caps) = BLOCK_LOCK_REGEX.captures(content)
                    {
                        let target = caps[1].to_string();
                        if is_added {
                            if dialect == LockDialect::Explicit {
                                Self::check_reacquire(
                                    &mut hazards,
                                    file,
                                    line_num,
                                    &held,
                                    &target,
                                    "lock",
                                );
                            }
                            for g in &held {
                                nested_pairs.push((
                                    g.target.clone(),
                                    target.clone(),
                                    file.new_path.clone(),
                                    line_num,
                                ));
                            }
                        }
                        // Released when the block closes, so the guard lives at the inner depth.
                        held.push(HeldGuard {
                            guard_var: target.clone(),
                            target,
                            op: "lock".to_string(),
                            line: line_num,
                            depth: depth + 1,
                            is_async: false,
                        });
                    } else if dialect != LockDialect::Native
                        && let Some(caps) = EXPLICIT_LOCK_REGEX.captures(content)
                    {
                        let target = caps[1].to_string();
                        let op = caps[2].to_string();
                        match op.as_str() {
                            "lock" | "acquire" => {
                                if is_added {
                                    let reentrant = dialect == LockDialect::Reentrant
                                        || target.to_ascii_lowercase().contains("rlock");
                                    if !reentrant {
                                        Self::check_reacquire(
                                            &mut hazards,
                                            file,
                                            line_num,
                                            &held,
                                            &target,
                                            &op,
                                        );
                                    }
                                    for g in &held {
                                        nested_pairs.push((
                                            g.target.clone(),
                                            target.clone(),
                                            file.new_path.clone(),
                                            line_num,
                                        ));
                                    }
                                }
                                held.push(HeldGuard {
                                    guard_var: target.clone(),
                                    target,
                                    op,
                                    line: line_num,
                                    depth,
                                    is_async: false,
                                });
                            }
                            _ => held.retain(|g| g.target != target),
                        }
                    } else if dialect != LockDialect::Native
                        && let Some(caps) = CPP_GUARD_REGEX.captures(content)
                    {
                        let guard_var = caps[1].to_string();
                        let target = caps[2].to_string();
                        if is_added {
                            Self::check_reacquire(
                                &mut hazards,
                                file,
                                line_num,
                                &held,
                                &target,
                                "lock",
                            );
                            for g in &held {
                                nested_pairs.push((
                                    g.target.clone(),
                                    target.clone(),
                                    file.new_path.clone(),
                                    line_num,
                                ));
                            }
                        }
                        held.push(HeldGuard {
                            guard_var,
                            target,
                            op: "lock".to_string(),
                            line: line_num,
                            depth,
                            is_async: false,
                        });
                    } else if let Some(caps) = GO_LOCK_REGEX.captures(content) {
                        let is_defer = caps.get(1).is_some();
                        let target = caps[2].to_string();
                        let op = caps[3].to_string();
                        match op.as_str() {
                            "Lock" | "RLock" => {
                                if is_added {
                                    Self::check_reacquire(
                                        &mut hazards,
                                        file,
                                        line_num,
                                        &held,
                                        &target,
                                        &op,
                                    );
                                    for g in &held {
                                        nested_pairs.push((
                                            g.target.clone(),
                                            target.clone(),
                                            file.new_path.clone(),
                                            line_num,
                                        ));
                                    }
                                }
                                held.push(HeldGuard {
                                    guard_var: target.clone(),
                                    target,
                                    op,
                                    line: line_num,
                                    depth,
                                    is_async: false,
                                });
                            }
                            _ if !is_defer => {
                                held.retain(|g| g.target != target);
                            }
                            _ => {}
                        }
                    } else if let Some(caps) = GUARD_BINDING_REGEX.captures(content) {
                        let guard_var = caps[1].to_string();
                        let target = caps[2].to_string();
                        let op = caps[3].to_string();
                        let is_async = caps.get(4).is_some() || caps.get(5).is_some();
                        if is_added {
                            Self::check_reacquire(
                                &mut hazards,
                                file,
                                line_num,
                                &held,
                                &target,
                                &op,
                            );
                            for g in &held {
                                nested_pairs.push((
                                    g.target.clone(),
                                    target.clone(),
                                    file.new_path.clone(),
                                    line_num,
                                ));
                            }
                        }
                        held.push(HeldGuard {
                            guard_var,
                            target,
                            op,
                            line: line_num,
                            depth,
                            is_async,
                        });
                    } else if is_added
                        && (in_async_fn || content.contains(".await"))
                        && is_io_await(content)
                    {
                        for g in &held {
                            let kind = if g.is_async {
                                ConcurrencyHazardKind::AsyncMutexHeldAcrossAwait
                            } else {
                                ConcurrencyHazardKind::SyncMutexAcrossAwait
                            };
                            let (description, remediation) = match kind {
                                ConcurrencyHazardKind::SyncMutexAcrossAwait => (
                                    format!(
                                        "The synchronous guard `{}` (from `{}.{}()` on line {}) is still held while `.await` suspends the task on line {}. Other tasks on the same thread cannot acquire the lock, which stalls the executor and can deadlock.",
                                        g.guard_var, g.target, g.op, g.line, line_num
                                    ),
                                    "Drop the guard before awaiting (scope it in a block or call `drop(guard)`), or switch to `tokio::sync::Mutex` when the critical section must span an await.".to_string(),
                                ),
                                _ => (
                                    format!(
                                        "The async guard `{}` (from `{}.{}()` on line {}) is held across the awaited call on line {}. Every other task that needs this lock waits for that I/O to finish, and it deadlocks if the awaited code acquires the same lock.",
                                        g.guard_var, g.target, g.op, g.line, line_num
                                    ),
                                    "Keep the critical section short: read what you need, drop the guard, perform the I/O, then re-acquire the lock to apply the result (and re-validate the invariant).".to_string(),
                                ),
                            };
                            hazards.push(ConcurrencyHazard {
                                file_path: file.new_path.clone(),
                                line_number: line_num,
                                hazard_kind: kind.clone(),
                                locks_involved: vec![g.target.clone()],
                                severity: kind.severity().to_string(),
                                description,
                                remediation,
                            });
                        }
                    }

                    if delta > 0 {
                        depth += delta;
                    }
                }
            }
        }

        // AB-BA inversion between nested acquisitions.
        let mut seen = HashSet::new();
        for (a1, b1, path1, line1) in &nested_pairs {
            for (a2, b2, _path2, line2) in &nested_pairs {
                if a1 == b2 && b1 == a2 && a1 != b1 {
                    let key = if a1 < b1 {
                        format!("{a1}:{b1}")
                    } else {
                        format!("{b1}:{a1}")
                    };
                    if seen.insert(key) {
                        let kind = ConcurrencyHazardKind::LockOrderInversion;
                        hazards.push(ConcurrencyHazard {
                            file_path: path1.clone(),
                            line_number: *line1,
                            hazard_kind: kind.clone(),
                            locks_involved: vec![a1.clone(), b1.clone()],
                            severity: kind.severity().to_string(),
                            description: format!(
                                "Lock order inversion (AB-BA deadlock): one path acquires `{a1}` then `{b1}` (line {line1}), another acquires `{a2}` then `{b2}` (line {line2}). Two threads taking these paths concurrently block each other forever."
                            ),
                            remediation: "Define one global acquisition order for these locks (always A before B) or merge them into a single lock.".to_string(),
                        });
                    }
                }
            }
        }

        hazards
    }

    fn check_reacquire(
        hazards: &mut Vec<ConcurrencyHazard>,
        file: &FileDiff,
        line_num: usize,
        held: &[HeldGuard],
        target: &str,
        op: &str,
    ) {
        for g in held {
            if g.target != target {
                continue;
            }
            // Two shared read locks on an RwLock are allowed.
            let both_read = matches!(g.op.as_str(), "read" | "read_arc" | "RLock")
                && matches!(op, "read" | "read_arc" | "RLock");
            if both_read {
                continue;
            }
            let kind = ConcurrencyHazardKind::DoubleLockingSelf;
            hazards.push(ConcurrencyHazard {
                file_path: file.new_path.clone(),
                line_number: line_num,
                hazard_kind: kind.clone(),
                locks_involved: vec![target.to_string()],
                severity: kind.severity().to_string(),
                description: format!(
                    "`{target}` is locked again on line {line_num} while the guard `{}` acquired on line {} is still alive. A non-reentrant lock blocks forever here.",
                    g.guard_var, g.line
                ),
                remediation: "Drop the previous guard (`drop(guard)` or a smaller scope) before locking again, or restructure so the lock is acquired once.".to_string(),
            });
        }
    }
}

#[allow(dead_code)]
fn _unused(_: HashMap<(), ()>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    fn parse(header: &str, body: &str) -> Vec<FileDiff> {
        DiffParser::parse(&format!(
            "diff --git a/src/worker.rs b/src/worker.rs\n--- a/src/worker.rs\n+++ b/src/worker.rs\n@@ -10,5 +10,12 @@ {header}\n{body}"
        ))
    }

    #[test]
    fn test_detects_sync_mutex_across_await() {
        let files = parse(
            "pub async fn process_job(pool: &Pool) {",
            "+    let guard = pool.lock().unwrap();\n+    fetch_remote_data().await;\n }\n",
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert_eq!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::SyncMutexAcrossAwait
        );
        assert_eq!(hazards[0].severity, "HIGH");
    }

    #[test]
    fn async_guard_across_io_is_medium_and_labelled_correctly() {
        let files = parse(
            "impl PaymentService {",
            "+    pub async fn process_checkout(&self) {\n+        let mut guard = self.balance_lock.lock().await;\n+        let charge_id = self.gateway.charge(10).await?;\n+        guard.available -= 10;\n+    }\n",
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert_eq!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::AsyncMutexHeldAcrossAwait
        );
        assert_eq!(hazards[0].severity, "MEDIUM");
        assert_eq!(
            hazards[0].line_number, 12,
            "the await line, not the lock line"
        );
    }

    #[test]
    fn guard_from_context_line_with_added_await_is_reported() {
        let files = DiffParser::parse(
            "diff --git a/src/payment_service.rs b/src/payment_service.rs\n--- a/src/payment_service.rs\n+++ b/src/payment_service.rs\n@@ -32,7 +32,12 @@ impl PaymentService {\n     pub async fn process_checkout(&self, amount_cents: u64) -> Result<String, String> {\n         let mut guard = self.balance_lock.lock().await;\n \n         if guard.available_cents < amount_cents {\n             return Err(\"Insufficient balance\".to_string());\n         }\n \n+        let charge_id = self.gateway.charge(amount_cents).await?;\n+        guard.available_cents -= amount_cents;\n+        Ok(charge_id)\n     }\n }\n",
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert_eq!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::AsyncMutexHeldAcrossAwait
        );
        assert_eq!(hazards[0].line_number, 39);
    }

    #[test]
    fn temporary_guard_and_dropped_guard_are_not_reported() {
        let files = parse(
            "pub async fn tick(&self) {",
            "+    self.counter.lock().unwrap().push(1);\n+    let guard = self.state.lock().unwrap();\n+    drop(guard);\n+    refresh().await;\n+    {\n+        let g = self.state.lock().unwrap();\n+        g.len();\n+    }\n+    refresh().await;\n }\n",
        );
        assert!(DeadlockDetector::analyze_diff(&files).is_empty());
    }

    #[test]
    fn test_detects_lock_order_inversion() {
        let files = parse(
            "fn transfer_a() {",
            "+    let a = account_a.lock().unwrap();\n+    let b = account_b.lock().unwrap();\n+}\n+fn transfer_b() {\n+    let b = account_b.lock().unwrap();\n+    let a = account_a.lock().unwrap();\n+}\n",
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert!(
            hazards
                .iter()
                .any(|h| h.hazard_kind == ConcurrencyHazardKind::LockOrderInversion),
            "{hazards:?}"
        );
    }

    #[test]
    fn detects_double_locking_but_allows_read_read() {
        let files = parse(
            "fn update(&self) {",
            "+    let first = self.cache.lock().unwrap();\n+    let second = self.cache.lock().unwrap();\n+    let r1 = self.index.read().unwrap();\n+    let r2 = self.index.read().unwrap();\n }\n",
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert_eq!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::DoubleLockingSelf
        );
    }

    #[test]
    fn go_lock_without_unlock_is_tracked() {
        let files = DiffParser::parse(
            "diff --git a/svc/cache.go b/svc/cache.go\n--- a/svc/cache.go\n+++ b/svc/cache.go\n@@ -1,3 +1,8 @@\n+func (c *Cache) Set(k string) {\n+\tc.mu.Lock()\n+\tc.mu.Lock()\n+\tc.mu.Unlock()\n+}\n",
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert_eq!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::DoubleLockingSelf
        );
    }

    fn diff_for(path: &str, lines: &[&str]) -> Vec<FileDiff> {
        let body: String = lines.iter().map(|l| format!("+{l}\n")).collect();
        crate::diff_parser::DiffParser::parse(&format!(
            "diff --git a/{path} b/{path}\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{} @@\n{body}",
            lines.len()
        ))
    }

    #[test]
    fn java_synchronized_order_inversion_is_reported_but_reentrant_nesting_is_not() {
        let files = diff_for(
            "src/main/java/app/Transfer.java",
            &[
                "public class Transfer {",
                "    void a(Object x, Object y) {",
                "        synchronized (x) {",
                "            synchronized (y) {",
                "                work();",
                "            }",
                "        }",
                "    }",
                "    void b(Object x, Object y) {",
                "        synchronized (y) {",
                "            synchronized (x) {",
                "                work();",
                "            }",
                "        }",
                "    }",
                "    void c(Object x) {",
                "        synchronized (x) {",
                "            synchronized (x) {",
                "                work();",
                "            }",
                "        }",
                "    }",
                "}",
            ],
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert!(matches!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::LockOrderInversion
        ));
        assert_eq!(hazards[0].line_number, 4);
    }

    #[test]
    fn python_acquire_inversion_and_double_acquire_are_reported() {
        let files = diff_for(
            "app/transfer.py",
            &[
                "def move_a(a, b):",
                "    a.acquire()",
                "    b.acquire()",
                "    b.release()",
                "    a.release()",
                "",
                "def move_b(a, b):",
                "    b.acquire()",
                "    a.acquire()",
                "    a.acquire()",
                "    a.release()",
                "    b.release()",
            ],
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        let kinds: Vec<_> = hazards
            .iter()
            .map(|h| (h.line_number, h.hazard_kind.clone()))
            .collect();
        assert!(
            kinds.contains(&(10, ConcurrencyHazardKind::DoubleLockingSelf)),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&(3, ConcurrencyHazardKind::LockOrderInversion)),
            "{kinds:?}"
        );
    }

    #[test]
    fn cpp_lock_guard_inversion_is_reported_and_scoped_by_braces() {
        let files = diff_for(
            "src/bank.cpp",
            &[
                "void transfer_ab(Account& a, Account& b) {",
                "    std::lock_guard<std::mutex> la(a.m);",
                "    std::lock_guard<std::mutex> lb(b.m);",
                "}",
                "void transfer_ba(Account& a, Account& b) {",
                "    std::lock_guard<std::mutex> lb(b.m);",
                "    std::lock_guard<std::mutex> la(a.m);",
                "}",
                "void again(Account& a) {",
                "    std::lock_guard<std::mutex> la(a.m);",
                "}",
            ],
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        assert_eq!(hazards.len(), 1, "{hazards:?}");
        assert!(matches!(
            hazards[0].hazard_kind,
            ConcurrencyHazardKind::LockOrderInversion
        ));
        assert_eq!(hazards[0].line_number, 3);
    }

    #[test]
    fn rust_files_ignore_the_foreign_lock_dialects() {
        let files = diff_for(
            "src/lib.rs",
            &[
                "fn f(m: &Mutex<u8>) {",
                "    m.lock();",
                "    m.lock();",
                "}",
            ],
        );
        assert!(DeadlockDetector::analyze_diff(&files).is_empty());
    }

    #[test]
    fn python_with_blocks_are_scoped_by_indentation() {
        let files = diff_for(
            "app/accounts.py",
            &[
                "def move_a(self):",
                "    with self.lock_a:",
                "        with self.lock_b:",
                "            self.n += 1",
                "    with self.lock_b:",
                "        pass",
                "",
                "def move_b(self):",
                "    with self.lock_b:",
                "        with self.lock_a:",
                "            self.n -= 1",
                "",
                "def reenter(self):",
                "    with self.lock_a:",
                "        with self.lock_a:",
                "            pass",
                "",
                "def files_are_not_locks(self):",
                "    with open(path) as f:",
                "        with self.session:",
                "            pass",
            ],
        );
        let hazards = DeadlockDetector::analyze_diff(&files);
        let kinds: Vec<_> = hazards
            .iter()
            .map(|h| (h.line_number, h.hazard_kind.clone()))
            .collect();
        assert!(
            kinds.contains(&(3, ConcurrencyHazardKind::LockOrderInversion)),
            "{kinds:?}"
        );
        assert!(
            kinds.contains(&(15, ConcurrencyHazardKind::DoubleLockingSelf)),
            "{kinds:?}"
        );
        assert_eq!(
            kinds.len(),
            2,
            "line 5 re-takes lock_b after lock_a was released: {kinds:?}"
        );
    }
}
