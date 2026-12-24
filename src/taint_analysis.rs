//! Lightweight, deterministic taint analysis over the added lines of a diff.
//!
//! The analyzer tracks variables initialised from untrusted sources (HTTP
//! input, CLI arguments, environment, files) through assignments and reports
//! them when they reach a dangerous sink (SQL, shell, filesystem, eval)
//! without an obvious sanitizer in between. It is intentionally conservative:
//! identifiers are matched as whole words, parameterised SQL and `Command::arg`
//! calls are not reported, and every finding carries the full propagation
//! trace so a reviewer can verify it in seconds.

use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Where untrusted data comes from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TaintSourceKind {
    HttpBodyOrParam,
    CliArgument,
    EnvironmentVariable,
    NetworkSocket,
    FileSystemInput,
}

/// Where untrusted data must never arrive unsanitized.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TaintSinkKind {
    SqlExecution,
    CommandExecution,
    PathTraversal,
    EvalOrDynamicCode,
    UnescapedHtmlOutput,
}

impl TaintSinkKind {
    pub fn cwe_id(&self) -> &'static str {
        match self {
            TaintSinkKind::SqlExecution => "CWE-89",
            TaintSinkKind::CommandExecution => "CWE-78",
            TaintSinkKind::PathTraversal => "CWE-22",
            TaintSinkKind::EvalOrDynamicCode => "CWE-94",
            TaintSinkKind::UnescapedHtmlOutput => "CWE-79",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            TaintSinkKind::SqlExecution => "SQL execution",
            TaintSinkKind::CommandExecution => "command execution",
            TaintSinkKind::PathTraversal => "filesystem path",
            TaintSinkKind::EvalOrDynamicCode => "dynamic code evaluation",
            TaintSinkKind::UnescapedHtmlOutput => "unescaped HTML output",
        }
    }
}

/// A detected unsanitized flow from a source to a sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintVulnerability {
    pub file_path: String,
    pub line_number: usize,
    pub source_variable: String,
    pub source_kind: TaintSourceKind,
    pub sink_kind: TaintSinkKind,
    pub sink_expression: String,
    pub propagation_trace: Vec<String>,
    /// "HIGH" for HTTP/network sources, "MEDIUM" for local sources (CLI, env, files).
    pub severity: String,
    pub cwe_id: String,
    pub description: String,
    pub suggested_sanitizer: String,
}

static SOURCE_PATTERNS: LazyLock<Vec<(TaintSourceKind, Regex)>> = LazyLock::new(|| {
    vec![
        (
            TaintSourceKind::HttpBodyOrParam,
            Regex::new(r"(?i:(?:\breq|\brequest|\bctx)\.(?:body|query|param|params|headers?|text|json|form|get_param|get_query)\b)|\bc\.(?:Query|Param|PostForm|GetHeader|BindJSON|ShouldBind)\(|\bPath\(|\bQuery\(|\bJson\(|\bForm\(|\bFormData\(|request\.(?:GET|POST|args|form|values)\b|\$_(?:GET|POST|REQUEST|COOKIE)\b").unwrap(),
        ),
        (
            TaintSourceKind::NetworkSocket,
            Regex::new(r"socket\.recv|\.read_to_string\(&mut|stream\.read\(|conn\.read\(").unwrap(),
        ),
        (
            TaintSourceKind::CliArgument,
            Regex::new(r"std::env::args|env::args|process\.argv|sys\.argv|os\.Args\b").unwrap(),
        ),
        (
            TaintSourceKind::EnvironmentVariable,
            Regex::new(r"std::env::var|env::var|os\.environ|os\.getenv|process\.env|os\.Getenv").unwrap(),
        ),
        (
            TaintSourceKind::FileSystemInput,
            Regex::new(r"fs::read_to_string|std::fs::read\b|open\([^)]*\)\.read").unwrap(),
        ),
    ]
});

static SINK_PATTERNS: LazyLock<Vec<(TaintSinkKind, Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            TaintSinkKind::SqlExecution,
            Regex::new(r"(?i)(?:sqlx::query|sqlx::query_as|conn\.execute|db\.query|db\.execute|pool\.query|cursor\.execute|session\.execute|raw_query|\.raw\(|knex\.raw|sequelize\.query|\$wpdb->query|mysqli_query|pg_query)\s*\(").unwrap(),
            "Use parameterised queries ($1, ?, named binds) or the ORM's query builder instead of interpolating values into SQL text",
        ),
        (
            TaintSinkKind::CommandExecution,
            Regex::new(r"(?i)(?:Command::new|std::process::Command|child_process\.exec|execSync|subprocess\.(?:run|call|Popen|check_output)|os\.system|shell_exec|exec\.Command|\bsystem\(|\bpopen\()\s*").unwrap(),
            "Validate the value against an allow-list, pass it as a separate argument (never through `sh -c`) and avoid building command strings",
        ),
        (
            TaintSinkKind::PathTraversal,
            Regex::new(r"(?i)(?:fs::read|fs::write|fs::remove|fs::create_dir|fs::rename|std::fs::|File::open|File::create|\bopen|os\.path\.join|path\.join|readFile|writeFile|os\.Open|ioutil\.ReadFile)\w*\s*\(").unwrap(),
            "Reject `..` segments, canonicalize the path and verify it stays inside the allowed base directory before touching the filesystem",
        ),
        (
            TaintSinkKind::EvalOrDynamicCode,
            Regex::new(r"(?i)\b(?:eval|exec|vm\.runInThisContext|new Function|pickle\.loads|yaml\.load)\s*\(").unwrap(),
            "Never evaluate untrusted input as code; use a data format with a safe parser instead",
        ),
        (
            TaintSinkKind::UnescapedHtmlOutput,
            Regex::new(r"(?i)innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(|Html\(format!|\|safe\b|Markup\(").unwrap(),
            "Escape the value for HTML or use the framework's safe templating API",
        ),
    ]
});

static SANITIZER_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![Regex::new(
        r"(?i)sanitize|validate|escape|encode|parse::<|\.parse\(|clean_|whitelist|allowlist|verify_|canonicalize|shell_escape|shlex|quote\(|int\(|to_i\b|Number\(|parseInt|strconv\.",
    )
    .unwrap()]
});

static ASSIGNMENT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:let\s+(?:mut\s+)?|const\s+|var\s+|\$)?([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*:\s*[^=]+)?\s*(?::?=)\s*(.+?);?\s*$").unwrap()
});

/// Whole-word identifier match (`id` must not match `valid`).
fn contains_identifier(text: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = text[start..].find(ident) {
        let begin = start + pos;
        let end = begin + ident.len();
        let before_ok =
            begin == 0 || !(bytes[begin - 1].is_ascii_alphanumeric() || bytes[begin - 1] == b'_');
        let after_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = begin + 1;
        if start >= text.len() {
            break;
        }
    }
    false
}

/// True when the expression builds a string from parts (format!, concatenation, templates).
fn is_string_composition(expr: &str) -> bool {
    expr.contains("format!(")
        || expr.contains("+ \"")
        || expr.contains("\" +")
        || expr.contains("+ '")
        || expr.contains("' +")
        || expr.contains("${")
        || expr.contains("f\"")
        || expr.contains("f'")
        || expr.contains(".format(")
        || expr.contains("% (")
        || expr.contains("fmt.Sprintf(")
        || expr.contains("String.format(")
        || expr.contains("strconv.Itoa(")
        || expr.contains(".concat(")
}

/// True when the SQL statement on this line is parameterised (so an identifier on the line is a bind argument).
fn sql_is_parameterised(line: &str) -> bool {
    line.contains(".bind(")
        || line.contains("$1")
        || line.contains("?)")
        || line.contains(", ?")
        || line.contains("%s\"")
        || line.contains(":param")
        || line.contains("@p")
}

#[derive(Clone)]
struct Tainted {
    kind: TaintSourceKind,
    trace: Vec<String>,
    /// The value is a string composed from tainted parts (e.g. an SQL text or a shell command).
    composed: bool,
}

fn severity_for(kind: &TaintSourceKind) -> &'static str {
    match kind {
        TaintSourceKind::HttpBodyOrParam | TaintSourceKind::NetworkSocket => "HIGH",
        _ => "MEDIUM",
    }
}

fn source_label(kind: &TaintSourceKind) -> &'static str {
    match kind {
        TaintSourceKind::HttpBodyOrParam => "HTTP request data",
        TaintSourceKind::CliArgument => "command-line arguments",
        TaintSourceKind::EnvironmentVariable => "an environment variable",
        TaintSourceKind::NetworkSocket => "a network socket",
        TaintSourceKind::FileSystemInput => "file contents",
    }
}

pub struct TaintAnalyzer;

impl TaintAnalyzer {
    /// Analyzes the added lines of a single file.
    pub fn analyze_file(file_diff: &FileDiff) -> Vec<TaintVulnerability> {
        let mut vulnerabilities = Vec::new();
        let mut tainted: HashMap<String, Tainted> = HashMap::new();
        let mut sanitized: HashSet<String> = HashSet::new();
        let mut reported: HashSet<(usize, String)> = HashSet::new();

        for hunk in &file_diff.hunks {
            for line in &hunk.lines {
                // Removed lines are gone; context lines feed the state, added lines can be reported.
                if line.origin == '-' {
                    continue;
                }
                let is_added = line.origin == '+';
                let line_num = line.new_lineno.unwrap_or(hunk.new_start);
                let content = line.content.trim();
                if content.starts_with("//")
                    || content.starts_with('#')
                    || content.starts_with("--")
                {
                    continue;
                }

                // 1. Assignments: new sources, propagation and sanitization.
                if let Some(caps) = ASSIGNMENT_REGEX.captures(content) {
                    let var_name = caps[1].to_string();
                    let expr = caps[2].to_string();
                    let mut handled = false;

                    for (kind, pattern) in SOURCE_PATTERNS.iter() {
                        if pattern.is_match(&expr) {
                            tainted.insert(
                                var_name.clone(),
                                Tainted {
                                    kind: kind.clone(),
                                    trace: vec![format!("L{line_num}: `{var_name}` initialised from untrusted {}: `{}`", source_label(kind), expr.trim())],
                                    composed: is_string_composition(&expr),
                                },
                            );
                            sanitized.remove(&var_name);
                            handled = true;
                            break;
                        }
                    }

                    if !handled {
                        let sources: Vec<(String, Tainted)> = tainted
                            .iter()
                            .filter(|(name, _)| {
                                contains_identifier(&expr, name) && !sanitized.contains(*name)
                            })
                            .map(|(n, t)| (n.clone(), t.clone()))
                            .collect();
                        if let Some((src_name, src)) = sources.into_iter().next() {
                            if SANITIZER_PATTERNS.iter().any(|p| p.is_match(&expr)) {
                                sanitized.insert(var_name.clone());
                                tainted.remove(&var_name);
                            } else {
                                let mut trace = src.trace.clone();
                                trace.push(format!("L{line_num}: `{var_name}` derived from tainted `{src_name}`: `{}`", expr.trim()));
                                tainted.insert(
                                    var_name.clone(),
                                    Tainted {
                                        kind: src.kind.clone(),
                                        trace,
                                        composed: src.composed || is_string_composition(&expr),
                                    },
                                );
                                sanitized.remove(&var_name);
                            }
                        } else if tainted.contains_key(&var_name) {
                            // Reassigned from a clean expression.
                            tainted.remove(&var_name);
                        }
                    }
                }

                // 2. Sinks.
                for (sink_kind, sink_pattern, suggestion) in SINK_PATTERNS.iter() {
                    if !is_added || !sink_pattern.is_match(content) {
                        continue;
                    }

                    // 2a. Source and sink on the same line, no variable in between.
                    // Reads from files or sockets are outputs of the call, never an inline argument.
                    let inline_source = SOURCE_PATTERNS
                        .iter()
                        .filter(|(k, _)| {
                            !matches!(
                                k,
                                TaintSourceKind::FileSystemInput | TaintSourceKind::NetworkSocket
                            )
                        })
                        .find(|(_, p)| p.is_match(content))
                        .map(|(k, _)| k.clone());
                    if let Some(kind) = inline_source {
                        let key = (line_num, "<inline>".to_string());
                        if reported.insert(key) {
                            vulnerabilities.push(Self::finding(
                                file_diff,
                                line_num,
                                "<inline expression>",
                                &kind,
                                sink_kind,
                                content,
                                vec![format!(
                                    "L{line_num}: untrusted {} used directly inside a {} call",
                                    source_label(&kind),
                                    sink_kind.label()
                                )],
                                suggestion,
                            ));
                        }
                        continue;
                    }

                    // 2b. A tainted variable reaches the sink.
                    for (var_name, info) in &tainted {
                        if sanitized.contains(var_name) || !contains_identifier(content, var_name) {
                            continue;
                        }
                        let dangerous = match sink_kind {
                            TaintSinkKind::SqlExecution => {
                                info.composed
                                    || is_string_composition(content)
                                    || !sql_is_parameterised(content)
                            }
                            TaintSinkKind::CommandExecution => {
                                info.composed
                                    || is_string_composition(content)
                                    || content.contains("-c")
                                    || content.contains(&format!("Command::new({var_name}"))
                                    || content.contains(&format!("exec.Command({var_name}"))
                                    || content.contains("shell=True")
                            }
                            _ => true,
                        };
                        if !dangerous {
                            continue;
                        }
                        let key = (line_num, var_name.clone());
                        if reported.insert(key) {
                            vulnerabilities.push(Self::finding(
                                file_diff,
                                line_num,
                                var_name,
                                &info.kind,
                                sink_kind,
                                content,
                                info.trace.clone(),
                                suggestion,
                            ));
                        }
                    }
                }
            }
        }

        vulnerabilities
    }

    #[allow(clippy::too_many_arguments)]
    fn finding(
        file_diff: &FileDiff,
        line_number: usize,
        source_variable: &str,
        source_kind: &TaintSourceKind,
        sink_kind: &TaintSinkKind,
        sink_expression: &str,
        trace: Vec<String>,
        suggestion: &str,
    ) -> TaintVulnerability {
        TaintVulnerability {
            file_path: file_diff.new_path.clone(),
            line_number,
            source_variable: source_variable.to_string(),
            source_kind: source_kind.clone(),
            sink_kind: sink_kind.clone(),
            sink_expression: sink_expression.to_string(),
            propagation_trace: trace,
            severity: severity_for(source_kind).to_string(),
            cwe_id: sink_kind.cwe_id().to_string(),
            description: format!(
                "Untrusted data from {} (`{}`) reaches a {} sink without a recognizable sanitizer.",
                source_label(source_kind),
                source_variable,
                sink_kind.label()
            ),
            suggested_sanitizer: suggestion.to_string(),
        }
    }

    /// Analyzes every file in a diff.
    pub fn analyze_diff(files: &[FileDiff]) -> Vec<TaintVulnerability> {
        files.iter().flat_map(Self::analyze_file).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    fn diff(body: &str) -> Vec<FileDiff> {
        DiffParser::parse(&format!(
            "diff --git a/src/api.rs b/src/api.rs\n--- a/src/api.rs\n+++ b/src/api.rs\n@@ -10,4 +10,9 @@ pub async fn handle(req: Request) {{\n{body} }}\n"
        ))
    }

    #[test]
    fn test_taint_flow_to_sql_injection() {
        let files = diff(
            "+    let user_input = req.query(\"user_id\");\n+    let query = format!(\"SELECT * FROM users WHERE id = '{}'\", user_input);\n+    db.query(&query).await;\n",
        );
        let vulns = TaintAnalyzer::analyze_diff(&files);
        assert_eq!(vulns.len(), 1, "{vulns:?}");
        let v = &vulns[0];
        assert_eq!(v.sink_kind, TaintSinkKind::SqlExecution);
        assert_eq!(v.source_kind, TaintSourceKind::HttpBodyOrParam);
        assert_eq!(v.severity, "HIGH");
        assert_eq!(v.cwe_id, "CWE-89");
        assert_eq!(v.propagation_trace.len(), 2);
    }

    #[test]
    fn test_taint_flow_with_sanitizer_suppressed() {
        let files = diff(
            "+    let raw_input = req.query(\"file\");\n+    let safe_input = sanitize_path(raw_input);\n+    fs::read_to_string(&safe_input);\n",
        );
        assert!(TaintAnalyzer::analyze_diff(&files).is_empty());
    }

    #[test]
    fn parameterised_sql_is_not_reported() {
        let files = diff(
            "+    let user_id = req.query(\"user_id\");\n+    sqlx::query(\"SELECT * FROM users WHERE id = $1\").bind(user_id).fetch_one(&pool).await;\n",
        );
        assert!(TaintAnalyzer::analyze_diff(&files).is_empty());
    }

    #[test]
    fn identifiers_are_matched_as_whole_words() {
        let files = diff(
            "+    let id = req.query(\"id\");\n+    let valid = compute();\n+    db.query(&format!(\"SELECT {}\", valid)).await;\n",
        );
        assert!(TaintAnalyzer::analyze_diff(&files).is_empty());
    }

    #[test]
    fn source_on_context_line_with_added_sink_is_reported() {
        let files = DiffParser::parse(
            "diff --git a/src/api.rs b/src/api.rs\n--- a/src/api.rs\n+++ b/src/api.rs\n@@ -10,3 +10,4 @@ pub async fn handle(req: Request) {\n     let user_id = req.query(\"user_id\");\n     log(&user_id);\n+    db.query(&format!(\"SELECT * FROM users WHERE id = {}\", user_id)).await;\n }\n",
        );
        let vulns = TaintAnalyzer::analyze_diff(&files);
        assert_eq!(vulns.len(), 1, "{vulns:?}");
        assert_eq!(vulns[0].line_number, 12);
    }

    #[test]
    fn inline_source_inside_sink_is_reported() {
        let files = diff(
            "+    Command::new(\"sh\").arg(\"-c\").arg(format!(\"ls {}\", req.query(\"dir\"))).output();\n",
        );
        let vulns = TaintAnalyzer::analyze_diff(&files);
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0].sink_kind, TaintSinkKind::CommandExecution);
        assert_eq!(vulns[0].source_variable, "<inline expression>");
    }

    #[test]
    fn local_sources_are_medium_severity() {
        let files = diff(
            "+    let target = std::env::var(\"TARGET\").unwrap();\n+    std::fs::remove_file(&target);\n",
        );
        let vulns = TaintAnalyzer::analyze_diff(&files);
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0].severity, "MEDIUM");
        assert_eq!(vulns[0].sink_kind, TaintSinkKind::PathTraversal);
    }
}
