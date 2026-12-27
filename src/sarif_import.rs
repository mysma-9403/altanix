//! Import of SARIF 2.1.0 reports produced by other tools (semgrep, eslint,
//! ruff, gosec, trivy, CodeQL, ...) so that their results show up in the same
//! review as Altanix's own findings: reviewdog-style aggregation.
//!
//! The parser is deliberately forgiving. A malformed run or result is skipped,
//! never fatal, because one broken entry must not hide the rest of a report.
//! Only text that is not JSON, or JSON without a `runs` array, is an error.

use crate::models::{CommentCategory, FindingSource, InlineComment, Severity};
use anyhow::Context;
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

/// `CWE-89`, `cwe-079`, `external/cwe/cwe-89`: the digits are capture group 1.
static CWE_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bCWE-0*(\d+)\b").unwrap());

/// Rule ids that are themselves a vulnerability identifier (trivy, grype, osv-scanner).
static CVE_OR_GHSA_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$").unwrap()
});

/// Name used when `runs[].tool.driver.name` is missing or empty.
const UNKNOWN_TOOL: &str = "unknown tool";

/// Confidence attached to every imported finding: the producing tool already
/// decided it is real, Altanix only relays it.
const IMPORTED_CONFIDENCE: f64 = 0.85;

/// One result read from a SARIF file, normalised.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportedFinding {
    /// `runs[].tool.driver.name`, or `"unknown tool"` when absent.
    pub tool: String,
    /// `result.ruleId`, else the id of the rule reached through `ruleIndex`, else `""`.
    pub rule_id: String,
    /// `result.message.text` (or `.markdown`), trimmed; falls back to the rule's
    /// message string or short/full description.
    pub message: String,
    /// `"error"`, `"warning"`, `"note"` or `"none"`: `result.level`, else the rule's
    /// `defaultConfiguration.level`, else `"warning"`.
    pub level: String,
    /// Repository-relative path when it can be derived (see `normalise_path`),
    /// forward slashes, no `file://` scheme, percent-escapes decoded.
    pub file_path: String,
    /// `region.startLine`; `0` when the result has no line (file-level finding).
    pub start_line: usize,
    /// `region.endLine`, or `start_line` when absent or before it.
    pub end_line: usize,
    /// `rule.helpUri`.
    pub help_uri: Option<String>,
    /// `rule.properties.tags`, lower-cased and de-duplicated.
    pub tags: Vec<String>,
    /// First CWE reference found in the tags, the result's `taxa` or the rule's
    /// `relationships`, as `CWE-<digits>` without leading zeros.
    pub cwe_id: Option<String>,
}

impl ImportedFinding {
    /// True when a CWE link or a security/vulnerability tag marks the finding
    /// as a security issue.
    fn is_security(&self) -> bool {
        self.cwe_id.is_some()
            || self
                .tags
                .iter()
                .any(|tag| tag.contains("security") || tag.contains("vulnerab"))
    }
}

/// Parses SARIF 2.1.0 text into normalised findings, in document order.
///
/// Malformed runs and results are skipped, never fatal. Results whose `kind`
/// is `pass` or `notApplicable` describe checks that found nothing and are
/// skipped as well. `repo_root` (an absolute path) lets absolute artifact URIs
/// and `uriBaseId`-relative ones be expressed relative to the repository.
pub fn parse_sarif(text: &str, repo_root: Option<&Path>) -> anyhow::Result<Vec<ImportedFinding>> {
    let document: Value = serde_json::from_str(text).context("SARIF report is not valid JSON")?;
    let runs = document
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("SARIF report has no `runs` array"))?;

    let mut findings = Vec::new();
    for run in runs {
        // A run without a `results` array is either empty or malformed: nothing to import.
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        let context = RunContext::new(run);
        findings.extend(
            results
                .iter()
                .filter_map(|result| context.parse_result(result, repo_root)),
        );
    }
    Ok(findings)
}

/// Converts an imported finding into an inline comment of the review.
///
/// - severity: `error` -> High, `warning` -> Medium, `note`/`none` -> Low; a CWE id
///   or a security/vulnerability tag raises Medium to High
/// - category: Security for a CWE id or a security/vulnerability tag, Performance
///   for a `performance` tag, else Bug
/// - `cve_or_ghsa_id` is filled when the rule id itself is a CVE or GHSA identifier
///   (vulnerability scanners such as trivy use those as rule ids)
/// - `start_line` 0 is kept as is; the caller demotes such findings to file level
pub fn to_inline_comment(f: &ImportedFinding) -> InlineComment {
    let security = f.is_security();
    let severity = match f.level.as_str() {
        "error" => Severity::High,
        "warning" if security => Severity::High,
        "warning" => Severity::Medium,
        _ => Severity::Low,
    };
    let category = if security {
        CommentCategory::Security
    } else if f.tags.iter().any(|tag| tag.contains("performance")) {
        CommentCategory::Performance
    } else {
        CommentCategory::Bug
    };

    let title = if f.rule_id.is_empty() {
        f.tool.clone()
    } else {
        format!("{}: {}", f.tool, f.rule_id)
    };
    let mut comment_body = format!("### 🔌 {title}\n{}", f.message);
    if let Some(uri) = &f.help_uri {
        comment_body.push_str(&format!("\n\n[Rule documentation]({uri})"));
    }

    let cve_or_ghsa_id = CVE_OR_GHSA_REGEX.is_match(&f.rule_id).then(|| {
        // Upper-case only the scheme: GHSA suffixes are canonically lower-case.
        let (scheme, rest) = f.rule_id.split_at(4);
        format!("{}{rest}", scheme.to_ascii_uppercase())
    });

    InlineComment {
        file_path: f.file_path.clone(),
        start_line: f.start_line,
        end_line: f.end_line,
        category,
        severity,
        confidence_score: IMPORTED_CONFIDENCE,
        cwe_id: f.cwe_id.clone(),
        cve_or_ghsa_id,
        reasoning_chain: format!("Imported from a SARIF report produced by {}.", f.tool),
        comment_body,
        suggested_code_replacement: None,
        source: FindingSource::Static,
    }
}

/// Per-run lookup tables: the tool name, its rule metadata and the URI bases
/// that relative artifact locations are expressed against.
struct RunContext<'a> {
    tool: String,
    /// `tool.driver.rules`.
    rules: &'a [Value],
    /// `tool.extensions`; CodeQL keeps query-pack rules there and points at them
    /// through `result.rule.toolComponent.index`.
    extensions: &'a [Value],
    /// `originalUriBaseIds`: base id -> base URI.
    uri_bases: HashMap<&'a str, &'a str>,
}

impl<'a> RunContext<'a> {
    fn new(run: &'a Value) -> Self {
        let driver = run.pointer("/tool/driver");
        let tool = driver
            .and_then(|driver| driver.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(UNKNOWN_TOOL)
            .to_string();
        let rules = driver
            .and_then(|driver| driver.get("rules"))
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let extensions = run
            .pointer("/tool/extensions")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let uri_bases = run
            .get("originalUriBaseIds")
            .and_then(Value::as_object)
            .map(|bases| {
                bases
                    .iter()
                    .filter_map(|(id, base)| {
                        let uri = base.get("uri")?.as_str()?;
                        Some((id.as_str(), uri))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            tool,
            rules,
            extensions,
            uri_bases,
        }
    }

    /// The rule a result refers to: by `ruleIndex` / `rule.index` (inside the
    /// extension named by `rule.toolComponent.index`, if any), else by id.
    fn lookup_rule(&self, result: &Value) -> Option<&'a Value> {
        let rule_ref = result.get("rule");
        let rules = rule_ref
            .and_then(|reference| reference.pointer("/toolComponent/index"))
            .and_then(Value::as_u64)
            .and_then(as_usize)
            .and_then(|index| self.extensions.get(index))
            .and_then(|extension| extension.get("rules"))
            .and_then(Value::as_array)
            .map_or(self.rules, Vec::as_slice);
        let by_index = result
            .get("ruleIndex")
            .or_else(|| rule_ref?.get("index"))
            .and_then(Value::as_u64)
            .and_then(as_usize)
            .and_then(|index| rules.get(index));
        let id = result
            .get("ruleId")
            .or_else(|| rule_ref?.get("id"))
            .and_then(Value::as_str);
        let by_id = || {
            let id = id?;
            rules
                .iter()
                .find(|rule| rule.get("id").and_then(Value::as_str) == Some(id))
        };
        match by_index {
            // A sloppy producer whose index points at a different rule: trust the id.
            Some(rule) if id.is_some() && rule.get("id").and_then(Value::as_str) != id => {
                by_id().or(Some(rule))
            }
            Some(rule) => Some(rule),
            None => by_id(),
        }
    }

    /// `None` for results that are not findings or lack a usable location.
    fn parse_result(&self, result: &Value, repo_root: Option<&Path>) -> Option<ImportedFinding> {
        if matches!(
            result.get("kind").and_then(Value::as_str),
            Some("pass" | "notApplicable")
        ) {
            return None;
        }
        let physical = physical_location(result)?;
        let uri = artifact_uri(physical)?;
        let base = physical
            .pointer("/artifactLocation/uriBaseId")
            .and_then(Value::as_str)
            .and_then(|id| self.uri_bases.get(id).copied());
        let file_path = normalise_path(uri, base, repo_root);
        if file_path.is_empty() {
            return None;
        }
        let region = physical.get("region");
        let start_line = line(region, "startLine").unwrap_or(0);
        let end_line = line(region, "endLine")
            .filter(|end| *end >= start_line)
            .unwrap_or(start_line);

        let rule = self.lookup_rule(result);
        let rule_id = result
            .get("ruleId")
            .or_else(|| rule?.get("id"))
            .or_else(|| result.pointer("/rule/id"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let tags = tags_of(rule);
        let cwe_id = cwe_id(result, rule, &tags);

        Some(ImportedFinding {
            tool: self.tool.clone(),
            rule_id,
            message: message_text(result, rule),
            level: level_of(result, rule),
            file_path,
            start_line,
            end_line,
            help_uri: text_of(rule.and_then(|rule| rule.get("helpUri"))),
            tags,
            cwe_id,
        })
    }
}

fn as_usize(n: u64) -> Option<usize> {
    usize::try_from(n).ok()
}

/// The first `physicalLocation` that names an artifact.
fn physical_location(result: &Value) -> Option<&Value> {
    result
        .get("locations")?
        .as_array()?
        .iter()
        .filter_map(|location| location.get("physicalLocation"))
        .find(|physical| artifact_uri(physical).is_some())
}

fn artifact_uri(physical: &Value) -> Option<&str> {
    let uri = physical.pointer("/artifactLocation/uri")?.as_str()?.trim();
    (!uri.is_empty()).then_some(uri)
}

fn line(region: Option<&Value>, key: &str) -> Option<usize> {
    region?.get(key)?.as_u64().and_then(as_usize)
}

/// Trimmed string content of a JSON value, `None` when absent or blank.
fn text_of(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// `message.text`, else `message.markdown`, else the rule's message string
/// referenced by `message.id`, else the rule's short or full description.
fn message_text(result: &Value, rule: Option<&Value>) -> String {
    let message = result.get("message");
    let own = message.and_then(|message| {
        text_of(message.get("text")).or_else(|| text_of(message.get("markdown")))
    });
    let message_string = || -> Option<String> {
        let id = message?.get("id")?.as_str()?;
        text_of(rule?.pointer(&format!("/messageStrings/{id}/text")))
    };
    let description = || -> Option<String> {
        let rule = rule?;
        text_of(rule.pointer("/shortDescription/text"))
            .or_else(|| text_of(rule.pointer("/fullDescription/text")))
    };
    own.or_else(message_string)
        .or_else(description)
        .unwrap_or_default()
}

/// `result.level`, else the rule's `defaultConfiguration.level`, else `warning`.
/// Values outside the SARIF vocabulary also fall back to `warning`.
fn level_of(result: &Value, rule: Option<&Value>) -> String {
    result
        .get("level")
        .or_else(|| rule?.pointer("/defaultConfiguration/level"))
        .and_then(Value::as_str)
        .map(|level| level.trim().to_ascii_lowercase())
        .filter(|level| matches!(level.as_str(), "error" | "warning" | "note" | "none"))
        .unwrap_or_else(|| "warning".to_string())
}

/// `rule.properties.tags`, lower-cased, blank entries dropped, duplicates removed.
fn tags_of(rule: Option<&Value>) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    let raw = rule
        .and_then(|rule| rule.pointer("/properties/tags"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    for tag in raw {
        let tag = tag.trim().to_lowercase();
        if !tag.is_empty() && !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags
}

/// First CWE reference in the (already lower-cased) tags, then in the result's
/// `taxa`, then in the rule's `relationships` targets.
fn cwe_id(result: &Value, rule: Option<&Value>, tags: &[String]) -> Option<String> {
    if let Some(cwe) = tags.iter().find_map(|tag| cwe_from_text(tag)) {
        return Some(cwe);
    }
    let taxa = result
        .get("taxa")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let relationship_targets = rule
        .and_then(|rule| rule.get("relationships"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|relationship| relationship.get("target"));
    taxa.chain(relationship_targets)
        .find_map(cwe_from_reference)
}

/// A `reportingDescriptorReference`: `{"id": "CWE-89"}`, or a bare number under
/// a CWE taxonomy such as `{"id": "89", "toolComponent": {"name": "CWE"}}`.
fn cwe_from_reference(reference: &Value) -> Option<String> {
    let id = reference.get("id")?.as_str()?.trim();
    if let Some(cwe) = cwe_from_text(id) {
        return Some(cwe);
    }
    let taxonomy = reference.pointer("/toolComponent/name")?.as_str()?;
    if !taxonomy.trim().eq_ignore_ascii_case("cwe") {
        return None;
    }
    id.parse::<u64>().ok().map(|number| format!("CWE-{number}"))
}

/// `CWE-<digits>` without leading zeros for any text containing a CWE reference.
fn cwe_from_text(text: &str) -> Option<String> {
    CWE_REGEX
        .captures(text)
        .map(|captures| format!("CWE-{}", &captures[1]))
}

/// Turns a SARIF artifact URI into the path the review uses.
///
/// `file://` is stripped, percent-escapes are decoded, backslashes become
/// slashes and leading `./` segments are removed. An absolute path inside
/// `repo_root` becomes relative to it; one outside is returned unchanged. A
/// relative URI is resolved against its `uriBaseId` only when that lets it be
/// expressed relative to `repo_root`; otherwise the tool's own relative path
/// is kept, because in practice it is already repository-relative.
fn normalise_path(uri: &str, base_uri: Option<&str>, repo_root: Option<&Path>) -> String {
    let path = clean_uri(uri);
    if is_absolute(&path) {
        return strip_root(&path, repo_root).unwrap_or(path);
    }
    if let Some(base) = base_uri.map(clean_uri).filter(|base| is_absolute(base)) {
        let joined = format!("{}/{path}", base.trim_end_matches('/'));
        if let Some(relative) = strip_root(&joined, repo_root) {
            return relative;
        }
    }
    path
}

/// Percent-escapes decoded, backslashes and `file://` removed, `./` prefixes dropped.
fn clean_uri(uri: &str) -> String {
    let mut path = percent_decode(uri.trim()).replace('\\', "/");
    if let Some(rest) = path.strip_prefix("file://") {
        // `file://localhost/x` and `file:///x` both denote `/x`;
        // `file:///C:/x` is the Windows drive path `C:/x`.
        let rest = rest.strip_prefix("localhost").unwrap_or(rest);
        path = match rest.as_bytes() {
            [b'/', drive, b':', b'/', ..] if drive.is_ascii_alphabetic() => rest[1..].to_string(),
            _ => rest.to_string(),
        };
    }
    while let Some(rest) = path.strip_prefix("./") {
        path = rest.to_string();
    }
    path
}

/// `/x` or `C:/x` (backslashes already normalised).
fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
        || matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

/// `path` relative to `repo_root`, when it lies inside it.
fn strip_root(path: &str, repo_root: Option<&Path>) -> Option<String> {
    let root = repo_root?.to_string_lossy().replace('\\', "/");
    let root = root.trim_end_matches('/');
    if root.is_empty() {
        return None;
    }
    // The separator check keeps `/repo-other/x` from matching root `/repo`.
    let rest = path.strip_prefix(root)?.strip_prefix('/')?;
    Some(rest.trim_start_matches('/').to_string())
}

/// Decodes `%XX` escapes; malformed sequences are kept verbatim.
fn percent_decode(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%')
            .then(|| bytes.get(i + 1..i + 3))
            .flatten()
            .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                decoded.push(byte);
                i += 3;
            }
            None => {
                decoded.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A semgrep-like run (rules with CWE tags, results referencing them through
    /// `ruleIndex`) and an eslint-like run (`level` on results, absolute `file://` URIs).
    const TWO_RUNS: &str = r#"{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Semgrep OSS",
          "rules": [
            {
              "id": "python.django.security.injection.sql.sql-injection-db-cursor-execute",
              "shortDescription": { "text": "Untrusted input reaches a raw SQL query" },
              "helpUri": "https://semgrep.dev/r/python.django.security.injection.sql",
              "defaultConfiguration": { "level": "error" },
              "properties": {
                "tags": [
                  "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
                  "OWASP-A03:2021 - Injection",
                  "security"
                ]
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleIndex": 0,
          "message": { "text": "  User-controlled data flows into cursor.execute().  " },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "./app/views.py" },
                "region": { "startLine": 42, "endLine": 44, "startColumn": 5 }
              }
            }
          ]
        },
        {
          "ruleIndex": 0,
          "message": { "text": "No location at all: malformed, must be skipped" }
        }
      ]
    },
    {
      "tool": {
        "driver": {
          "name": "ESLint",
          "rules": [
            { "id": "no-unused-vars", "shortDescription": { "text": "Disallow unused variables" } }
          ]
        }
      },
      "results": [
        {
          "ruleId": "no-unused-vars",
          "ruleIndex": 0,
          "level": "warning",
          "message": { "text": "'total' is assigned a value but never used." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "file:///home/dev/shop/src/cart%20utils.js" },
                "region": { "startLine": 7 }
              }
            }
          ]
        },
        {
          "ruleId": "eqeqeq",
          "level": "note",
          "message": { "markdown": "Expected `===`." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "file:///home/dev/shop/src/index.js" }
              }
            }
          ]
        }
      ]
    }
  ]
}"#;

    #[test]
    fn parses_two_runs_with_rule_lookup_levels_and_paths() {
        let findings = parse_sarif(TWO_RUNS, Some(Path::new("/home/dev/shop"))).unwrap();
        assert_eq!(findings.len(), 3, "{findings:#?}");

        let sql = &findings[0];
        assert_eq!(sql.tool, "Semgrep OSS");
        assert_eq!(
            sql.rule_id, "python.django.security.injection.sql.sql-injection-db-cursor-execute",
            "rule id comes from the rule reached through ruleIndex"
        );
        assert_eq!(
            sql.message,
            "User-controlled data flows into cursor.execute()."
        );
        assert_eq!(
            sql.level, "error",
            "falls back to defaultConfiguration.level"
        );
        assert_eq!(sql.file_path, "app/views.py");
        assert_eq!((sql.start_line, sql.end_line), (42, 44));
        assert_eq!(
            sql.help_uri.as_deref(),
            Some("https://semgrep.dev/r/python.django.security.injection.sql")
        );
        assert_eq!(sql.cwe_id.as_deref(), Some("CWE-89"));
        assert_eq!(sql.tags.len(), 3);
        assert!(sql.tags.contains(&"security".to_string()));
        assert!(
            sql.tags.iter().any(|tag| tag.starts_with("cwe-89:")),
            "tags are lower-cased: {:?}",
            sql.tags
        );

        let unused = &findings[1];
        assert_eq!(unused.tool, "ESLint");
        assert_eq!(unused.rule_id, "no-unused-vars");
        assert_eq!(unused.level, "warning");
        assert_eq!(unused.file_path, "src/cart utils.js");
        assert_eq!((unused.start_line, unused.end_line), (7, 7));
        assert_eq!(unused.cwe_id, None);
        assert_eq!(unused.help_uri, None);
        assert!(unused.tags.is_empty());

        let eqeqeq = &findings[2];
        assert_eq!(
            eqeqeq.rule_id, "eqeqeq",
            "ruleId is kept even without rule metadata"
        );
        assert_eq!(eqeqeq.message, "Expected `===`.");
        assert_eq!(eqeqeq.level, "note");
        assert_eq!(eqeqeq.file_path, "src/index.js");
        assert_eq!(
            (eqeqeq.start_line, eqeqeq.end_line),
            (0, 0),
            "no region means a file-level finding"
        );
    }

    #[test]
    fn rejects_text_without_a_runs_array() {
        assert!(parse_sarif("not json at all", None).is_err());
        assert!(parse_sarif(r#"{"version": "2.1.0"}"#, None).is_err());
        assert!(parse_sarif(r#"{"runs": {"tool": {}}}"#, None).is_err());
        assert!(parse_sarif(r#"{"runs": []}"#, None).unwrap().is_empty());
    }

    #[test]
    fn skips_malformed_runs_and_results_that_are_not_findings() {
        let text = json!({
            "runs": [
                42,
                {"tool": {"driver": {"name": "no results key"}}},
                {"results": [
                    {
                        "ruleId": "r", "kind": "pass", "message": {"text": "ok"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.go"}}}]
                    },
                    {
                        "ruleId": "r", "message": {"text": "no physical location"},
                        "locations": [{"logicalLocations": [{"name": "main"}]}]
                    },
                    {
                        "ruleId": "r", "message": {"text": "empty uri"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "  "}}}]
                    },
                    {
                        "ruleId": "r", "message": {"text": "kept"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "a.go"}, "region": {"startLine": 3}
                        }}]
                    }
                ]}
            ]
        })
        .to_string();
        let findings = parse_sarif(&text, None).unwrap();
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert_eq!(findings[0].tool, "unknown tool");
        assert_eq!(findings[0].message, "kept");
        assert_eq!(
            findings[0].level, "warning",
            "no level anywhere defaults to warning"
        );
        assert_eq!((findings[0].start_line, findings[0].end_line), (3, 3));
    }

    #[test]
    fn resolves_uri_base_ids_against_the_repo_root() {
        let text = json!({
            "runs": [{
                "tool": {"driver": {"name": "gosec"}},
                "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///work/repo/"}},
                "results": [
                    {"ruleId": "G101", "message": {"text": "a"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "pkg/auth.go", "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 1}
                    }}]},
                    {"ruleId": "G102", "message": {"text": "b"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "cmd\\main.go", "uriBaseId": "UNDECLARED"},
                        "region": {"startLine": 1}
                    }}]},
                    {"ruleId": "G103", "message": {"text": "c"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "/elsewhere/x.go"},
                        "region": {"startLine": 1}
                    }}]},
                    {"ruleId": "G104", "message": {"text": "d"}, "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "file:///work/repo/internal/%C3%A9t%C3%A9.go"},
                        "region": {"startLine": 1}
                    }}]}
                ]
            }]
        })
        .to_string();
        let paths = |root: Option<&Path>| -> Vec<String> {
            parse_sarif(&text, root)
                .unwrap()
                .into_iter()
                .map(|finding| finding.file_path)
                .collect()
        };
        assert_eq!(
            paths(Some(Path::new("/work/repo"))),
            [
                "pkg/auth.go",
                "cmd/main.go",
                "/elsewhere/x.go",
                "internal/été.go"
            ]
        );
        assert_eq!(
            paths(None),
            [
                "pkg/auth.go",
                "cmd/main.go",
                "/elsewhere/x.go",
                "/work/repo/internal/été.go"
            ],
            "without a repo root the tool's relative paths are kept and absolute ones left alone"
        );
        assert_eq!(
            paths(Some(Path::new("/work/rep"))),
            [
                "pkg/auth.go",
                "cmd/main.go",
                "/elsewhere/x.go",
                "/work/repo/internal/été.go"
            ],
            "a root prefix must end at a path separator"
        );
    }

    #[test]
    fn cleans_uris_and_decodes_percent_escapes() {
        assert_eq!(clean_uri("file:///C:/src/a%20b.cs"), "C:/src/a b.cs");
        assert_eq!(clean_uri("file://localhost/srv/app.rb"), "/srv/app.rb");
        assert_eq!(clean_uri("././lib\\x.php"), "lib/x.php");
        assert_eq!(percent_decode("100%25%zz%2"), "100%%zz%2");
        assert_eq!(percent_decode("%2Bplus"), "+plus");
        assert!(is_absolute("D:/x") && is_absolute("/x") && !is_absolute("x/y"));
    }

    #[test]
    fn extracts_cwe_ids_from_tags_taxa_and_relationships() {
        assert_eq!(
            cwe_from_text("external/cwe/cwe-079").as_deref(),
            Some("CWE-79")
        );
        assert_eq!(
            cwe_from_text("cwe-89: improper neutralization").as_deref(),
            Some("CWE-89")
        );
        assert_eq!(cwe_from_text("security"), None);
        assert_eq!(cwe_from_text("acwe-1"), None);

        let text = json!({
            "runs": [{
                "tool": {"driver": {"name": "bandit", "rules": [{
                    "id": "B608",
                    "relationships": [{"target": {"id": "89", "toolComponent": {"name": "CWE"}}}]
                }]}},
                "results": [
                    {"ruleId": "B608", "message": {"text": "a"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}]},
                    {"ruleId": "B100", "message": {"text": "b"}, "taxa": [{"id": "CWE-022"}],
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "b.py"}}}]},
                    {"ruleId": "B101", "message": {"text": "c"}, "taxa": [{"id": "A03", "toolComponent": {"name": "OWASP"}}],
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "c.py"}}}]}
                ]
            }]
        })
        .to_string();
        let cwes: Vec<Option<String>> = parse_sarif(&text, None)
            .unwrap()
            .into_iter()
            .map(|finding| finding.cwe_id)
            .collect();
        assert_eq!(
            cwes,
            [Some("CWE-89".to_string()), Some("CWE-22".to_string()), None]
        );
    }

    #[test]
    fn falls_back_to_rule_metadata_reached_through_tool_extensions() {
        let text = json!({
            "runs": [{
                "tool": {
                    "driver": {"name": "CodeQL", "rules": []},
                    "extensions": [{
                        "name": "codeql/javascript-queries",
                        "rules": [{
                            "id": "js/xss",
                            "shortDescription": {"text": "Reflected cross-site scripting"},
                            "defaultConfiguration": {"level": "error"},
                            "properties": {"tags": ["security", "external/cwe/cwe-079"]}
                        }]
                    }]
                },
                "results": [{
                    "rule": {"id": "js/xss", "index": 0, "toolComponent": {"index": 0}},
                    "message": {"id": "default"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "web/render.js"},
                        "region": {"startLine": 10, "endLine": 9}
                    }}]
                }]
            }]
        })
        .to_string();
        let finding = parse_sarif(&text, None).unwrap().remove(0);
        assert_eq!(finding.rule_id, "js/xss");
        assert_eq!(finding.message, "Reflected cross-site scripting");
        assert_eq!(finding.level, "error");
        assert_eq!(finding.cwe_id.as_deref(), Some("CWE-79"));
        assert_eq!(
            (finding.start_line, finding.end_line),
            (10, 10),
            "an endLine before startLine is ignored"
        );
    }

    #[test]
    fn prefers_the_rule_id_over_a_wrong_rule_index() {
        let text = json!({
            "runs": [{
                "tool": {"driver": {"name": "sloppy", "rules": [
                    {"id": "first", "helpUri": "https://example.test/first"},
                    {"id": "second", "helpUri": "https://example.test/second"}
                ]}},
                "results": [{
                    "ruleId": "second", "ruleIndex": 0, "message": {"text": "x"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "f.rs"}}}]
                }]
            }]
        })
        .to_string();
        let finding = parse_sarif(&text, None).unwrap().remove(0);
        assert_eq!(finding.rule_id, "second");
        assert_eq!(
            finding.help_uri.as_deref(),
            Some("https://example.test/second")
        );
    }

    fn finding(level: &str, tags: &[&str], cwe_id: Option<&str>) -> ImportedFinding {
        ImportedFinding {
            tool: "ruff".into(),
            rule_id: "S608".into(),
            message: "Possible SQL injection".into(),
            level: level.into(),
            file_path: "app/db.py".into(),
            start_line: 5,
            end_line: 6,
            help_uri: Some("https://docs.astral.sh/ruff/rules/hardcoded-sql-expression/".into()),
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
            cwe_id: cwe_id.map(str::to_string),
        }
    }

    #[test]
    fn maps_levels_tags_and_cwe_onto_severity_and_category() {
        let plain = to_inline_comment(&finding("error", &[], None));
        assert_eq!(plain.severity, Severity::High);
        assert_eq!(plain.category, CommentCategory::Bug);

        assert_eq!(
            to_inline_comment(&finding("warning", &[], None)).severity,
            Severity::Medium
        );
        assert_eq!(
            to_inline_comment(&finding("note", &[], None)).severity,
            Severity::Low
        );
        assert_eq!(
            to_inline_comment(&finding("none", &[], None)).severity,
            Severity::Low
        );

        let cwe = to_inline_comment(&finding("warning", &[], Some("CWE-89")));
        assert_eq!(
            cwe.severity,
            Severity::High,
            "a CWE id raises Medium to High"
        );
        assert_eq!(cwe.category, CommentCategory::Security);
        assert_eq!(cwe.cwe_id.as_deref(), Some("CWE-89"));

        let tagged = to_inline_comment(&finding("note", &["security"], None));
        assert_eq!(tagged.category, CommentCategory::Security);
        assert_eq!(tagged.severity, Severity::Low, "only Medium is raised");

        let vulnerability = to_inline_comment(&finding("warning", &["vulnerability"], None));
        assert_eq!(vulnerability.category, CommentCategory::Security);
        assert_eq!(vulnerability.severity, Severity::High);

        let perf = to_inline_comment(&finding("warning", &["performance"], None));
        assert_eq!(perf.category, CommentCategory::Performance);
        assert_eq!(perf.severity, Severity::Medium);
    }

    #[test]
    fn renders_comment_body_and_provenance() {
        let comment = to_inline_comment(&finding("error", &[], None));
        assert_eq!(comment.file_path, "app/db.py");
        assert_eq!((comment.start_line, comment.end_line), (5, 6));
        assert_eq!(
            comment.comment_body,
            "### 🔌 ruff: S608\nPossible SQL injection\n\n[Rule documentation](https://docs.astral.sh/ruff/rules/hardcoded-sql-expression/)"
        );
        assert_eq!(
            comment.reasoning_chain,
            "Imported from a SARIF report produced by ruff."
        );
        assert_eq!(comment.source, FindingSource::Static);
        assert!((comment.confidence_score - 0.85).abs() < f64::EPSILON);
        assert_eq!(comment.cve_or_ghsa_id, None);
        assert_eq!(comment.suggested_code_replacement, None);

        let mut bare = finding("error", &[], None);
        bare.help_uri = None;
        bare.rule_id = String::new();
        assert_eq!(
            to_inline_comment(&bare).comment_body,
            "### 🔌 ruff\nPossible SQL injection"
        );

        let mut file_level = finding("warning", &[], None);
        file_level.start_line = 0;
        file_level.end_line = 0;
        let file_level = to_inline_comment(&file_level);
        assert_eq!((file_level.start_line, file_level.end_line), (0, 0));

        let mut cve = finding("error", &[], None);
        cve.tool = "Trivy".into();
        cve.rule_id = "cve-2024-12345".into();
        assert_eq!(
            to_inline_comment(&cve).cve_or_ghsa_id.as_deref(),
            Some("CVE-2024-12345")
        );
        let mut ghsa = finding("error", &[], None);
        ghsa.rule_id = "GHSA-jfh8-c2jp-5v3q".into();
        assert_eq!(
            to_inline_comment(&ghsa).cve_or_ghsa_id.as_deref(),
            Some("GHSA-jfh8-c2jp-5v3q")
        );
    }
}
