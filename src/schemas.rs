//! JSON schemas for the model stages. Providers that support schema-guided
//! output (Gemini `responseSchema`, OpenAI-compatible `response_format` of type
//! `json_schema`) receive them so answers arrive well-formed instead of being
//! repaired afterwards. The lenient parser in `models` stays as the safety net,
//! and a provider that rejects the schema parameter falls back to plain JSON mode.

use serde_json::{Value, json};

/// A named schema for one stage.
#[derive(Debug, Clone)]
pub struct StageSchema {
    pub name: &'static str,
    pub schema: Value,
}

const CATEGORIES: &[&str] = &[
    "SECURITY",
    "BUG",
    "PERFORMANCE",
    "CONCURRENCY",
    "LOGIC_ERROR",
    "DATA_SCALE_RISK",
    "I18N",
    "COMPONENT_REUSE",
    "ARCHITECTURE_PATTERN",
];
const SEVERITIES: &[&str] = &["CRITICAL", "HIGH", "MEDIUM", "LOW"];

fn nullable_string() -> Value {
    json!({ "type": ["string", "null"] })
}

fn string_array() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

/// Schema for the stage identified by its prompt file name.
pub fn for_prompt(prompt_name: &str) -> Option<StageSchema> {
    let (name, schema) = match prompt_name {
        crate::prompts::TRIAGE => (
            "altanix_triage",
            json!({
                "type": "object",
                "properties": {
                    "walkthrough": { "type": "string" },
                    "key_changes": string_array(),
                    "modifications": string_array(),
                    "files_to_review": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "file_path": { "type": "string" },
                                "priority": { "type": "string", "enum": ["CRITICAL", "STANDARD"] },
                                "reason": { "type": "string" }
                            },
                            "required": ["file_path", "priority", "reason"]
                        }
                    },
                    "skipped_files": string_array()
                },
                "required": ["walkthrough", "files_to_review"]
            }),
        ),
        crate::prompts::DEEP_REVIEW => (
            "altanix_review",
            json!({
                "type": "object",
                "properties": {
                    "comments": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "file_path": { "type": "string" },
                                "start_line": { "type": "integer" },
                                "end_line": { "type": "integer" },
                                "category": { "type": "string", "enum": CATEGORIES },
                                "severity": { "type": "string", "enum": SEVERITIES },
                                "confidence_score": { "type": "number" },
                                "cwe_id": nullable_string(),
                                "cve_or_ghsa_id": nullable_string(),
                                "reasoning_chain": { "type": "string" },
                                "comment_body": { "type": "string" },
                                "suggested_code_replacement": nullable_string()
                            },
                            "required": [
                                "file_path", "start_line", "end_line", "category", "severity",
                                "confidence_score", "reasoning_chain", "comment_body"
                            ]
                        }
                    }
                },
                "required": ["comments"]
            }),
        ),
        crate::prompts::SECURITY_AUDIT => (
            "altanix_security_audit",
            json!({
                "type": "object",
                "properties": {
                    "security_audit_passed": { "type": "boolean" },
                    "vulnerabilities": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "file_path": { "type": "string" },
                                "start_line": { "type": "integer" },
                                "end_line": { "type": "integer" },
                                "cwe_id": nullable_string(),
                                "cve_or_ghsa_id": nullable_string(),
                                "owasp_category": { "type": "string" },
                                "severity": { "type": "string", "enum": SEVERITIES },
                                "confidence_score": { "type": "number" },
                                "is_reachable": { "type": "boolean" },
                                "exploit_scenario": { "type": "string" },
                                "remediation_markdown": { "type": "string" },
                                "secure_code_suggestion": { "type": "string" }
                            },
                            "required": [
                                "file_path", "start_line", "end_line", "severity", "confidence_score",
                                "exploit_scenario", "remediation_markdown"
                            ]
                        }
                    }
                },
                "required": ["security_audit_passed", "vulnerabilities"]
            }),
        ),
        crate::prompts::DOCS_GENERATOR => (
            "altanix_docs",
            json!({
                "type": "object",
                "properties": {
                    "architecture_diagram_mermaid": nullable_string(),
                    "docstrings": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "file_path": { "type": "string" },
                                "symbol_name": { "type": "string" },
                                "insert_before_line": { "type": "integer" },
                                "docstring_code": { "type": "string" }
                            },
                            "required": ["file_path", "symbol_name", "insert_before_line", "docstring_code"]
                        }
                    },
                    "readme_updates_markdown": nullable_string()
                },
                "required": ["docstrings"]
            }),
        ),
        crate::prompts::TEST_GENERATOR => (
            "altanix_tests",
            json!({
                "type": "object",
                "properties": {
                    "tests": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "target_file": { "type": "string" },
                                "target_symbol": { "type": "string" },
                                "test_framework": { "type": "string" },
                                "test_file_path": { "type": "string" },
                                "test_code": { "type": "string" },
                                "coverage_focus": { "type": "string" },
                                "description": { "type": "string" }
                            },
                            "required": ["target_file", "target_symbol", "test_framework", "test_file_path", "test_code"]
                        }
                    }
                },
                "required": ["tests"]
            }),
        ),
        crate::prompts::VERIFIER => (
            "altanix_verification",
            json!({
                "type": "object",
                "properties": {
                    "verdicts": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "integer" },
                                "confirmed": { "type": "boolean" },
                                "evidence_line": { "type": ["integer", "null"] },
                                "reason": { "type": "string" }
                            },
                            "required": ["id", "confirmed", "reason"]
                        }
                    }
                },
                "required": ["verdicts"]
            }),
        ),
        crate::prompts::ASK => (
            "altanix_answer",
            json!({
                "type": "object",
                "properties": {
                    "answer": { "type": "string" },
                    "confidence": { "type": "number" }
                },
                "required": ["answer"]
            }),
        ),
        _ => return None,
    };
    Some(StageSchema { name, schema })
}

/// Converts a JSON schema into the OpenAPI subset Gemini accepts: upper-case
/// type names, `nullable` instead of a `null` type alternative, and only the
/// keywords Gemini knows (`properties`, `required`, `items`, `enum`, `description`).
pub fn to_gemini(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            match map.get("type") {
                Some(Value::String(t)) => {
                    out.insert("type".into(), Value::String(t.to_ascii_uppercase()));
                }
                Some(Value::Array(types)) => {
                    let concrete = types
                        .iter()
                        .filter_map(Value::as_str)
                        .find(|t| *t != "null")
                        .unwrap_or("string");
                    out.insert("type".into(), Value::String(concrete.to_ascii_uppercase()));
                    if types.iter().any(|t| t == "null") {
                        out.insert("nullable".into(), Value::Bool(true));
                    }
                }
                _ => {}
            }
            if let Some(Value::Object(props)) = map.get("properties") {
                let converted: serde_json::Map<String, Value> = props
                    .iter()
                    .map(|(k, v)| (k.clone(), to_gemini(v)))
                    .collect();
                out.insert("properties".into(), Value::Object(converted));
            }
            if let Some(items) = map.get("items") {
                out.insert("items".into(), to_gemini(items));
            }
            for key in ["required", "enum", "description"] {
                if let Some(v) = map.get(key) {
                    out.insert(key.into(), v.clone());
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_stage_has_an_object_schema_with_required_fields() {
        for prompt in [
            crate::prompts::TRIAGE,
            crate::prompts::DEEP_REVIEW,
            crate::prompts::SECURITY_AUDIT,
            crate::prompts::DOCS_GENERATOR,
            crate::prompts::TEST_GENERATOR,
            crate::prompts::VERIFIER,
            crate::prompts::ASK,
        ] {
            let s = for_prompt(prompt).unwrap_or_else(|| panic!("schema for {prompt}"));
            assert_eq!(s.schema["type"], "object", "{prompt}");
            assert!(
                s.schema["required"]
                    .as_array()
                    .is_some_and(|r| !r.is_empty())
            );
            assert!(s.name.starts_with("altanix_"));
        }
        assert!(for_prompt("unknown.md").is_none());
    }

    #[test]
    fn gemini_conversion_uppercases_types_and_marks_nullable() {
        let review = for_prompt(crate::prompts::DEEP_REVIEW).unwrap();
        let g = to_gemini(&review.schema);
        assert_eq!(g["type"], "OBJECT");
        let item = &g["properties"]["comments"]["items"];
        assert_eq!(item["type"], "OBJECT");
        assert_eq!(item["properties"]["start_line"]["type"], "INTEGER");
        assert_eq!(item["properties"]["cwe_id"]["type"], "STRING");
        assert_eq!(item["properties"]["cwe_id"]["nullable"], true);
        assert!(
            item["properties"]["category"]["enum"]
                .as_array()
                .unwrap()
                .len()
                >= 8
        );
        assert!(g.get("additionalProperties").is_none());
        let text = g.to_string();
        assert!(
            !text.contains("\"null\""),
            "no JSON-schema null types remain: {text}"
        );
    }
}
