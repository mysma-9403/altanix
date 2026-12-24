use crate::ai_guard::AiCodeGuard;
use crate::compliance::{ComplianceSummaryInput, evaluate_compliance};
use crate::cve_sentinel::CveSentinel;
use crate::deadlock_detector::DeadlockDetector;
use crate::diff_parser::DiffParser;
use crate::semver_guard::SemVerGuard;
use crate::taint_analysis::TaintAnalyzer;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

async fn resolve_diff(args: &Value) -> anyhow::Result<String> {
    if let Some(diff) = args.get("diff").and_then(|v| v.as_str()) {
        if !diff.trim().is_empty() {
            return Ok(diff.to_string());
        }
    }
    let repo_path = args
        .get("repo_path")
        .and_then(|v| v.as_str())
        .unwrap_or(".");
    let base = args.get("base").and_then(|v| v.as_str()).unwrap_or("HEAD");

    let out = Command::new("git")
        .current_dir(repo_path)
        .args(["diff", "-U10", base])
        .output()
        .await?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "altanix_taint_check",
                "description": "Runs Altanix cross-module taint analysis (SQLi, Command Injection, XSS, Path Traversal) on a unified diff or local git repo.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "diff": { "type": "string", "description": "Unified git diff content. Optional if repo_path is provided." },
                        "repo_path": { "type": "string", "description": "Local repository path (defaults to current working directory)." },
                        "base": { "type": "string", "description": "Git base ref (default HEAD)." }
                    }
                }
            },
            {
                "name": "altanix_deadlock_check",
                "description": "Detects async concurrency hazards: std::sync::Mutex held across .await points and lock-order inversions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "diff": { "type": "string", "description": "Unified git diff content. Optional if repo_path is provided." },
                        "repo_path": { "type": "string", "description": "Local repository path (defaults to current working directory)." },
                        "base": { "type": "string", "description": "Git base ref (default HEAD)." }
                    }
                }
            },
            {
                "name": "altanix_ai_slop_guard",
                "description": "Detects AI-generated code risks: slopsquatting/typosquatting dependencies, vacuous tests (assert!(true)), swallowed exceptions, and todo!() stubs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "diff": { "type": "string", "description": "Unified git diff content. Optional if repo_path is provided." },
                        "repo_path": { "type": "string", "description": "Local repository path (defaults to current working directory)." },
                        "base": { "type": "string", "description": "Git base ref (default HEAD)." }
                    }
                }
            },
            {
                "name": "altanix_semver_check",
                "description": "Compares baseline and target Rust source code to detect breaking public API changes for SemVer compliance.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "base_code": { "type": "string", "description": "Baseline source file content." },
                        "head_code": { "type": "string", "description": "Modified source file content." }
                    },
                    "required": ["base_code", "head_code"]
                }
            },
            {
                "name": "altanix_cve_reachability",
                "description": "Scans lockfiles (Cargo.lock / package-lock.json / requirements.txt) against OSV.dev & CISA KEV with AST import reachability.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo_path": { "type": "string", "description": "Path to repository root (default '.')." }
                    }
                }
            },
            {
                "name": "altanix_compliance_report",
                "description": "Evaluates a diff against EU Cyber Resilience Act (CRA), NIS2 Art. 21, and DORA controls and returns structured compliance evidence.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "diff": { "type": "string", "description": "Unified git diff content. Optional if repo_path is provided." },
                        "repo_path": { "type": "string", "description": "Local repository path (defaults to current working directory)." },
                        "base": { "type": "string", "description": "Git base ref (default HEAD)." },
                        "target_name": { "type": "string", "description": "Optional name of the repository or release target for the compliance report." }
                    }
                }
            }
        ]
    })
}

async fn execute_tool(name: &str, args: &Value) -> anyhow::Result<Value> {
    match name {
        "altanix_taint_check" => {
            let diff = resolve_diff(args).await?;
            let files = DiffParser::parse(&diff);
            let vulns = TaintAnalyzer::analyze_diff(&files);
            Ok(json!({ "findings_count": vulns.len(), "vulnerabilities": vulns }))
        }
        "altanix_deadlock_check" => {
            let diff = resolve_diff(args).await?;
            let files = DiffParser::parse(&diff);
            let hazards = DeadlockDetector::analyze_diff(&files);
            Ok(json!({ "hazards_count": hazards.len(), "hazards": hazards }))
        }
        "altanix_ai_slop_guard" => {
            let diff = resolve_diff(args).await?;
            let files = DiffParser::parse(&diff);
            let report = AiCodeGuard::analyze_diff(&files);
            Ok(serde_json::to_value(report)?)
        }
        "altanix_semver_check" => {
            let base_code = args.get("base_code").and_then(|v| v.as_str()).unwrap_or("");
            let head_code = args.get("head_code").and_then(|v| v.as_str()).unwrap_or("");
            let report = SemVerGuard::compare_apis(base_code, head_code);
            Ok(serde_json::to_value(report)?)
        }
        "altanix_cve_reachability" => {
            let repo_path = args
                .get("repo_path")
                .and_then(|v| v.as_str())
                .unwrap_or(".");
            let sentinel = CveSentinel::new();
            let report = sentinel.scan_repository(PathBuf::from(repo_path)).await?;
            Ok(serde_json::to_value(report)?)
        }
        "altanix_compliance_report" => {
            let diff = resolve_diff(args).await?;
            let target = args
                .get("target_name")
                .and_then(|v| v.as_str())
                .unwrap_or("local-changes");
            let files = DiffParser::parse(&diff);
            let taints = TaintAnalyzer::analyze_diff(&files);
            let deadlocks = DeadlockDetector::analyze_diff(&files);
            let ai_guard = AiCodeGuard::analyze_diff(&files);
            let secret_count = ai_guard
                .findings
                .iter()
                .filter(|f| f.kind == crate::ai_guard::AiGuardKind::HardcodedSecret)
                .count();
            let report = evaluate_compliance(&ComplianceSummaryInput {
                target,
                taint_count: taints.len(),
                deadlock_count: deadlocks.len(),
                slopsquatting_count: ai_guard.slopsquatting_alerts,
                vacuous_test_count: ai_guard.vacuous_tests,
                secret_count,
                hot_path_count: 0,
                cve_count: 0,
                breaking_semver_count: 0,
            });
            Ok(serde_json::to_value(report)?)
        }
        _ => anyhow::bail!("Unknown MCP tool: {}", name),
    }
}

pub async fn handle_jsonrpc_request(line: &str) -> Option<String> {
    let req: JsonRpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            let resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(json!({ "code": -32700, "message": format!("Parse error: {}", e) })),
            };
            return serde_json::to_string(&resp).ok();
        }
    };

    // Notifications without `id` do not receive a JSON-RPC response
    let id = req.id?;

    let response = match req.method.as_str() {
        "initialize" => {
            let requested_version = req
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .filter(|v| !v.trim().is_empty())
                .unwrap_or("2024-11-05");
            JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": requested_version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "altanix",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
                error: None,
            }
        }
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(tool_definitions()),
            error: None,
        },
        "resources/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "resources": [] })),
            error: None,
        },
        "prompts/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({ "prompts": [] })),
            error: None,
        },
        "tools/call" => {
            let params = req.params.unwrap_or_else(|| json!({}));
            let tool_name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match execute_tool(tool_name, &args).await {
                Ok(val) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                        }],
                        "isError": false
                    })),
                    error: None,
                },
                Err(e) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{
                            "type": "text",
                            "text": format!("Altanix tool error: {}", e)
                        }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        other => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(
                json!({ "code": -32601, "message": format!("Method not found: {}", other) }),
            ),
        },
    };

    serde_json::to_string(&response).ok()
}

/// Uruchamia lokalny serwer MCP po stdio (JSON-RPC 2.0 rozdzielany znakami nowej linii)
pub async fn run_stdio_server() -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Some(line) = reader.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp_json) = handle_jsonrpc_request(trimmed).await {
            stdout.write_all(resp_json.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mcp_initialize_and_tools_list() {
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
        let init_resp: Value =
            serde_json::from_str(&handle_jsonrpc_request(init_req).await.unwrap()).unwrap();
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "altanix");
        assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");

        let ping_req = r#"{"jsonrpc":"2.0","id":20,"method":"ping"}"#;
        let ping_resp: Value =
            serde_json::from_str(&handle_jsonrpc_request(ping_req).await.unwrap()).unwrap();
        assert!(ping_resp["error"].is_null());

        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let list_resp: Value =
            serde_json::from_str(&handle_jsonrpc_request(list_req).await.unwrap()).unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 6);
        assert!(tools.iter().any(|t| t["name"] == "altanix_ai_slop_guard"));
        assert!(
            tools
                .iter()
                .any(|t| t["name"] == "altanix_compliance_report")
        );
        for tool in tools {
            let props = tool["inputSchema"]["properties"].as_object().unwrap();
            for (prop_name, prop_schema) in props {
                let desc = prop_schema["description"].as_str().unwrap_or("");
                assert!(
                    !desc.is_empty(),
                    "Property {} on {} missing description",
                    prop_name,
                    tool["name"]
                );
            }
        }

        let res_req = r#"{"jsonrpc":"2.0","id":21,"method":"resources/list"}"#;
        let res_resp: Value =
            serde_json::from_str(&handle_jsonrpc_request(res_req).await.unwrap()).unwrap();
        assert_eq!(res_resp["result"]["resources"].as_array().unwrap().len(), 0);
        assert!(res_resp["error"].is_null());

        let prompts_req = r#"{"jsonrpc":"2.0","id":22,"method":"prompts/list"}"#;
        let prompts_resp: Value =
            serde_json::from_str(&handle_jsonrpc_request(prompts_req).await.unwrap()).unwrap();
        assert_eq!(
            prompts_resp["result"]["prompts"].as_array().unwrap().len(),
            0
        );
        assert!(prompts_resp["error"].is_null());

        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_jsonrpc_request(notif).await.is_none());
    }

    #[tokio::test]
    async fn test_mcp_tools_call_ai_guard_and_deadlock() {
        let call_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "altanix_ai_slop_guard",
                "arguments": {
                    "diff": "diff --git a/Cargo.toml b/Cargo.toml\n+++ b/Cargo.toml\n@@ -1,1 +1,2 @@\n+tokiio = \"1.0\"\n"
                }
            }
        });
        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_request(&call_req.to_string()).await.unwrap())
                .unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("SLOPSQUATTING_TYPOSQUAT"));
    }
}
