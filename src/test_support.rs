//! Test-only helpers: a tiny scripted HTTP/1.1 server (no extra dependencies)
//! used to exercise the LLM and GitHub client paths end to end.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
pub struct MockResponse {
    pub status: u16,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

impl MockResponse {
    pub fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

type Responder = dyn Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync;

/// A mock HTTP server that answers each request through a responder closure
/// (or a FIFO script) and records everything it received.
pub struct MockServer {
    pub base_url: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockServer {
    /// Serves the given responses in order; extra requests get a 500.
    pub async fn with_script(responses: Vec<MockResponse>) -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        Self::with_responder(move |_, _| {
            queue.lock().unwrap().pop_front().unwrap_or_else(|| {
                MockResponse::json(500, r#"{"error":"no scripted response left"}"#)
            })
        })
        .await
    }

    /// Serves responses computed from the request and its zero-based ordinal.
    pub async fn with_responder<F>(responder: F) -> Self
    where
        F: Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().unwrap();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let responder: Arc<Responder> = Arc::new(responder);
        let recorded = requests.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let responder = responder.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut chunk = [0u8; 8192];
                    let header_end = loop {
                        let n = match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = find(&buf, b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let request_line = lines.next().unwrap_or_default();
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let headers: Vec<(String, String)> = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                        .collect();
                    let content_length: usize = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    while buf.len() < header_end + content_length {
                        let n = match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body = String::from_utf8_lossy(
                        &buf[header_end..(header_end + content_length).min(buf.len())],
                    )
                    .to_string();
                    let request = RecordedRequest {
                        method,
                        path,
                        headers,
                        body,
                    };
                    let ordinal = {
                        let mut guard = recorded.lock().unwrap();
                        guard.push(request.clone());
                        guard.len() - 1
                    };
                    let response = responder(&request, ordinal);
                    let reason = match response.status {
                        200 => "OK",
                        201 => "Created",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        422 => "Unprocessable Entity",
                        429 => "Too Many Requests",
                        500 => "Internal Server Error",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let mut raw = format!(
                        "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        response.status,
                        response.body.len()
                    );
                    for (k, v) in &response.headers {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str("\r\n");
                    raw.push_str(&response.body);
                    let _ = socket.write_all(raw.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            requests,
            handle,
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Which LLM stage a prompt belongs to, recognised from a distinctive phrase.
pub fn stage_of(prompt_body: &str) -> &'static str {
    if prompt_body.contains("initial triage of a pull request") {
        "triage"
    } else if prompt_body.contains("deep code review (Stage 2)") {
        "review"
    } else if prompt_body.contains("Lead Application Security Engineer") {
        "security"
    } else if prompt_body.contains("Staff Developer Advocate") {
        "docs"
    } else if prompt_body.contains("Lead QA / SDET") {
        "tests"
    } else if prompt_body.contains("verification pass (Stage 6)") {
        "verify"
    } else {
        "unknown"
    }
}

/// Wraps a JSON answer the way an OpenAI-compatible chat completion does.
pub fn openai_answer(content: &str) -> MockResponse {
    let body = serde_json::json!({
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": content }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120 }
    });
    MockResponse::json(200, body.to_string())
}

/// Wraps a JSON answer the way Gemini `generateContent` does.
pub fn gemini_answer(content: &str) -> MockResponse {
    let body = serde_json::json!({
        "candidates": [{ "content": { "parts": [{ "text": content }], "role": "model" }, "finishReason": "STOP" }],
        "usageMetadata": { "promptTokenCount": 100, "candidatesTokenCount": 20, "totalTokenCount": 120 }
    });
    MockResponse::json(200, body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_server_records_requests_and_serves_script() {
        let server = MockServer::with_script(vec![
            MockResponse::json(200, r#"{"ok":true}"#).with_header("Retry-After", "1"),
            MockResponse::json(503, r#"{"ok":false}"#),
        ])
        .await;
        let client = reqwest::Client::new();
        let first = client
            .post(format!("{}/v1/chat/completions", server.base_url))
            .json(&serde_json::json!({"hello": "world"}))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status().as_u16(), 200);
        assert_eq!(first.headers().get("retry-after").unwrap(), "1");
        let second = client
            .get(format!("{}/x", server.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(second.status().as_u16(), 503);
        let third = client
            .get(format!("{}/y", server.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(third.status().as_u16(), 500);

        let requests = server.requests();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/v1/chat/completions");
        assert_eq!(requests[0].json()["hello"], "world");
        assert_eq!(requests[1].path, "/x");
    }
}
