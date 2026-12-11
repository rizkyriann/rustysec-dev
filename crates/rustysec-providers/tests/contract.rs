//! Provider contract tests against a local mock HTTP server (plan §11).
//! No live API, no real keys: synthetic fixtures only.

use rustysec_providers::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn http_response(status: u16, content_type: &str, body: &str, extra_headers: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    )
}

fn sse_body() -> String {
    concat!(
        ": keep-alive\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1834,\"completion_tokens\":412,\"prompt_tokens_details\":{\"cached_tokens\":1200}}}\n\n",
        "data: [DONE]\n\n"
    )
    .to_string()
}

/// Serve `responses` one per connection; capture raw requests.
async fn mock_server(responses: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    tokio::spawn(async move {
        for response in responses {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            // Read headers, then body per content-length.
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_length = 0usize;
            loop {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some(pos) = text.find("\r\n\r\n") {
                    for line in text[..pos].lines() {
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if buf.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            cap.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).to_string());
            // Write in two pieces to exercise incremental parsing.
            let mid = response.len() / 2;
            let _ = socket.write_all(&response.as_bytes()[..mid]).await;
            let _ = socket.flush().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = socket.write_all(&response.as_bytes()[mid..]).await;
            let _ = socket.shutdown().await;
        }
    });
    (format!("http://{addr}/v1"), captured)
}

fn provider(base_url: String) -> OpenAiCompatibleProvider {
    OpenAiCompatibleProvider::new(ProviderSettings {
        base_url,
        api_key: "synthetic-test-key-1234567890".into(),
        connect_timeout: Duration::from_secs(2),
        first_token_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(10),
        max_retries: 3,
        include_usage_in_stream: true,
        tool_calling: true,
    })
    .unwrap()
}

fn request() -> CompletionRequest {
    CompletionRequest::new("fictional-model", vec![Message::user("hi")])
}

#[tokio::test]
async fn streaming_success_with_cached_usage() {
    let (url, captured) = mock_server(vec![http_response(
        200,
        "text/event-stream",
        &sse_body(),
        "",
    )])
    .await;
    let p = provider(url);
    let mut deltas = String::new();
    let outcome = p
        .stream(&request(), &mut |d| deltas.push_str(d))
        .await
        .unwrap();
    assert_eq!(outcome.content, "Hello");
    assert_eq!(deltas, "Hello");
    assert_eq!(outcome.finish_reason.as_deref(), Some("stop"));
    let usage = outcome.usage.unwrap();
    assert_eq!(usage.input_tokens, 1834);
    assert_eq!(usage.output_tokens, 412);
    assert_eq!(usage.cached_tokens, Some(1200));
    let req = &captured.lock().unwrap()[0];
    assert!(req.contains("POST /v1/chat/completions"), "{req}");
    assert!(req.contains("include_usage"), "{req}");
    assert!(
        req.to_ascii_lowercase()
            .contains("authorization: bearer synthetic-test-key"),
        "{req}"
    );
}

#[tokio::test]
async fn non_streaming_completion() {
    let body = r#"{"choices":[{"message":{"content":"answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":3}}"#;
    let (url, _) = mock_server(vec![http_response(200, "application/json", body, "")]).await;
    let outcome = provider(url).complete(&request()).await.unwrap();
    assert_eq!(outcome.content, "answer");
    assert_eq!(outcome.usage.unwrap().input_tokens, 10);
}

#[tokio::test]
async fn retries_transient_500_then_succeeds() {
    let (url, captured) = mock_server(vec![
        http_response(500, "application/json", r#"{"error":"boom"}"#, ""),
        http_response(200, "text/event-stream", &sse_body(), ""),
    ])
    .await;
    let outcome = provider(url).stream(&request(), &mut |_| {}).await.unwrap();
    assert_eq!(outcome.retries, 1);
    assert_eq!(captured.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn auth_error_never_retried_and_key_not_echoed() {
    let body = r#"{"error":"bad key synthetic-test-key-1234567890"}"#;
    let (url, captured) = mock_server(vec![http_response(401, "application/json", body, "")]).await;
    let failure = provider(url)
        .stream(&request(), &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(failure.error, ProviderError::Auth { .. }));
    assert_eq!(failure.retries, 0);
    assert_eq!(captured.lock().unwrap().len(), 1);
    assert!(
        !failure.error.to_string().contains("synthetic-test-key"),
        "key leaked in error: {}",
        failure.error
    );
}

#[tokio::test]
async fn rate_limit_honors_retry_after() {
    let (url, _) = mock_server(vec![
        http_response(
            429,
            "application/json",
            r#"{"error":"slow down"}"#,
            "retry-after: 0\r\n",
        ),
        http_response(200, "text/event-stream", &sse_body(), ""),
    ])
    .await;
    let outcome = provider(url).stream(&request(), &mut |_| {}).await.unwrap();
    assert_eq!(outcome.retries, 1);
}

#[tokio::test]
async fn malformed_sse_is_typed_error() {
    let (url, _) = mock_server(vec![http_response(
        200,
        "text/event-stream",
        "data: {not json}\n\n",
        "",
    )])
    .await;
    let failure = provider(url)
        .stream(&request(), &mut |_| {})
        .await
        .unwrap_err();
    assert!(matches!(failure.error, ProviderError::MalformedResponse(_)));
}

#[tokio::test]
async fn streaming_rejection_falls_back_to_complete() {
    let complete_body = r#"{"choices":[{"message":{"content":"fallback answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2}}"#;
    let (url, _) = mock_server(vec![
        http_response(
            400,
            "application/json",
            r#"{"error":"stream is not supported by this endpoint"}"#,
            "",
        ),
        http_response(200, "application/json", complete_body, ""),
    ])
    .await;
    let mut deltas = String::new();
    let outcome = provider(url)
        .stream(&request(), &mut |d| deltas.push_str(d))
        .await
        .unwrap();
    assert!(outcome.streaming_fallback);
    assert_eq!(outcome.content, "fallback answer");
    assert_eq!(deltas, "fallback answer");
}

#[tokio::test]
async fn usage_absent_is_none_not_fabricated() {
    let body = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
    let (url, _) = mock_server(vec![http_response(200, "text/event-stream", body, "")]).await;
    let outcome = provider(url).stream(&request(), &mut |_| {}).await.unwrap();
    assert!(outcome.usage.is_none());
}

#[tokio::test]
async fn tool_call_streaming_assembly_and_round_trip() {
    // Streamed tool proposal with split arguments, then a final answer.
    let tool_sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_9\",\"function\":{\"name\":\"fs_list\",\"arguments\":\"{\\\"path\\\":\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\".\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n",
        "data: [DONE]\n\n"
    );
    let final_sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let (url, captured) = mock_server(vec![
        http_response(200, "text/event-stream", tool_sse, ""),
        http_response(200, "text/event-stream", final_sse, ""),
    ])
    .await;
    let p = provider(url);
    assert!(p.capabilities().tool_calling);
    let mut req = request();
    req.tools = vec![ToolSchema {
        name: "fs_list".into(),
        description: "list".into(),
        parameters: serde_json::json!({"type": "object"}),
    }];
    let outcome = p.stream(&req, &mut |_| {}).await.unwrap();
    assert_eq!(outcome.tool_calls.len(), 1);
    assert_eq!(outcome.tool_calls[0].name, "fs_list");
    assert_eq!(outcome.tool_calls[0].arguments, "{\"path\":\".\"}");
    // Round-trip: assistant tool calls + tool result message.
    req.messages.push(Message::assistant_tool_calls(
        "",
        outcome.tool_calls.clone(),
    ));
    req.messages
        .push(Message::tool_result("call_9", "{\"status\":\"ok\"}"));
    let outcome2 = p.stream(&req, &mut |_| {}).await.unwrap();
    assert_eq!(outcome2.content, "done");
    let requests = captured.lock().unwrap();
    assert!(
        requests[0].contains("\"tool_choice\":\"auto\""),
        "{}",
        requests[0]
    );
    assert!(requests[1].contains("\"role\":\"tool\""), "{}", requests[1]);
    assert!(
        requests[1].contains("\"tool_call_id\":\"call_9\""),
        "{}",
        requests[1]
    );
}

#[tokio::test]
async fn tool_rejection_is_typed() {
    let body = "{\"error\":{\"message\":\"tools are not supported by this model\"}}";
    let (url, _) = mock_server(vec![http_response(400, "application/json", body, "")]).await;
    let p = provider(url);
    let mut req = request();
    req.tools = vec![ToolSchema {
        name: "fs_list".into(),
        description: "list".into(),
        parameters: serde_json::json!({"type": "object"}),
    }];
    let failure = p.complete(&req).await.unwrap_err();
    assert!(
        matches!(failure.error, ProviderError::ToolCallingUnsupported { .. }),
        "{}",
        failure.error
    );
    assert!(failure.error.to_string().contains("--no-tools"));
}
