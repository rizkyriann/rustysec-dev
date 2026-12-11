//! LLM provider abstraction + one OpenAI-compatible adapter (PRD §15, plan §6).
//! No provider-specific field names leak above this crate.

use rustysec_core::redact::{redact, redact_exact, truncate};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Clone, Default)]
pub struct Message {
    pub role: String,
    pub content: String,
    /// Assistant tool-call proposals (Phase 2 round-trip).
    pub tool_calls: Vec<ToolCallProposal>,
    /// Set on `tool` role messages: the proposal this result answers.
    pub tool_call_id: Option<String>,
}
impl Message {
    fn plain(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }
    pub fn system(content: impl Into<String>) -> Self {
        Self::plain("system", content)
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self::plain("user", content)
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self::plain("assistant", content)
    }
    pub fn assistant_tool_calls(
        content: impl Into<String>,
        tool_calls: Vec<ToolCallProposal>,
    ) -> Self {
        Self {
            role: "assistant".into(),
            content: content.into(),
            tool_calls,
            tool_call_id: None,
        }
    }
    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".into(),
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
        }
    }
}

/// Tool types (Phase 2): schemas advertised to the model, proposals returned.
/// Execution is the policy gate's job, never the provider's.
#[derive(Debug, Clone)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}
#[derive(Debug, Clone, Default)]
pub struct ToolCallProposal {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone)]
pub struct CompletionRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSchema>,
    pub temperature: Option<f32>,
    pub max_output_tokens: Option<u32>,
}
impl CompletionRequest {
    pub fn new(model: impl Into<String>, messages: Vec<Message>) -> Self {
        Self {
            model: model.into(),
            messages,
            tools: Vec::new(),
            temperature: None,
            max_output_tokens: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProviderUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct ProviderCapabilities {
    pub streaming: bool,
    pub tool_calling: bool,
    pub reports_cached_tokens: bool,
    pub supports_prompt_caching: bool,
    pub json_mode: bool,
    pub max_context_tokens: Option<u64>,
}
impl Default for ProviderCapabilities {
    fn default() -> Self {
        // Fail-closed for unknown models (plan §6.1); streaming attempted
        // with non-streaming fallback.
        Self {
            streaming: true,
            tool_calling: false,
            reports_cached_tokens: false,
            supports_prompt_caching: false,
            json_mode: false,
            max_context_tokens: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompletionOutcome {
    pub content: String,
    pub finish_reason: Option<String>,
    pub tool_calls: Vec<ToolCallProposal>,
    pub usage: Option<ProviderUsage>,
    pub retries: u32,
    pub latency_ms: u64,
    /// True when streaming was rejected and non-streaming fallback was used.
    pub streaming_fallback: bool,
}

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error(
        "authentication failed (HTTP {status}): check the API key in the environment variable named by provider.api_key_env. Provider said: {excerpt}"
    )]
    Auth { status: u16, excerpt: String },
    #[error("rate limited (HTTP 429){}: {excerpt}", .retry_after.map(|s| format!(", retry after {s}s")).unwrap_or_default())]
    RateLimited {
        retry_after: Option<u64>,
        excerpt: String,
    },
    #[error("request exceeds the model context limit: {excerpt}")]
    ContextTooLarge { excerpt: String },
    #[error("provider rejected the request (HTTP {status}): {excerpt}")]
    InvalidRequest { status: u16, excerpt: String },
    #[error("provider unavailable (HTTP {status}): {excerpt}")]
    ProviderDown { status: u16, excerpt: String },
    #[error("network error contacting provider: {0}")]
    Network(String),
    #[error("provider timeout ({stage})")]
    Timeout { stage: &'static str },
    #[error("malformed provider response: {0}")]
    MalformedResponse(String),
    #[error("provider does not support streaming")]
    StreamingUnsupported,
    #[error(
        "provider rejected tool calling: {excerpt}. Set provider.tool_calling = false in config or use --no-tools; RustySec never falls back to parsing free-text tool calls"
    )]
    ToolCallingUnsupported { excerpt: String },
    #[error("provider returned an empty response (no content, no tool calls)")]
    EmptyResponse,
    #[error("cancelled")]
    Cancelled,
}
impl ProviderError {
    pub fn retryable(&self) -> bool {
        match self {
            ProviderError::RateLimited { retry_after, .. } => {
                retry_after.map(|s| s <= 120).unwrap_or(true)
            }
            ProviderError::ProviderDown { .. }
            | ProviderError::Network(_)
            | ProviderError::EmptyResponse => true,
            ProviderError::Timeout { stage } => *stage == "connect",
            _ => false,
        }
    }
}

/// Failure plus any usage the provider reported on the error response, so
/// accounting can record it (plan §9.2: billing truth beats tidiness).
#[derive(Debug)]
pub struct ProviderFailure {
    pub error: ProviderError,
    pub usage: Option<ProviderUsage>,
    pub retries: u32,
}
impl std::fmt::Display for ProviderFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}
impl std::error::Error for ProviderFailure {}

pub trait LlmProvider {
    fn capabilities(&self) -> ProviderCapabilities;
    fn complete(
        &self,
        request: &CompletionRequest,
    ) -> impl std::future::Future<Output = Result<CompletionOutcome, ProviderFailure>> + Send;
    /// Stream deltas through `on_delta`. Dropping the future cancels the
    /// HTTP request (Ctrl-C path, plan §5.3).
    fn stream(
        &self,
        request: &CompletionRequest,
        on_delta: &mut (dyn FnMut(&str) + Send),
    ) -> impl std::future::Future<Output = Result<CompletionOutcome, ProviderFailure>> + Send;
}

#[derive(Clone)]
pub struct ProviderSettings {
    pub base_url: String,
    pub api_key: String,
    pub connect_timeout: Duration,
    pub first_token_timeout: Duration,
    pub request_timeout: Duration,
    pub max_retries: u32,
    pub include_usage_in_stream: bool,
    /// Advertise tool schemas (config provider.tool_calling, D2-13).
    pub tool_calling: bool,
}
impl std::fmt::Debug for ProviderSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderSettings")
            .field("base_url", &self.base_url)
            .field("api_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

pub struct OpenAiCompatibleProvider {
    settings: ProviderSettings,
    client: reqwest::Client,
    capabilities: ProviderCapabilities,
}

impl OpenAiCompatibleProvider {
    pub fn new(settings: ProviderSettings) -> Result<Self, ProviderFailure> {
        let client = reqwest::Client::builder()
            .connect_timeout(settings.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ProviderFailure {
                error: ProviderError::Network(redact(&e.to_string())),
                usage: None,
                retries: 0,
            })?;
        let capabilities = ProviderCapabilities {
            tool_calling: settings.tool_calling,
            ..ProviderCapabilities::default()
        };
        Ok(Self {
            settings,
            client,
            capabilities,
        })
    }

    fn endpoint(&self) -> String {
        format!(
            "{}/chat/completions",
            self.settings.base_url.trim_end_matches('/')
        )
    }

    fn excerpt(&self, body: &str) -> String {
        truncate(&redact(&redact_exact(body, &self.settings.api_key)), 300)
    }

    async fn send_once(
        &self,
        request: &CompletionRequest,
        streaming: bool,
    ) -> Result<reqwest::Response, ProviderFailure> {
        let body = build_request_body(request, streaming, self.settings.include_usage_in_stream);
        let send = self
            .client
            .post(self.endpoint())
            .bearer_auth(&self.settings.api_key)
            .json(&body)
            .send();
        match tokio::time::timeout(self.settings.first_token_timeout, send).await {
            Err(_) => Err(fail(ProviderError::Timeout {
                stage: "first-token",
            })),
            Ok(Err(e)) => Err(fail(map_reqwest_error(&e, &self.settings.api_key))),
            Ok(Ok(resp)) => Ok(resp),
        }
    }

    async fn error_from_response(&self, resp: reqwest::Response) -> ProviderFailure {
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let body = resp.text().await.unwrap_or_default();
        let usage = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| parse_usage(&v));
        ProviderFailure {
            error: map_status_error(status, &self.excerpt(&body), retry_after),
            usage,
            retries: 0,
        }
    }

    async fn complete_once(
        &self,
        request: &CompletionRequest,
    ) -> Result<CompletionOutcome, ProviderFailure> {
        let start = Instant::now();
        let resp = self.send_once(request, false).await?;
        if !resp.status().is_success() {
            return Err(tool_rejection(
                self.error_from_response(resp).await,
                request,
            ));
        }
        let body = tokio::time::timeout(self.settings.request_timeout, resp.text())
            .await
            .map_err(|_| fail(ProviderError::Timeout { stage: "total" }))?
            .map_err(|e| fail(map_reqwest_error(&e, &self.settings.api_key)))?;
        let value: Value = serde_json::from_str(&body).map_err(|e| {
            fail(ProviderError::MalformedResponse(format!(
                "invalid JSON: {}",
                self.excerpt(&e.to_string())
            )))
        })?;
        parse_completion(&value).map(|mut o| {
            o.latency_ms = start.elapsed().as_millis() as u64;
            o
        })
    }

    async fn stream_once(
        &self,
        request: &CompletionRequest,
        on_delta: &mut (dyn FnMut(&str) + Send),
        emitted: &mut bool,
    ) -> Result<CompletionOutcome, ProviderFailure> {
        let start = Instant::now();
        let deadline = start + self.settings.request_timeout;
        let mut resp = self.send_once(request, true).await?;
        if !resp.status().is_success() {
            let failure = tool_rejection(self.error_from_response(resp).await, request);
            // Some compatible endpoints reject stream_options/streaming.
            if let ProviderError::InvalidRequest { excerpt, .. } = &failure.error {
                let lower = excerpt.to_ascii_lowercase();
                if lower.contains("stream") {
                    return Err(fail(ProviderError::StreamingUnsupported));
                }
            }
            return Err(failure);
        }
        let mut parser = SseParser::default();
        let mut content = String::new();
        let mut usage = None;
        let mut finish_reason = None;
        let mut tool_calls: BTreeMap<usize, ToolCallProposal> = BTreeMap::new();
        let mut saw_done = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(fail(ProviderError::Timeout { stage: "total" }));
            }
            let wait = if *emitted {
                remaining
            } else {
                remaining.min(self.settings.first_token_timeout)
            };
            let chunk = match tokio::time::timeout(wait, resp.chunk()).await {
                Err(_) => {
                    return Err(fail(ProviderError::Timeout {
                        stage: if *emitted { "total" } else { "first-token" },
                    }));
                }
                Ok(Err(e)) => {
                    return Err(fail(map_reqwest_error(&e, &self.settings.api_key)));
                }
                Ok(Ok(None)) => break,
                Ok(Ok(Some(bytes))) => bytes,
            };
            for data in parser.feed(&chunk) {
                if data.trim() == "[DONE]" {
                    saw_done = true;
                    continue;
                }
                let value: Value = serde_json::from_str(&data).map_err(|_| {
                    fail(ProviderError::MalformedResponse(format!(
                        "invalid SSE JSON chunk: {}",
                        self.excerpt(&data)
                    )))
                })?;
                if let Some(u) = parse_usage(&value) {
                    usage = Some(u);
                }
                if let Some(choice) = value
                    .get("choices")
                    .and_then(|c| c.as_array())
                    .and_then(|a| a.first())
                {
                    if let Some(fr) = choice.get("finish_reason").and_then(|v| v.as_str()) {
                        finish_reason = Some(fr.to_string());
                    }
                    if let Some(delta) = choice.get("delta") {
                        if let Some(text) = delta.get("content").and_then(|v| v.as_str()) {
                            if !text.is_empty() {
                                *emitted = true;
                                content.push_str(text);
                                on_delta(text);
                            }
                        }
                        if let Some(calls) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                            for call in calls {
                                let idx = call.get("index").and_then(|v| v.as_u64()).unwrap_or(0)
                                    as usize;
                                let entry = tool_calls.entry(idx).or_default();
                                if let Some(id) = call.get("id").and_then(|v| v.as_str()) {
                                    entry.id = id.to_string();
                                }
                                if let Some(func) = call.get("function") {
                                    if let Some(name) = func.get("name").and_then(|v| v.as_str()) {
                                        entry.name.push_str(name);
                                    }
                                    if let Some(args) =
                                        func.get("arguments").and_then(|v| v.as_str())
                                    {
                                        entry.arguments.push_str(args);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if saw_done {
                break;
            }
        }
        // Flush any trailing event without a final blank line.
        for data in parser.finish() {
            if data.trim() != "[DONE]" {
                if let Ok(value) = serde_json::from_str::<Value>(&data) {
                    if let Some(u) = parse_usage(&value) {
                        usage = Some(u);
                    }
                }
            }
        }
        let mut calls: Vec<ToolCallProposal> = tool_calls.into_values().collect();
        ensure_call_ids(&mut calls);
        Ok(CompletionOutcome {
            content,
            finish_reason,
            tool_calls: calls,
            usage,
            retries: 0,
            latency_ms: start.elapsed().as_millis() as u64,
            streaming_fallback: false,
        })
    }

    async fn backoff(&self, attempt: u32, error: &ProviderError) {
        let delay = match error {
            ProviderError::RateLimited {
                retry_after: Some(secs),
                ..
            } => Duration::from_secs((*secs).min(120)),
            _ => {
                let base_ms = 500u64.saturating_mul(1u64 << attempt.min(6));
                let jitter_ms = (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos() as u64)
                    .unwrap_or(0))
                    % 250;
                Duration::from_millis((base_ms + jitter_ms).min(30_000))
            }
        };
        tracing::warn!(
            attempt,
            delay_ms = delay.as_millis() as u64,
            "retrying provider request"
        );
        tokio::time::sleep(delay).await;
    }
}

/// A 400-class rejection mentioning tools, on a request that advertised
/// tools, is a typed capability error with actionable guidance (D2-13).
fn tool_rejection(failure: ProviderFailure, request: &CompletionRequest) -> ProviderFailure {
    if request.tools.is_empty() {
        return failure;
    }
    if let ProviderError::InvalidRequest { excerpt, .. } = &failure.error {
        let lower = excerpt.to_ascii_lowercase();
        if lower.contains("tool") {
            return ProviderFailure {
                error: ProviderError::ToolCallingUnsupported {
                    excerpt: excerpt.clone(),
                },
                usage: failure.usage,
                retries: failure.retries,
            };
        }
    }
    failure
}

fn ensure_call_ids(calls: &mut [ToolCallProposal]) {
    for (i, call) in calls.iter_mut().enumerate() {
        if call.id.trim().is_empty() {
            call.id = rustysec_core::new_id("call");
            let _ = i;
        }
        if call.arguments.trim().is_empty() {
            call.arguments = "{}".to_string();
        }
    }
}

/// Live-test fix: an empty completion is a provider failure, never a
/// successful final answer. Usage is preserved for accounting.
fn empty_check(outcome: CompletionOutcome) -> Result<CompletionOutcome, ProviderFailure> {
    if outcome.content.trim().is_empty() && outcome.tool_calls.is_empty() {
        Err(ProviderFailure {
            error: ProviderError::EmptyResponse,
            usage: outcome.usage,
            retries: outcome.retries,
        })
    } else {
        Ok(outcome)
    }
}

fn fail(error: ProviderError) -> ProviderFailure {
    ProviderFailure {
        error,
        usage: None,
        retries: 0,
    }
}

impl LlmProvider for OpenAiCompatibleProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.capabilities
    }

    async fn complete(
        &self,
        request: &CompletionRequest,
    ) -> Result<CompletionOutcome, ProviderFailure> {
        let mut retries = 0;
        loop {
            match self.complete_once(request).await.and_then(empty_check) {
                Ok(mut outcome) => {
                    outcome.retries = retries;
                    return Ok(outcome);
                }
                Err(mut failure) => {
                    if failure.error.retryable() && retries < self.settings.max_retries {
                        self.backoff(retries, &failure.error).await;
                        retries += 1;
                        continue;
                    }
                    failure.retries = retries;
                    return Err(failure);
                }
            }
        }
    }

    async fn stream(
        &self,
        request: &CompletionRequest,
        on_delta: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionOutcome, ProviderFailure> {
        let mut retries = 0;
        let mut emitted = false;
        loop {
            match self
                .stream_once(request, on_delta, &mut emitted)
                .await
                .and_then(empty_check)
            {
                Ok(mut outcome) => {
                    outcome.retries = retries;
                    return Ok(outcome);
                }
                Err(failure)
                    if matches!(failure.error, ProviderError::StreamingUnsupported) && !emitted =>
                {
                    tracing::warn!("streaming rejected by provider; falling back to non-streaming");
                    let mut outcome = self.complete(request).await?;
                    outcome.streaming_fallback = true;
                    if !outcome.content.is_empty() {
                        on_delta(&outcome.content.clone());
                    }
                    return Ok(outcome);
                }
                Err(mut failure) => {
                    // Never retry after partial output (plan §6.5).
                    if !emitted && failure.error.retryable() && retries < self.settings.max_retries
                    {
                        self.backoff(retries, &failure.error).await;
                        retries += 1;
                        continue;
                    }
                    failure.retries = retries;
                    return Err(failure);
                }
            }
        }
    }
}

pub fn build_request_body(
    request: &CompletionRequest,
    streaming: bool,
    include_usage_in_stream: bool,
) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|m| {
            let mut msg = json!({"role": m.role, "content": m.content});
            if !m.tool_calls.is_empty() {
                msg["tool_calls"] = Value::Array(
                    m.tool_calls
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.id,
                                "type": "function",
                                "function": {"name": c.name, "arguments": c.arguments},
                            })
                        })
                        .collect(),
                );
            }
            if let Some(id) = &m.tool_call_id {
                msg["tool_call_id"] = json!(id);
            }
            msg
        })
        .collect();
    let mut body = json!({
        "model": request.model,
        "messages": messages,
        "stream": streaming,
    });
    if streaming && include_usage_in_stream {
        body["stream_options"] = json!({"include_usage": true});
    }
    if let Some(t) = request.temperature {
        body["temperature"] = json!(t);
    }
    if let Some(m) = request.max_output_tokens {
        body["max_tokens"] = json!(m);
    }
    if !request.tools.is_empty() {
        body["tools"] = Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                    })
                })
                .collect(),
        );
        body["tool_choice"] = json!("auto");
        body["parallel_tool_calls"] = json!(false);
    }
    body
}

/// Tolerant usage extraction across OpenAI-compatible variants (plan §6.3).
pub fn parse_usage(value: &Value) -> Option<ProviderUsage> {
    let usage = value.get("usage")?;
    if usage.is_null() {
        return None;
    }
    let get = |keys: &[&str]| -> Option<u64> {
        keys.iter()
            .find_map(|k| usage.get(*k).and_then(|v| v.as_u64()))
    };
    let input = get(&["prompt_tokens", "input_tokens"])?;
    let output = get(&["completion_tokens", "output_tokens"]).unwrap_or(0);
    let cached = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            usage
                .get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(|v| v.as_u64())
        })
        .or_else(|| get(&["cached_tokens", "prompt_cache_hit_tokens"]));
    Some(ProviderUsage {
        input_tokens: input,
        output_tokens: output,
        cached_tokens: cached,
    })
}

pub fn parse_completion(value: &Value) -> Result<CompletionOutcome, ProviderFailure> {
    let choice = value
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .ok_or_else(|| {
            fail(ProviderError::MalformedResponse(
                "response has no choices".into(),
            ))
        })?;
    let message = choice.get("message").cloned().unwrap_or(Value::Null);
    let content = message
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut tool_calls = Vec::new();
    if let Some(calls) = message.get("tool_calls").and_then(|v| v.as_array()) {
        for call in calls {
            let func = call.get("function").cloned().unwrap_or(Value::Null);
            tool_calls.push(ToolCallProposal {
                id: call
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                name: func
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                arguments: func
                    .get("arguments")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    ensure_call_ids(&mut tool_calls);
    Ok(CompletionOutcome {
        content,
        finish_reason: choice
            .get("finish_reason")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        tool_calls,
        usage: parse_usage(value),
        retries: 0,
        latency_ms: 0,
        streaming_fallback: false,
    })
}

pub fn map_status_error(status: u16, excerpt: &str, retry_after: Option<u64>) -> ProviderError {
    let excerpt = excerpt.to_string();
    match status {
        401 | 403 => ProviderError::Auth { status, excerpt },
        429 => ProviderError::RateLimited {
            retry_after,
            excerpt,
        },
        400 | 404 | 422 => {
            let lower = excerpt.to_ascii_lowercase();
            if lower.contains("context_length")
                || lower.contains("maximum context")
                || lower.contains("context length")
                || lower.contains("too many tokens")
            {
                ProviderError::ContextTooLarge { excerpt }
            } else {
                ProviderError::InvalidRequest { status, excerpt }
            }
        }
        500..=599 => ProviderError::ProviderDown { status, excerpt },
        300..=399 => ProviderError::InvalidRequest {
            status,
            excerpt: format!(
                "redirect not followed (provider egress is pinned to the configured base_url): {excerpt}"
            ),
        },
        _ => ProviderError::InvalidRequest { status, excerpt },
    }
}

fn map_reqwest_error(e: &reqwest::Error, api_key: &str) -> ProviderError {
    let msg = truncate(&redact(&redact_exact(&e.to_string(), api_key)), 300);
    if e.is_timeout() {
        ProviderError::Timeout { stage: "connect" }
    } else {
        ProviderError::Network(msg)
    }
}

/// Incremental SSE parser: tolerates chunk boundaries anywhere, keep-alive
/// comments, CRLF, and multi-line data fields.
#[derive(Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    data_lines: Vec<String>,
}
impl SseParser {
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
            let line_bytes: Vec<u8> = self.buffer.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data_lines.is_empty() {
                    events.push(self.data_lines.join("\n"));
                    self.data_lines.clear();
                }
            } else if line.starts_with(':') {
                // keep-alive comment
            } else if let Some(data) = line.strip_prefix("data:") {
                self.data_lines
                    .push(data.strip_prefix(' ').unwrap_or(data).to_string());
            }
            // other fields (event:, id:, retry:) are ignored
        }
        events
    }
    pub fn finish(&mut self) -> Vec<String> {
        let mut events = Vec::new();
        if !self.buffer.is_empty() {
            let rest = String::from_utf8_lossy(&self.buffer).to_string();
            self.buffer.clear();
            for line in rest.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    self.data_lines
                        .push(data.strip_prefix(' ').unwrap_or(data).to_string());
                }
            }
        }
        if !self.data_lines.is_empty() {
            events.push(self.data_lines.join("\n"));
            self.data_lines.clear();
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_handles_splits_comments_and_done() {
        let raw = ": keep-alive\r\ndata: {\"a\":1}\r\n\r\ndata: [DONE]\n\n";
        // Feed byte by byte: worst-case chunk boundaries, incl. UTF-8 splits.
        let mut p = SseParser::default();
        let mut events = Vec::new();
        for b in raw.as_bytes() {
            events.extend(p.feed(&[*b]));
        }
        assert_eq!(events, vec!["{\"a\":1}".to_string(), "[DONE]".to_string()]);

        let mut p = SseParser::default();
        let events = p.feed("data: {\"x\":\"héllo\"}\n\n".as_bytes());
        assert_eq!(events.len(), 1);
        assert!(events[0].contains("héllo"));
    }

    #[test]
    fn usage_variants() {
        let v = json!({"usage": {"prompt_tokens": 1834, "completion_tokens": 412,
            "prompt_tokens_details": {"cached_tokens": 1200}}});
        assert_eq!(
            parse_usage(&v),
            Some(ProviderUsage {
                input_tokens: 1834,
                output_tokens: 412,
                cached_tokens: Some(1200)
            })
        );
        let v = json!({"usage": {"input_tokens": 10, "output_tokens": 2,
            "input_tokens_details": {"cached_tokens": 3}}});
        assert_eq!(parse_usage(&v).unwrap().cached_tokens, Some(3));
        assert_eq!(parse_usage(&json!({"usage": null})), None);
        assert_eq!(parse_usage(&json!({})), None);
    }

    #[test]
    fn error_mapping_and_retryability() {
        assert!(matches!(
            map_status_error(401, "bad key", None),
            ProviderError::Auth { .. }
        ));
        assert!(!map_status_error(401, "", None).retryable());
        assert!(map_status_error(429, "", Some(5)).retryable());
        assert!(!map_status_error(429, "", Some(9999)).retryable());
        assert!(map_status_error(503, "", None).retryable());
        // Live-test regression: empty completion is retryable failure,
        // with provider usage preserved for accounting.
        let empty = CompletionOutcome {
            content: "  ".into(),
            finish_reason: Some("stop".into()),
            tool_calls: Vec::new(),
            usage: Some(ProviderUsage {
                input_tokens: 100,
                output_tokens: 0,
                cached_tokens: None,
            }),
            retries: 0,
            latency_ms: 0,
            streaming_fallback: false,
        };
        let failure = empty_check(empty).unwrap_err();
        assert!(matches!(failure.error, ProviderError::EmptyResponse));
        assert!(failure.error.retryable());
        assert_eq!(failure.usage.unwrap().input_tokens, 100);
        assert!(matches!(
            map_status_error(400, "context_length_exceeded", None),
            ProviderError::ContextTooLarge { .. }
        ));
        assert!(matches!(
            map_status_error(400, "unknown model", None),
            ProviderError::InvalidRequest { .. }
        ));
    }

    #[test]
    fn request_body_shape() {
        let req = CompletionRequest::new("m", vec![Message::user("hi")]);
        let body = build_request_body(&req, true, true);
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"]["include_usage"], true);
        assert!(body.get("tools").is_none());
        let body = build_request_body(&req, true, false);
        assert!(body.get("stream_options").is_none());
    }

    #[test]
    fn tool_round_trip_request_shape() {
        let mut req = CompletionRequest::new(
            "m",
            vec![
                Message::system("sys"),
                Message::user("list files"),
                Message::assistant_tool_calls(
                    "",
                    vec![ToolCallProposal {
                        id: "call_1".into(),
                        name: "fs_list".into(),
                        arguments: "{\"path\":\".\"}".into(),
                    }],
                ),
                Message::tool_result("call_1", "{\"status\":\"ok\"}"),
            ],
        );
        req.tools = vec![ToolSchema {
            name: "fs_list".into(),
            description: "list".into(),
            parameters: json!({"type": "object"}),
        }];
        let body = build_request_body(&req, true, true);
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body["parallel_tool_calls"], false);
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["name"],
            "fs_list"
        );
        assert_eq!(body["messages"][3]["role"], "tool");
        assert_eq!(body["messages"][3]["tool_call_id"], "call_1");
        // Missing proposal IDs are synthesized; empty arguments become {}.
        let v = json!({"choices": [{"message": {"content": "", "tool_calls": [
            {"function": {"name": "fs_list", "arguments": ""}}]}, "finish_reason": "tool_calls"}]});
        let outcome = parse_completion(&v).unwrap();
        assert!(outcome.tool_calls[0].id.starts_with("call_"));
        assert_eq!(outcome.tool_calls[0].arguments, "{}");
        // Tool rejection is typed only when tools were advertised.
        let failure = ProviderFailure {
            error: ProviderError::InvalidRequest {
                status: 400,
                excerpt: "tools not supported".into(),
            },
            usage: None,
            retries: 0,
        };
        assert!(matches!(
            tool_rejection(failure, &req).error,
            ProviderError::ToolCallingUnsupported { .. }
        ));
    }
}
