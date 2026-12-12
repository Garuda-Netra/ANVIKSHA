//! Reusable HTTP timeout, pacing rate-limiter, bounded retry, and cancellation engine.

use std::sync::Arc;
use std::time::Duration;

use anviksha_config::ProxyConfig;
use anviksha_core::SourceId;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, RETRY_AFTER, USER_AGENT};
use reqwest::{Client, StatusCode};
use tokio::sync::{watch, Mutex};
use tokio::time::{sleep, Instant};

use crate::error::{ConnectorError, ConnectorResult};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_USER_AGENT: &str = "ANVIKSHA-OSINT/0.1 (+public-osint-client)";

/// Bounded retry configuration for safe, idempotent GET operations only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub respect_retry_after: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 2,
            base_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(5),
            respect_retry_after: true,
        }
    }
}

/// Per-connector minimum request interval pacing (never bypasses provider limits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub min_interval: Duration,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            min_interval: Duration::from_millis(100),
        }
    }
}

/// Reliability and safety parameters for HTTP connector transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestConfig {
    pub timeout: Duration,
    pub retry: RetryPolicy,
    pub rate_limit: RateLimitPolicy,
    pub max_response_bytes: usize,
    pub user_agent: String,
}

impl Default for HttpRequestConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            retry: RetryPolicy::default(),
            rate_limit: RateLimitPolicy::default(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            user_agent: DEFAULT_USER_AGENT.to_owned(),
        }
    }
}

impl HttpRequestConfig {
    pub fn validate(&self, connector_id: &SourceId) -> ConnectorResult<()> {
        if self.timeout.is_zero() {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "HTTP request timeout must be greater than zero",
            });
        }
        if self.max_response_bytes == 0 {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "max_response_bytes must be greater than zero",
            });
        }
        if self.user_agent.trim().is_empty() {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "user_agent cannot be blank",
            });
        }
        self.validate_retry(connector_id)?;
        Ok(())
    }

    fn validate_retry(&self, connector_id: &SourceId) -> ConnectorResult<()> {
        if self.retry.max_retries > 0 && self.retry.base_backoff > self.retry.max_backoff {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "retry base_backoff cannot exceed max_backoff",
            });
        }
        Ok(())
    }
}

/// Safe HTTP response outcome distinguishing `Ok`, `NotFound`, and `Restricted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpOutcome {
    Success { status: u16, body: Vec<u8> },
    NotFound,
    Restricted { status: u16, reason: &'static str },
}

/// Selected non-secret response metadata headers needed for pagination & rate telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpSuccessHeaders {
    pub link_next: Option<String>,
    pub rate_limit_limit: Option<u64>,
    pub rate_limit_remaining: Option<u64>,
    pub rate_limit_reset: Option<String>,
}

/// Extended success outcome carrying validated pagination/rate-limit response headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpOutcomeWithHeaders {
    Success {
        status: u16,
        body: Vec<u8>,
        headers: HttpSuccessHeaders,
    },
    NotFound,
    Restricted {
        status: u16,
        reason: &'static str,
    },
}

/// Extended outcome optionally capturing HTTP 400 XRPC JSON error bodies safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedHttpOutcome {
    Standard(HttpOutcome),
    BadRequest { body: Vec<u8> },
}

struct RawHttpOutcome {
    extended: ExtendedHttpOutcome,
    headers: HttpSuccessHeaders,
}

/// Secret-safe HTTP client enforcing timeouts, pacing, bounded retries, and size limits.
#[derive(Clone)]
pub struct ResilientHttpClient {
    client: Client,
    config: HttpRequestConfig,
    last_request: Arc<Mutex<Option<Instant>>>,
}

impl ResilientHttpClient {
    /// Builds a `ResilientHttpClient` with `rustls` (`ring`), optional proxy, and redirects disabled.
    pub fn new(
        connector_id: &SourceId,
        config: HttpRequestConfig,
        proxy: Option<&ProxyConfig>,
    ) -> ConnectorResult<Self> {
        config.validate(connector_id)?;
        // Use `ring` provider directly so Kali/Debian/Ubuntu builds do not require `cmake` for aws-lc-rs.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut builder = Client::builder()
            .connect_timeout(config.timeout)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();

        if let Some(proxy_cfg) = proxy {
            let proxy = reqwest::Proxy::all(proxy_cfg.expose_url()).map_err(|_| {
                ConnectorError::InvalidConfiguration {
                    connector_id: connector_id.clone(),
                    reason: "invalid proxy configuration for HTTP client",
                }
            })?;
            builder = builder.proxy(proxy);
        }

        let client = builder
            .build()
            .map_err(|_| ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "failed initializing HTTP client transport",
            })?;

        Ok(Self {
            client,
            config,
            last_request: Arc::new(Mutex::new(None)),
        })
    }

    /// Executes an idempotent HTTP GET with rate pacing, timeout, bounded retries, and cancellation.
    pub async fn get(
        &self,
        connector_id: &SourceId,
        url: &str,
        extra_headers: &[(&str, &str)],
        cancel: Option<&watch::Receiver<bool>>,
    ) -> ConnectorResult<HttpOutcome> {
        let raw = self
            .get_inner(connector_id, url, extra_headers, cancel, false)
            .await?;
        match raw.extended {
            ExtendedHttpOutcome::Standard(outcome) => Ok(outcome),
            ExtendedHttpOutcome::BadRequest { .. } => Err(ConnectorError::HttpTransport {
                connector_id: connector_id.clone(),
                reason: "provider returned HTTP 400 Bad Request",
            }),
        }
    }

    /// Executes an idempotent HTTP GET and returns validated `Link`/`X-RateLimit-*` metadata headers.
    pub async fn get_with_headers(
        &self,
        connector_id: &SourceId,
        url: &str,
        extra_headers: &[(&str, &str)],
        cancel: Option<&watch::Receiver<bool>>,
    ) -> ConnectorResult<HttpOutcomeWithHeaders> {
        let raw = self
            .get_inner(connector_id, url, extra_headers, cancel, false)
            .await?;
        match raw.extended {
            ExtendedHttpOutcome::Standard(HttpOutcome::Success { status, body }) => {
                Ok(HttpOutcomeWithHeaders::Success {
                    status,
                    body,
                    headers: raw.headers,
                })
            }
            ExtendedHttpOutcome::Standard(HttpOutcome::NotFound) => {
                Ok(HttpOutcomeWithHeaders::NotFound)
            }
            ExtendedHttpOutcome::Standard(HttpOutcome::Restricted { status, reason }) => {
                Ok(HttpOutcomeWithHeaders::Restricted { status, reason })
            }
            ExtendedHttpOutcome::BadRequest { .. } => Err(ConnectorError::HttpTransport {
                connector_id: connector_id.clone(),
                reason: "provider returned HTTP 400 Bad Request",
            }),
        }
    }

    /// Executes an HTTP GET while capturing bounded HTTP 400 error payloads (for XRPC APIs).
    pub async fn get_allowing_bad_request(
        &self,
        connector_id: &SourceId,
        url: &str,
        extra_headers: &[(&str, &str)],
        cancel: Option<&watch::Receiver<bool>>,
    ) -> ConnectorResult<ExtendedHttpOutcome> {
        self.get_inner(connector_id, url, extra_headers, cancel, true)
            .await
            .map(|r| r.extended)
    }

    /// Executes a single non-retried HTTP POST (`application/x-www-form-urlencoded`) for OAuth token exchange.
    ///
    /// Never retries non-idempotent POST operations, enforces `pace_rate_limit`, timeouts,
    /// cancellation, redirects disabled, bounded response size, and distinguishes `401`/`403`/`429`.
    pub async fn post_form_once(
        &self,
        connector_id: &SourceId,
        url: &str,
        form_body: &str,
        extra_headers: &[(&str, &str)],
        cancel: Option<&watch::Receiver<bool>>,
    ) -> ConnectorResult<HttpOutcomeWithHeaders> {
        let parsed = parse_http_url(connector_id, url)?;
        let mut headers = self.build_headers(connector_id, extra_headers)?;
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );

        if is_cancelled(cancel) {
            return Err(ConnectorError::ProviderUnavailable {
                connector_id: connector_id.clone(),
                reason: "connector execution cancelled",
            });
        }
        self.pace_rate_limit(connector_id, cancel).await?;

        let req = self
            .client
            .post(parsed)
            .headers(headers)
            .body(form_body.to_owned());
        let resp_res = match cancel {
            Some(rx) => {
                let mut rx_cloned = rx.clone();
                tokio::select! {
                    r = req.send() => r,
                    _ = wait_until_cancelled(&mut rx_cloned) => {
                        return Err(ConnectorError::ProviderUnavailable {
                            connector_id: connector_id.clone(),
                            reason: "connector execution cancelled",
                        });
                    }
                }
            }
            None => req.send().await,
        };

        let mut resp = match resp_res {
            Ok(r) => r,
            Err(err) => {
                if err.is_timeout() {
                    return Err(ConnectorError::Timeout {
                        connector_id: connector_id.clone(),
                    });
                }
                return Err(ConnectorError::HttpTransport {
                    connector_id: connector_id.clone(),
                    reason: "OAuth token HTTP POST failed during transport",
                });
            }
        };

        let status = resp.status();
        if status.is_redirection() {
            return Err(ConnectorError::HttpTransport {
                connector_id: connector_id.clone(),
                reason: "HTTP redirects are disabled by security policy",
            });
        }
        if status.is_success() {
            let parsed_hdrs = parse_success_headers(resp.headers());
            let body = self.read_bounded_body(connector_id, &mut resp).await?;
            return Ok(HttpOutcomeWithHeaders::Success {
                status: status.as_u16(),
                body,
                headers: parsed_hdrs,
            });
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Ok(HttpOutcomeWithHeaders::Restricted {
                status: status.as_u16(),
                reason: "OAuth provider rejected client credentials or denied token issuance",
            });
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = parse_retry_after(resp.headers());
            return Err(ConnectorError::RateLimited {
                connector_id: connector_id.clone(),
                retry_after_secs: match retry_after {
                    RetryAfterHeader::ValidSeconds(s) => Some(s),
                    RetryAfterHeader::Missing | RetryAfterHeader::Malformed => None,
                },
            });
        }
        if status == StatusCode::BAD_REQUEST {
            return Ok(HttpOutcomeWithHeaders::Restricted {
                status: status.as_u16(),
                reason: "OAuth token request rejected (HTTP 400)",
            });
        }
        Err(ConnectorError::ProviderUnavailable {
            connector_id: connector_id.clone(),
            reason: "OAuth provider returned unexpected HTTP error",
        })
    }

    fn build_headers(
        &self,
        connector_id: &SourceId,
        extra_headers: &[(&str, &str)],
    ) -> ConnectorResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        let ua_val = HeaderValue::from_str(&self.config.user_agent).map_err(|_| {
            ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "invalid user-agent header characters",
            }
        })?;
        headers.insert(USER_AGENT, ua_val);

        for (k, v) in extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                ConnectorError::InvalidConfiguration {
                    connector_id: connector_id.clone(),
                    reason: "invalid request header name",
                }
            })?;
            let val =
                HeaderValue::from_str(v).map_err(|_| ConnectorError::InvalidConfiguration {
                    connector_id: connector_id.clone(),
                    reason: "invalid request header value",
                })?;
            headers.insert(name, val);
        }
        Ok(headers)
    }

    async fn get_inner(
        &self,
        connector_id: &SourceId,
        url: &str,
        extra_headers: &[(&str, &str)],
        cancel: Option<&watch::Receiver<bool>>,
        capture_bad_request: bool,
    ) -> ConnectorResult<RawHttpOutcome> {
        let parsed = parse_http_url(connector_id, url)?;
        let headers = self.build_headers(connector_id, extra_headers)?;

        let total_attempts = self.config.retry.max_retries.saturating_add(1);
        for attempt in 0..total_attempts {
            if is_cancelled(cancel) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: connector_id.clone(),
                    reason: "connector execution cancelled",
                });
            }

            self.pace_rate_limit(connector_id, cancel).await?;

            let req = self.client.get(parsed.clone()).headers(headers.clone());
            let resp_res = match cancel {
                Some(rx) => {
                    let mut rx_cloned = rx.clone();
                    tokio::select! {
                        r = req.send() => r,
                        _ = wait_until_cancelled(&mut rx_cloned) => {
                            return Err(ConnectorError::ProviderUnavailable {
                                connector_id: connector_id.clone(),
                                reason: "connector execution cancelled",
                            });
                        }
                    }
                }
                None => req.send().await,
            };

            match resp_res {
                Ok(mut resp) => {
                    let status = resp.status();
                    if status.is_redirection() {
                        return Err(ConnectorError::HttpTransport {
                            connector_id: connector_id.clone(),
                            reason: "HTTP redirects are disabled by security policy",
                        });
                    }
                    if status.is_success() {
                        let parsed_hdrs = parse_success_headers(resp.headers());
                        let body = self.read_bounded_body(connector_id, &mut resp).await?;
                        return Ok(RawHttpOutcome {
                            extended: ExtendedHttpOutcome::Standard(HttpOutcome::Success {
                                status: status.as_u16(),
                                body,
                            }),
                            headers: parsed_hdrs,
                        });
                    }
                    if status == StatusCode::NOT_FOUND {
                        return Ok(RawHttpOutcome {
                            extended: ExtendedHttpOutcome::Standard(HttpOutcome::NotFound),
                            headers: HttpSuccessHeaders::default(),
                        });
                    }
                    if status == StatusCode::UNAUTHORIZED {
                        return Ok(RawHttpOutcome {
                            extended: ExtendedHttpOutcome::Standard(HttpOutcome::Restricted {
                                status: status.as_u16(),
                                reason: "provider rejected credentials or required authentication",
                            }),
                            headers: HttpSuccessHeaders::default(),
                        });
                    }
                    if status == StatusCode::FORBIDDEN {
                        return Ok(RawHttpOutcome {
                            extended: ExtendedHttpOutcome::Standard(HttpOutcome::Restricted {
                                status: status.as_u16(),
                                reason: "provider denied access or enforced API limit",
                            }),
                            headers: HttpSuccessHeaders::default(),
                        });
                    }
                    if status == StatusCode::BAD_REQUEST && capture_bad_request {
                        let body = self.read_bounded_body(connector_id, &mut resp).await?;
                        return Ok(RawHttpOutcome {
                            extended: ExtendedHttpOutcome::BadRequest { body },
                            headers: HttpSuccessHeaders::default(),
                        });
                    }
                    if status == StatusCode::TOO_MANY_REQUESTS {
                        let retry_after = parse_retry_after(resp.headers());
                        if attempt + 1 < total_attempts {
                            let wait_opt = match retry_after {
                                RetryAfterHeader::ValidSeconds(secs)
                                    if self.config.retry.respect_retry_after =>
                                {
                                    Some(Duration::from_secs(secs))
                                }
                                RetryAfterHeader::ValidSeconds(_) => {
                                    Some(self.backoff_for_attempt(attempt))
                                }
                                RetryAfterHeader::Missing | RetryAfterHeader::Malformed => {
                                    Some(self.backoff_for_attempt(attempt))
                                }
                            };
                            if let Some(wait) = wait_opt {
                                if wait <= self.config.retry.max_backoff {
                                    sleep_cancellable(wait, cancel, connector_id).await?;
                                    continue;
                                }
                            }
                        }
                        return Err(ConnectorError::RateLimited {
                            connector_id: connector_id.clone(),
                            retry_after_secs: match retry_after {
                                RetryAfterHeader::ValidSeconds(s) => Some(s),
                                RetryAfterHeader::Missing | RetryAfterHeader::Malformed => None,
                            },
                        });
                    }
                    if status.is_server_error() {
                        if attempt + 1 < total_attempts {
                            sleep_cancellable(
                                self.backoff_for_attempt(attempt),
                                cancel,
                                connector_id,
                            )
                            .await?;
                            continue;
                        }
                        return Err(ConnectorError::ProviderUnavailable {
                            connector_id: connector_id.clone(),
                            reason: "provider returned HTTP 5xx server error",
                        });
                    }
                    return Err(ConnectorError::HttpTransport {
                        connector_id: connector_id.clone(),
                        reason: "provider returned unexpected HTTP status code",
                    });
                }
                Err(err) => {
                    if err.is_timeout() {
                        if attempt + 1 < total_attempts {
                            sleep_cancellable(
                                self.backoff_for_attempt(attempt),
                                cancel,
                                connector_id,
                            )
                            .await?;
                            continue;
                        }
                        return Err(ConnectorError::Timeout {
                            connector_id: connector_id.clone(),
                        });
                    }
                    if (err.is_connect() || err.is_request()) && attempt + 1 < total_attempts {
                        sleep_cancellable(self.backoff_for_attempt(attempt), cancel, connector_id)
                            .await?;
                        continue;
                    }
                    return Err(ConnectorError::HttpTransport {
                        connector_id: connector_id.clone(),
                        reason: "HTTP request failed during transport",
                    });
                }
            }
        }

        Err(ConnectorError::ProviderUnavailable {
            connector_id: connector_id.clone(),
            reason: "retry budget exhausted",
        })
    }

    async fn read_bounded_body(
        &self,
        connector_id: &SourceId,
        resp: &mut reqwest::Response,
    ) -> ConnectorResult<Vec<u8>> {
        if let Some(len) = resp.content_length() {
            if len > self.config.max_response_bytes as u64 {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: connector_id.clone(),
                    reason: "provider response exceeded configured max_response_bytes",
                });
            }
        }

        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            if e.is_timeout() {
                ConnectorError::Timeout {
                    connector_id: connector_id.clone(),
                }
            } else {
                ConnectorError::HttpTransport {
                    connector_id: connector_id.clone(),
                    reason: "failed reading response stream",
                }
            }
        })? {
            if out.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: connector_id.clone(),
                    reason: "provider response stream exceeded max_response_bytes",
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn pace_rate_limit(
        &self,
        connector_id: &SourceId,
        cancel: Option<&watch::Receiver<bool>>,
    ) -> ConnectorResult<()> {
        if self.config.rate_limit.min_interval.is_zero() {
            return Ok(());
        }
        let remaining = {
            let mut guard = self.last_request.lock().await;
            let rem = guard.and_then(|last| {
                let elapsed = last.elapsed();
                if elapsed < self.config.rate_limit.min_interval {
                    Some(self.config.rate_limit.min_interval - elapsed)
                } else {
                    None
                }
            });
            *guard = Some(Instant::now());
            rem
        };
        if let Some(wait) = remaining {
            sleep_cancellable(wait, cancel, connector_id).await?;
        }
        Ok(())
    }

    fn backoff_for_attempt(&self, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt.min(10)).unwrap_or(1024);
        let scaled = self.config.retry.base_backoff.saturating_mul(factor);
        scaled.min(self.config.retry.max_backoff)
    }
}

async fn sleep_cancellable(
    duration: Duration,
    cancel: Option<&watch::Receiver<bool>>,
    connector_id: &SourceId,
) -> ConnectorResult<()> {
    if duration.is_zero() {
        return Ok(());
    }
    match cancel {
        Some(rx) => {
            if *rx.borrow() {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: connector_id.clone(),
                    reason: "connector execution cancelled",
                });
            }
            let mut rx_cloned = rx.clone();
            tokio::select! {
                _ = sleep(duration) => Ok(()),
                _ = wait_until_cancelled(&mut rx_cloned) => Err(ConnectorError::ProviderUnavailable {
                    connector_id: connector_id.clone(),
                    reason: "connector execution cancelled",
                }),
            }
        }
        None => {
            sleep(duration).await;
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryAfterHeader {
    Missing,
    ValidSeconds(u64),
    Malformed,
}

fn parse_retry_after(headers: &HeaderMap) -> RetryAfterHeader {
    let Some(val) = headers.get(RETRY_AFTER) else {
        return RetryAfterHeader::Missing;
    };
    let Ok(raw_str) = val.to_str() else {
        return RetryAfterHeader::Malformed;
    };
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return RetryAfterHeader::Malformed;
    }
    match trimmed.parse::<u64>() {
        Ok(secs) => RetryAfterHeader::ValidSeconds(secs),
        Err(_) => RetryAfterHeader::Malformed,
    }
}

fn parse_success_headers(headers: &HeaderMap) -> HttpSuccessHeaders {
    let link_next = parse_link_next_header(headers);
    let rate_limit_limit = headers
        .get("x-ratelimit-limit")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let rate_limit_remaining = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let trimmed = s.trim();
            trimmed.parse::<u64>().ok().or_else(|| {
                trimmed
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .map(|v| v as u64)
            })
        });
    let rate_limit_reset = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    HttpSuccessHeaders {
        link_next,
        rate_limit_limit,
        rate_limit_remaining,
        rate_limit_reset,
    }
}

fn parse_http_url(connector_id: &SourceId, url: &str) -> ConnectorResult<reqwest::Url> {
    let parsed = reqwest::Url::parse(url).map_err(|_| ConnectorError::InvalidConfiguration {
        connector_id: connector_id.clone(),
        reason: "malformed target endpoint URL",
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConnectorError::InvalidConfiguration {
            connector_id: connector_id.clone(),
            reason: "only http:// and https:// endpoints are permitted",
        });
    }
    Ok(parsed)
}

/// Parses RFC 8288 HTTP `Link` headers for `rel="next"`, returning the target URI.
fn parse_link_next_header(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all("link") {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let mut segments = item.split(';');
            let Some(url_part) = segments.next().map(str::trim) else {
                continue;
            };
            let Some(inner_url) = url_part
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .map(str::trim)
                .filter(|u| !u.is_empty())
            else {
                continue;
            };
            for param in segments {
                let p = param.trim();
                if let Some(rel_raw) = p
                    .strip_prefix("rel=")
                    .or_else(|| p.strip_prefix("REL="))
                    .or_else(|| p.strip_prefix("Rel="))
                {
                    let cleaned = rel_raw
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_ascii_lowercase();
                    if cleaned.split_whitespace().any(|tok| tok == "next") {
                        return Some(inner_url.to_owned());
                    }
                }
            }
        }
    }
    None
}

fn is_cancelled(cancel: Option<&watch::Receiver<bool>>) -> bool {
    cancel.is_some_and(|rx| *rx.borrow())
}

async fn wait_until_cancelled(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            // Sender dropped without cancelling; wait indefinitely rather than spuriously cancelling.
            std::future::pending::<()>().await;
        }
    }
}
