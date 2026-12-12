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
        let parsed =
            reqwest::Url::parse(url).map_err(|_| ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "malformed target endpoint URL",
            })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ConnectorError::InvalidConfiguration {
                connector_id: connector_id.clone(),
                reason: "only http:// and https:// endpoints are permitted",
            });
        }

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

        let total_attempts = self.config.retry.max_retries.saturating_add(1);
        for attempt in 0..total_attempts {
            if is_cancelled(cancel) {
                return Err(ConnectorError::ProviderUnavailable {
                    connector_id: connector_id.clone(),
                    reason: "connector execution cancelled",
                });
            }

            self.pace_rate_limit().await;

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
                    if status.is_success() {
                        let body = self.read_bounded_body(connector_id, &mut resp).await?;
                        return Ok(HttpOutcome::Success {
                            status: status.as_u16(),
                            body,
                        });
                    }
                    if status == StatusCode::NOT_FOUND {
                        return Ok(HttpOutcome::NotFound);
                    }
                    if status == StatusCode::UNAUTHORIZED {
                        return Ok(HttpOutcome::Restricted {
                            status: status.as_u16(),
                            reason: "provider rejected credentials or required authentication",
                        });
                    }
                    if status == StatusCode::FORBIDDEN {
                        return Ok(HttpOutcome::Restricted {
                            status: status.as_u16(),
                            reason: "provider denied access or enforced API limit",
                        });
                    }
                    if status == StatusCode::TOO_MANY_REQUESTS {
                        let retry_after = parse_retry_after(resp.headers());
                        if attempt + 1 < total_attempts && self.config.retry.respect_retry_after {
                            let wait = retry_after
                                .map(Duration::from_secs)
                                .unwrap_or_else(|| self.backoff_for_attempt(attempt));
                            if wait <= self.config.retry.max_backoff {
                                sleep(wait).await;
                                continue;
                            }
                        }
                        return Err(ConnectorError::RateLimited {
                            connector_id: connector_id.clone(),
                            retry_after_secs: retry_after,
                        });
                    }
                    if status.is_server_error() {
                        if attempt + 1 < total_attempts {
                            sleep(self.backoff_for_attempt(attempt)).await;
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
                            sleep(self.backoff_for_attempt(attempt)).await;
                            continue;
                        }
                        return Err(ConnectorError::Timeout {
                            connector_id: connector_id.clone(),
                        });
                    }
                    if (err.is_connect() || err.is_request()) && attempt + 1 < total_attempts {
                        sleep(self.backoff_for_attempt(attempt)).await;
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

    async fn pace_rate_limit(&self) {
        if self.config.rate_limit.min_interval.is_zero() {
            return;
        }
        let mut guard = self.last_request.lock().await;
        if let Some(last) = *guard {
            let elapsed = last.elapsed();
            if elapsed < self.config.rate_limit.min_interval {
                sleep(self.config.rate_limit.min_interval - elapsed).await;
            }
        }
        *guard = Some(Instant::now());
    }

    fn backoff_for_attempt(&self, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt.min(10)).unwrap_or(1024);
        let scaled = self.config.retry.base_backoff.saturating_mul(factor);
        scaled.min(self.config.retry.max_backoff)
    }
}

fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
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
