//! HTTP security controls: strict CORS allowlist, security headers, request ID
//! propagation, bounded concurrency, and request timeout enforcement.

use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use anviksha_config::AppEnvironment;

use crate::error::{error_envelope, ApiError, RequestId};
use crate::state::ApiState;

pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576; // 1 MiB
pub const MAX_ALLOWED_BODY_BYTES: usize = 10_485_760; // 10 MiB
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_IN_FLIGHT_REQUESTS: usize = 64;

pub const HEADER_X_REQUEST_ID: &str = "x-request-id";

/// Validated HTTP security parameters governing the Axum router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiSecurityConfig {
    pub environment: AppEnvironment,
    pub allowed_cors_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub max_in_flight_requests: usize,
}

impl ApiSecurityConfig {
    pub fn new(
        environment: AppEnvironment,
        allowed_cors_origins: Vec<String>,
        max_body_bytes: usize,
        request_timeout: Duration,
        max_in_flight_requests: usize,
    ) -> Result<Self, ApiError> {
        if !(1024..=MAX_ALLOWED_BODY_BYTES).contains(&max_body_bytes) {
            return Err(ApiError::BadRequest {
                code: "INVALID_API_SECURITY_CONFIG",
                message: "max_body_bytes must be between 1024 and 10485760".to_owned(),
            });
        }
        if request_timeout.is_zero() {
            return Err(ApiError::BadRequest {
                code: "INVALID_API_SECURITY_CONFIG",
                message: "request_timeout must be greater than zero".to_owned(),
            });
        }
        if max_in_flight_requests == 0 {
            return Err(ApiError::BadRequest {
                code: "INVALID_API_SECURITY_CONFIG",
                message: "max_in_flight_requests must be at least 1".to_owned(),
            });
        }

        let mut cleaned_origins = Vec::with_capacity(allowed_cors_origins.len());
        for origin in allowed_cors_origins {
            let trimmed = origin.trim().trim_end_matches('/');
            if trimmed.is_empty() || trimmed == "*" {
                return Err(ApiError::BadRequest {
                    code: "INVALID_CORS_CONFIG",
                    message: "wildcard '*' or empty CORS origins are not permitted".to_owned(),
                });
            }
            if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
                return Err(ApiError::BadRequest {
                    code: "INVALID_CORS_CONFIG",
                    message: "CORS allowlist entries must begin with http:// or https://"
                        .to_owned(),
                });
            }
            if environment == AppEnvironment::Production && !trimmed.starts_with("https://") {
                return Err(ApiError::BadRequest {
                    code: "INVALID_CORS_CONFIG",
                    message: "production CORS allowlist entries must use https://".to_owned(),
                });
            }
            cleaned_origins.push(trimmed.to_owned());
        }

        Ok(Self {
            environment,
            allowed_cors_origins: cleaned_origins,
            max_body_bytes,
            request_timeout,
            max_in_flight_requests,
        })
    }

    pub fn production_default() -> Self {
        Self {
            environment: AppEnvironment::Production,
            allowed_cors_origins: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_in_flight_requests: DEFAULT_MAX_IN_FLIGHT_REQUESTS,
        }
    }
}

/// Assigns/propagates a validated `X-Request-Id` and attaches strict HTTP security headers.
pub async fn request_id_and_security_headers_middleware(
    State(state): State<ApiState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let incoming_id = req
        .headers()
        .get(HEADER_X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .map(ToOwned::to_owned);

    let req_id = incoming_id.unwrap_or_else(|| {
        let seq = state.request_counter.fetch_add(1, Ordering::Relaxed);
        format!("req-{seq}")
    });
    let request_id = RequestId(req_id.clone());
    req.extensions_mut().insert(request_id.clone());

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    if let Ok(val) = HeaderValue::from_str(&req_id) {
        headers.insert(HeaderName::from_static(HEADER_X_REQUEST_ID), val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );

    resp
}

/// Enforces strict CORS allowlist policy (no arbitrary origins or `*` wildcard).
pub async fn cors_allowlist_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(|| RequestId("unknown".to_owned()));

    let origin_header = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .map(ToOwned::to_owned);

    let Some(origin) = origin_header else {
        // Non-CORS / same-origin CLI or server request without Origin header.
        return next.run(req).await;
    };

    let is_allowed = state
        .security
        .allowed_cors_origins
        .iter()
        .any(|allowed| allowed == &origin);

    if !is_allowed {
        return error_envelope(
            StatusCode::FORBIDDEN,
            "CORS_ORIGIN_DENIED",
            "cross-origin request blocked by CORS allowlist policy",
            &request_id,
        );
    }

    let is_preflight = *req.method() == Method::OPTIONS;
    let mut resp = if is_preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    if let Ok(origin_val) = HeaderValue::from_str(&origin) {
        let headers = resp.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type, X-Request-Id"),
        );
    }

    resp
}

/// Enforces bounded in-flight concurrency and per-request timeout.
pub async fn concurrency_and_timeout_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(|| RequestId("unknown".to_owned()));

    let Ok(_permit) = state.concurrency_limiter.clone().try_acquire_owned() else {
        return ApiError::ConcurrencyLimitExceeded.into_response_with_id(&request_id);
    };

    match tokio::time::timeout(state.security.request_timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => ApiError::RequestTimeout.into_response_with_id(&request_id),
    }
}
