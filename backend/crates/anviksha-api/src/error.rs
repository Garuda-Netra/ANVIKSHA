//! Safe API response envelopes and sanitized error mapping.
//!
//! Internal database errors, filesystem paths, credentials, and raw PII are never
//! returned to HTTP callers or printed in API error payloads.

use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use anviksha_core::CoreError;
use anviksha_engine::EngineError;
use anviksha_reports::ReportError;
use anviksha_security::SecurityError;
use anviksha_storage::StorageError;

/// Validated request identifier propagated via `X-Request-Id` and JSON response envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

/// Standard envelope for successful API responses.
#[derive(Debug, Clone, Serialize)]
pub struct ApiSuccessResponse<T: Serialize> {
    pub success: bool,
    pub data: T,
    pub request_id: String,
}

/// Standard envelope for API error responses.
#[derive(Debug, Clone, Serialize)]
pub struct ApiErrorResponse {
    pub success: bool,
    pub error_code: &'static str,
    pub message: String,
    pub request_id: String,
}

/// Builds a standardized JSON success response with explicit status code and `request_id`.
pub fn ok_envelope<T: Serialize>(status: StatusCode, request_id: &RequestId, data: T) -> Response {
    (
        status,
        Json(ApiSuccessResponse {
            success: true,
            data,
            request_id: request_id.0.clone(),
        }),
    )
        .into_response()
}

/// Builds a standardized JSON error response with explicit status code and `request_id`.
pub fn error_envelope(
    status: StatusCode,
    error_code: &'static str,
    message: impl Into<String>,
    request_id: &RequestId,
) -> Response {
    (
        status,
        Json(ApiErrorResponse {
            success: false,
            error_code,
            message: message.into(),
            request_id: request_id.0.clone(),
        }),
    )
        .into_response()
}

/// Sanitized API-layer error categories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Unauthenticated {
        message: &'static str,
    },
    Forbidden {
        message: &'static str,
    },
    BadRequest {
        code: &'static str,
        message: String,
    },
    PayloadTooLarge,
    NotFound {
        resource: &'static str,
    },
    Conflict {
        code: &'static str,
        message: &'static str,
    },
    UnsupportedOperation {
        message: &'static str,
    },
    RequestTimeout,
    ConcurrencyLimitExceeded,
    InternalError,
}

impl ApiError {
    pub fn into_response_with_id(self, request_id: &RequestId) -> Response {
        match self {
            Self::Unauthenticated { message } => {
                error_envelope(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", message, request_id)
            }
            Self::Forbidden { message } => {
                error_envelope(StatusCode::FORBIDDEN, "FORBIDDEN", message, request_id)
            }
            Self::BadRequest { code, message } => {
                error_envelope(StatusCode::BAD_REQUEST, code, message, request_id)
            }
            Self::PayloadTooLarge => error_envelope(
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                "request payload exceeds maximum permitted body size",
                request_id,
            ),
            Self::NotFound { resource } => error_envelope(
                StatusCode::NOT_FOUND,
                "RESOURCE_NOT_FOUND",
                format!(
                    "requested API {resource} record was not found; HTTP 404 is an API resource status, not an OSINT finding NOT_FOUND result"
                ),
                request_id,
            ),
            Self::Conflict { code, message } => {
                error_envelope(StatusCode::CONFLICT, code, message, request_id)
            }
            Self::UnsupportedOperation { message } => error_envelope(
                StatusCode::NOT_IMPLEMENTED,
                "UNSUPPORTED_OPERATION",
                message,
                request_id,
            ),
            Self::RequestTimeout => error_envelope(
                StatusCode::REQUEST_TIMEOUT,
                "REQUEST_TIMEOUT",
                "request exceeded configured execution timeout",
                request_id,
            ),
            Self::ConcurrencyLimitExceeded => error_envelope(
                StatusCode::SERVICE_UNAVAILABLE,
                "CONCURRENCY_LIMIT_EXCEEDED",
                "API server is temporarily at maximum in-flight request capacity",
                request_id,
            ),
            Self::InternalError => error_envelope(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "an internal service error occurred",
                request_id,
            ),
        }
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        match rejection {
            JsonRejection::BytesRejection(_) => Self::PayloadTooLarge,
            JsonRejection::MissingJsonContentType(_) => Self::BadRequest {
                code: "INVALID_CONTENT_TYPE",
                message: "request Content-Type must be application/json".to_owned(),
            },
            JsonRejection::JsonDataError(_) | JsonRejection::JsonSyntaxError(_) => {
                Self::BadRequest {
                    code: "INVALID_JSON",
                    message: "malformed or schema-invalid JSON request body".to_owned(),
                }
            }
            _ => Self::BadRequest {
                code: "INVALID_JSON",
                message: "invalid JSON request payload".to_owned(),
            },
        }
    }
}

impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::InvalidIdentifier { kind, reason } => Self::BadRequest {
                code: "INVALID_IDENTIFIER",
                message: format!("invalid {kind} identifier: {reason}"),
            },
            CoreError::MissingRequiredField { entity, field } => Self::BadRequest {
                code: "MISSING_REQUIRED_FIELD",
                message: format!("missing required field `{field}` on {entity}"),
            },
            CoreError::InvalidDomainData { field, reason } => Self::BadRequest {
                code: "INVALID_INPUT",
                message: format!("invalid value for `{field}`: {reason}"),
            },
            CoreError::InvalidStateTransition { entity, from, to } => Self::Conflict {
                code: "INVALID_STATE_TRANSITION",
                message: Box::leak(
                    format!("invalid {entity} transition from {from} to {to}").into_boxed_str(),
                ),
            },
            CoreError::UnsupportedOperation { reason, .. } => Self::BadRequest {
                code: "UNSUPPORTED_OPERATION",
                message: reason.to_owned(),
            },
        }
    }
}

impl From<SecurityError> for ApiError {
    fn from(err: SecurityError) -> Self {
        match err {
            SecurityError::MissingAccessContext | SecurityError::InvalidAccessContext { .. } => {
                Self::Unauthenticated {
                    message: "authentication credentials are missing, invalid, or expired",
                }
            }
            SecurityError::AuthorizationDenied { .. } => Self::Forbidden {
                message: "access denied by authorization and case-isolation policy",
            },
            SecurityError::InvalidAuditData { .. } => Self::InternalError,
        }
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::RecordNotFound { entity, .. } => Self::NotFound { resource: entity },
            StorageError::DuplicateRecord { .. } => Self::Conflict {
                code: "DUPLICATE_RECORD",
                message: "a record with the requested identifier or unique key already exists",
            },
            StorageError::VersionConflict { .. } => Self::Conflict {
                code: "VERSION_CONFLICT",
                message:
                    "relationship record was updated concurrently; supply latest version and retry",
            },
            StorageError::ConstraintViolation { .. } => Self::BadRequest {
                code: "CONSTRAINT_VIOLATION",
                message: "referenced parent record does not exist or violates integrity rules"
                    .to_owned(),
            },
            StorageError::ConnectionFailure { .. }
            | StorageError::MigrationFailure { .. }
            | StorageError::QueryFailure { .. }
            | StorageError::TransactionFailure { .. }
            | StorageError::UnsupportedConfiguration { .. }
            | StorageError::MappingFailure { .. } => Self::InternalError,
        }
    }
}

impl From<EngineError> for ApiError {
    fn from(err: EngineError) -> Self {
        match err {
            EngineError::InvalidRequest { field, reason } => Self::BadRequest {
                code: "INVALID_INVESTIGATION_REQUEST",
                message: format!("invalid `{field}`: {reason}"),
            },
            EngineError::AuthorizationDenied(sec) => sec.into(),
            EngineError::NetworkPolicyBlocked { reason } => Self::BadRequest {
                code: "NETWORK_POLICY_BLOCKED",
                message: format!("target blocked by outbound security policy: {reason}"),
            },
            EngineError::NotFound { entity } => Self::NotFound { resource: entity },
            EngineError::UnsupportedCapability { .. } => Self::UnsupportedOperation {
                message:
                    "requested Deep Search capability is not supported by active backend connectors",
            },
            EngineError::StorageFailed(st) => st.into(),
            EngineError::DomainViolation(c) => c.into(),
            EngineError::IntelFailed(ie) => ie.into(),
            EngineError::Cancelled
            | EngineError::EvidenceFailed(_)
            | EngineError::ConnectorFailed(_) => Self::InternalError,
        }
    }
}

impl From<anviksha_intel::IntelError> for ApiError {
    fn from(err: anviksha_intel::IntelError) -> Self {
        match err {
            anviksha_intel::IntelError::InvalidInput {
                entity,
                field,
                reason,
            } => Self::BadRequest {
                code: "INVALID_INTEL_INPUT",
                message: format!("invalid {entity}.{field}: {reason}"),
            },
            anviksha_intel::IntelError::MissingEvidence { entity, reason } => Self::BadRequest {
                code: "MISSING_SUPPORTING_EVIDENCE",
                message: format!("missing evidence on {entity}: {reason}"),
            },
            anviksha_intel::IntelError::DuplicateEntity { .. }
            | anviksha_intel::IntelError::DuplicateRelationship { .. } => Self::Conflict {
                code: "DUPLICATE_INTEL_RECORD",
                message: "duplicate intelligence identifier within case graph",
            },
            anviksha_intel::IntelError::EntityNotFound { .. } => Self::NotFound {
                resource: "IntelEntity",
            },
            anviksha_intel::IntelError::RelationshipNotFound { .. } => Self::NotFound {
                resource: "IntelRelationship",
            },
            anviksha_intel::IntelError::CrossCaseBoundaryViolation { .. } => Self::Forbidden {
                message: "intelligence request violates case isolation boundary",
            },
            anviksha_intel::IntelError::ReviewStateConflict { .. } => Self::Conflict {
                code: "REVIEW_STATE_CONFLICT",
                message: "relationship review state transition conflict",
            },
            anviksha_intel::IntelError::AuthorizationDenied(sec) => sec.into(),
            anviksha_intel::IntelError::DomainViolation(c) => c.into(),
        }
    }
}

impl From<ReportError> for ApiError {
    fn from(err: ReportError) -> Self {
        match err {
            ReportError::InvalidInput {
                entity,
                field,
                reason,
            } => Self::BadRequest {
                code: "INVALID_REPORT_REQUEST",
                message: format!("invalid {entity}.{field}: {reason}"),
            },
            ReportError::AuthorizationDenied(sec) => sec.into(),
            ReportError::CrossCaseBoundaryViolation { .. } => Self::Forbidden {
                message: "report request violates case isolation boundary",
            },
            ReportError::DomainViolation(c) => c.into(),
            ReportError::IntegrityVerificationFailed { .. }
            | ReportError::SerializationFailed { .. } => Self::InternalError,
        }
    }
}
