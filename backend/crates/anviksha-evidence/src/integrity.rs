//! Streaming SHA-256 computation and explicit integrity verification results.

use std::fmt::Write as _;
use std::io::Read;

use anviksha_core::Sha256Digest;
use sha2::{Digest, Sha256};

use crate::error::{EvidenceError, EvidenceResult};

const STREAM_BUFFER_SIZE: usize = 64 * 1024;

/// Controls whether zero-byte evidence payloads are accepted during ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyPayloadPolicy {
    Reject,
    Allow,
}

/// Outcome of an explicit SHA-256 integrity verification check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    /// Stored bytes exist, streamed cleanly, and matched the recorded SHA-256 digest.
    Verified { sha256: Sha256Digest, byte_len: u64 },
    /// Stored bytes exist, but their computed digest differed from the expected digest.
    Mismatch {
        expected: Sha256Digest,
        actual: Sha256Digest,
        actual_byte_len: u64,
    },
    /// Verification could not be performed (for example no payload recorded or file missing).
    Unavailable { reason: String },
}

impl VerificationStatus {
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }
}

/// Streams bytes from `reader` through SHA-256 without loading the full payload into memory.
pub fn compute_sha256_streaming<R: Read>(
    mut reader: R,
    max_bytes: Option<u64>,
    empty_policy: EmptyPayloadPolicy,
) -> EvidenceResult<(Sha256Digest, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; STREAM_BUFFER_SIZE];
    let mut total_bytes: u64 = 0;

    loop {
        let read_len = reader
            .read(&mut buf)
            .map_err(|_| EvidenceError::IoFailure {
                operation: "sha256_stream_read",
                reason: "failed reading input stream during hash computation",
            })?;
        if read_len == 0 {
            break;
        }

        let chunk_u64 = u64::try_from(read_len).map_err(|_| EvidenceError::InvalidInput {
            field: "payload",
            reason: "chunk length exceeded u64 range",
        })?;
        total_bytes =
            total_bytes
                .checked_add(chunk_u64)
                .ok_or(EvidenceError::OversizedPayload {
                    max_bytes: max_bytes.unwrap_or(u64::MAX),
                    observed_bytes: u64::MAX,
                })?;

        if let Some(limit) = max_bytes {
            if total_bytes > limit {
                return Err(EvidenceError::OversizedPayload {
                    max_bytes: limit,
                    observed_bytes: total_bytes,
                });
            }
        }

        hasher.update(&buf[..read_len]);
    }

    if total_bytes == 0 && empty_policy == EmptyPayloadPolicy::Reject {
        return Err(EvidenceError::InvalidInput {
            field: "payload",
            reason: "empty evidence payload is rejected under current policy",
        });
    }

    let raw_digest = hasher.finalize();
    let mut hex_str = String::with_capacity(64);
    for byte in raw_digest {
        let _ = write!(hex_str, "{byte:02x}");
    }

    let digest = Sha256Digest::parse(&hex_str).map_err(|_| EvidenceError::IoFailure {
        operation: "sha256_finalize",
        reason: "computed digest failed canonical hex validation",
    })?;

    Ok((digest, total_bytes))
}

/// Streams a reader and copies bytes to `writer` while computing SHA-256 in a single pass.
pub fn copy_and_hash_streaming<R: Read, W: std::io::Write>(
    mut reader: R,
    mut writer: W,
    max_bytes: Option<u64>,
    empty_policy: EmptyPayloadPolicy,
) -> EvidenceResult<(Sha256Digest, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; STREAM_BUFFER_SIZE];
    let mut total_bytes: u64 = 0;

    loop {
        let read_len = reader
            .read(&mut buf)
            .map_err(|_| EvidenceError::IoFailure {
                operation: "stream_read",
                reason: "failed reading evidence input stream",
            })?;
        if read_len == 0 {
            break;
        }

        let chunk_u64 = u64::try_from(read_len).map_err(|_| EvidenceError::InvalidInput {
            field: "payload",
            reason: "chunk length exceeded u64 range",
        })?;
        total_bytes =
            total_bytes
                .checked_add(chunk_u64)
                .ok_or(EvidenceError::OversizedPayload {
                    max_bytes: max_bytes.unwrap_or(u64::MAX),
                    observed_bytes: u64::MAX,
                })?;

        if let Some(limit) = max_bytes {
            if total_bytes > limit {
                return Err(EvidenceError::OversizedPayload {
                    max_bytes: limit,
                    observed_bytes: total_bytes,
                });
            }
        }

        hasher.update(&buf[..read_len]);
        writer
            .write_all(&buf[..read_len])
            .map_err(|_| EvidenceError::IoFailure {
                operation: "stream_write",
                reason: "failed writing evidence bytes to staging file",
            })?;
    }

    if total_bytes == 0 && empty_policy == EmptyPayloadPolicy::Reject {
        return Err(EvidenceError::InvalidInput {
            field: "payload",
            reason: "empty evidence payload is rejected under current policy",
        });
    }

    let raw_digest = hasher.finalize();
    let mut hex_str = String::with_capacity(64);
    for byte in raw_digest {
        let _ = write!(hex_str, "{byte:02x}");
    }

    let digest = Sha256Digest::parse(&hex_str).map_err(|_| EvidenceError::IoFailure {
        operation: "sha256_finalize",
        reason: "computed digest failed canonical hex validation",
    })?;

    Ok((digest, total_bytes))
}
