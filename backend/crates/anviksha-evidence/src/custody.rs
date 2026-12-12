//! Append-oriented Chain-of-Custody event models and in-memory ledger.
//!
//! Note: This records chronological, append-oriented custody events without
//! claiming cryptographic tamper-proof protection or database hash-chaining yet.

use std::collections::BTreeMap;
use std::fmt;

use anviksha_core::{EvidenceId, InvestigatorId, Timestamp};
use anviksha_security::RequestOrigin;

use crate::error::{EvidenceError, EvidenceResult};

const MAX_CUSTODY_ID_LEN: usize = 128;
const MAX_REASON_LEN: usize = 256;
const MAX_META_KEY_LEN: usize = 64;
const MAX_META_VAL_LEN: usize = 256;

const FORBIDDEN_CUSTODY_KEYS: &[&str] = &[
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "raw_evidence",
    "raw_payload",
    "payload_bytes",
    "authorization",
    "cookie",
    "credential",
];

/// Validated identifier for a Chain-of-Custody event.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyEventId(String);

impl CustodyEventId {
    pub fn new(raw: impl AsRef<str>) -> EvidenceResult<Self> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() || trimmed.len() > MAX_CUSTODY_ID_LEN {
            return Err(EvidenceError::InvalidInput {
                field: "custody_event_id",
                reason: "custody event id must be 1..=128 characters",
            });
        }
        if trimmed.contains("..")
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(EvidenceError::InvalidInput {
                field: "custody_event_id",
                reason: "custody event id contains invalid characters",
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CustodyEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle and inspection actions tracked in the Chain of Custody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustodyAction {
    EvidenceCreated,
    EvidenceVerified,
    EvidenceAccessed,
    EvidenceExported,
    EvidenceIntegrityFailed,
}

impl CustodyAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EvidenceCreated => "EVIDENCE_CREATED",
            Self::EvidenceVerified => "EVIDENCE_VERIFIED",
            Self::EvidenceAccessed => "EVIDENCE_ACCESSED",
            Self::EvidenceExported => "EVIDENCE_EXPORTED",
            Self::EvidenceIntegrityFailed => "EVIDENCE_INTEGRITY_FAILED",
        }
    }
}

/// Safe, bounded metadata attached to a custody event (rejects secrets and raw payloads).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustodyMetadata {
    entries: BTreeMap<String, String>,
}

impl CustodyMetadata {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> EvidenceResult<()> {
        let k = key.as_ref().trim();
        let v = value.as_ref().trim();

        if k.is_empty() || k.len() > MAX_META_KEY_LEN {
            return Err(EvidenceError::CustodyViolation {
                reason: "custody metadata key must be 1..=64 characters",
            });
        }
        if !k
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(EvidenceError::CustodyViolation {
                reason: "custody metadata key contains invalid characters",
            });
        }
        let lower_k = k.to_ascii_lowercase();
        if FORBIDDEN_CUSTODY_KEYS
            .iter()
            .any(|term| lower_k.contains(term))
        {
            return Err(EvidenceError::CustodyViolation {
                reason: "secret or raw-evidence keys are forbidden in custody metadata",
            });
        }
        if v.is_empty() || v.len() > MAX_META_VAL_LEN || v.chars().any(char::is_control) {
            return Err(EvidenceError::CustodyViolation {
                reason: "custody metadata value must be 1..=256 printable characters",
            });
        }
        self.entries.insert(k.to_owned(), v.to_owned());
        Ok(())
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }
}

/// Specification for constructing an immutable [`CustodyEvent`].
#[derive(Debug, Clone)]
pub struct CustodyEventSpec {
    pub event_id: CustodyEventId,
    pub evidence_id: EvidenceId,
    pub actor_id: InvestigatorId,
    pub action: CustodyAction,
    pub timestamp: Timestamp,
    pub reason: String,
    pub origin: RequestOrigin,
    pub metadata: CustodyMetadata,
    pub previous_event_id: Option<CustodyEventId>,
}

/// Immutable Chain-of-Custody event record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyEvent {
    event_id: CustodyEventId,
    evidence_id: EvidenceId,
    actor_id: InvestigatorId,
    action: CustodyAction,
    timestamp: Timestamp,
    reason: String,
    origin: RequestOrigin,
    metadata: CustodyMetadata,
    previous_event_id: Option<CustodyEventId>,
}

impl CustodyEvent {
    pub fn try_new(spec: CustodyEventSpec) -> EvidenceResult<Self> {
        let trimmed_reason = spec.reason.trim();
        if trimmed_reason.is_empty()
            || trimmed_reason.len() > MAX_REASON_LEN
            || trimmed_reason.chars().any(char::is_control)
        {
            return Err(EvidenceError::CustodyViolation {
                reason: "custody event reason must be 1..=256 printable characters",
            });
        }
        if let Some(ref prev) = spec.previous_event_id {
            if prev == &spec.event_id {
                return Err(EvidenceError::CustodyViolation {
                    reason: "custody event cannot reference itself as previous_event_id",
                });
            }
        }
        Ok(Self {
            event_id: spec.event_id,
            evidence_id: spec.evidence_id,
            actor_id: spec.actor_id,
            action: spec.action,
            timestamp: spec.timestamp,
            reason: trimmed_reason.to_owned(),
            origin: spec.origin,
            metadata: spec.metadata,
            previous_event_id: spec.previous_event_id,
        })
    }

    pub fn event_id(&self) -> &CustodyEventId {
        &self.event_id
    }

    pub fn evidence_id(&self) -> &EvidenceId {
        &self.evidence_id
    }

    pub fn actor_id(&self) -> &InvestigatorId {
        &self.actor_id
    }

    pub const fn action(&self) -> CustodyAction {
        self.action
    }

    pub const fn timestamp(&self) -> Timestamp {
        self.timestamp
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub const fn origin(&self) -> RequestOrigin {
        self.origin
    }

    pub fn metadata(&self) -> &CustodyMetadata {
        &self.metadata
    }

    pub fn previous_event_id(&self) -> Option<&CustodyEventId> {
        self.previous_event_id.as_ref()
    }
}

/// Strictly append-oriented in-memory Chain-of-Custody ledger.
///
/// Exposes no `update` or `delete` operations.
#[derive(Debug, Clone, Default)]
pub struct CustodyLedger {
    events: Vec<CustodyEvent>,
}

impl CustodyLedger {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Appends a custody event, enforcing unique IDs and chronological/previous-event linkage.
    pub fn append(&mut self, event: CustodyEvent) -> EvidenceResult<()> {
        if self
            .events
            .iter()
            .any(|existing| existing.event_id() == event.event_id())
        {
            return Err(EvidenceError::AlreadyExists {
                entity: "CustodyEvent",
            });
        }

        if let Some(last_for_evidence) = self
            .events
            .iter()
            .rfind(|e| e.evidence_id() == event.evidence_id())
        {
            if event.timestamp() < last_for_evidence.timestamp() {
                return Err(EvidenceError::CustodyViolation {
                    reason: "custody event timestamp precedes previous event for evidence",
                });
            }
            if let Some(prev_id) = event.previous_event_id() {
                if prev_id != last_for_evidence.event_id() {
                    return Err(EvidenceError::CustodyViolation {
                        reason: "previous_event_id does not match latest custody event",
                    });
                }
            }
        } else if event.previous_event_id().is_some() {
            return Err(EvidenceError::CustodyViolation {
                reason: "initial custody event for evidence cannot specify previous_event_id",
            });
        }

        self.events.push(event);
        Ok(())
    }

    pub fn events(&self) -> &[CustodyEvent] {
        &self.events
    }

    pub fn events_for_evidence(&self, evidence_id: &EvidenceId) -> Vec<&CustodyEvent> {
        self.events
            .iter()
            .filter(|e| e.evidence_id() == evidence_id)
            .collect()
    }

    pub fn latest_event_id_for(&self, evidence_id: &EvidenceId) -> Option<&CustodyEventId> {
        self.events
            .iter()
            .rfind(|e| e.evidence_id() == evidence_id)
            .map(CustodyEvent::event_id)
    }
}
