//! Typed, case-scoped intelligence entities with PII-redacting `Debug` formatting.

use std::fmt;
use std::net::IpAddr;

use anviksha_core::{
    CaseId, ConfidenceAssessment, DataOrigin, EvidenceClassification, EvidenceReference, Timestamp,
};

use crate::error::{IntelError, IntelResult};

const MAX_ID_LEN: usize = 128;

pub(crate) fn validate_intel_id(raw: &str, kind: &'static str) -> IntelResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IntelError::InvalidInput {
            entity: kind,
            field: "id",
            reason: "identifier cannot be empty or whitespace",
        });
    }
    if trimmed.len() > MAX_ID_LEN {
        return Err(IntelError::InvalidInput {
            entity: kind,
            field: "id",
            reason: "identifier exceeds maximum length of 128 bytes",
        });
    }
    if trimmed.contains("..") {
        return Err(IntelError::InvalidInput {
            entity: kind,
            field: "id",
            reason: "identifier must not contain path traversal sequences",
        });
    }
    let valid = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !valid {
        return Err(IntelError::InvalidInput {
            entity: kind,
            field: "id",
            reason: "identifier may contain only ASCII letters, digits, '-', '_', '.', or ':'",
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_non_empty<'a>(
    raw: &'a str,
    entity: &'static str,
    field: &'static str,
) -> IntelResult<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IntelError::InvalidInput {
            entity,
            field,
            reason: "field cannot be empty",
        });
    }
    Ok(trimmed)
}

/// Strongly typed unique identifier for an intelligence graph entity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId(String);

impl EntityId {
    pub fn new(raw: impl AsRef<str>) -> IntelResult<Self> {
        validate_intel_id(raw.as_ref(), "EntityId").map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical categories of entities supported in the ANVIKSHA intelligence graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntityType {
    PersonReference,
    Username,
    Email,
    PhoneNumber,
    SocialProfile,
    Domain,
    IpAddress,
    Organization,
    ContentReference,
    EvidenceReference,
}

impl EntityType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PersonReference => "PERSON_REFERENCE",
            Self::Username => "USERNAME",
            Self::Email => "EMAIL",
            Self::PhoneNumber => "PHONE_NUMBER",
            Self::SocialProfile => "SOCIAL_PROFILE",
            Self::Domain => "DOMAIN",
            Self::IpAddress => "IP_ADDRESS",
            Self::Organization => "ORGANIZATION",
            Self::ContentReference => "CONTENT_REFERENCE",
            Self::EvidenceReference => "EVIDENCE_REFERENCE",
        }
    }
}

impl fmt::Display for EntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed, validated entity payload whose `Debug` implementation redacts sensitive identifiers.
#[derive(Clone, PartialEq, Eq)]
pub enum EntityValue {
    /// Pseudonymous case-scoped label (e.g. `Subject-01`), never an unverified legal identity.
    PersonReference {
        alias: String,
    },
    Username {
        handle: String,
    },
    Email {
        address: String,
    },
    PhoneNumber {
        number: String,
    },
    SocialProfile {
        platform: String,
        username: String,
        display_name: Option<String>,
        profile_url: String,
        verified_emails: Vec<String>,
        avatar_sha256: Option<String>,
        linked_domains: Vec<String>,
    },
    Domain {
        fqdn: String,
    },
    IpAddress {
        ip: IpAddr,
    },
    Organization {
        name: String,
    },
    ContentReference {
        platform: String,
        content_url: String,
    },
    EvidenceReference {
        reference: EvidenceReference,
    },
}

impl EntityValue {
    pub fn person_reference(alias: impl AsRef<str>) -> IntelResult<Self> {
        let a = validate_non_empty(alias.as_ref(), "EntityValue::PersonReference", "alias")?;
        Ok(Self::PersonReference {
            alias: a.to_owned(),
        })
    }

    pub fn username(handle: impl AsRef<str>) -> IntelResult<Self> {
        let h = validate_non_empty(handle.as_ref(), "EntityValue::Username", "handle")?;
        Ok(Self::Username {
            handle: h.trim_start_matches('@').to_owned(),
        })
    }

    pub fn email(address: impl AsRef<str>) -> IntelResult<Self> {
        let trimmed = validate_non_empty(address.as_ref(), "EntityValue::Email", "address")?;
        let Some((local, domain)) = trimmed.split_once('@') else {
            return Err(IntelError::InvalidInput {
                entity: "EntityValue::Email",
                field: "address",
                reason: "email address must contain '@'",
            });
        };
        if local.is_empty() || domain.is_empty() || !domain.contains('.') {
            return Err(IntelError::InvalidInput {
                entity: "EntityValue::Email",
                field: "address",
                reason: "email address has invalid local-part or domain",
            });
        }
        Ok(Self::Email {
            address: trimmed.to_ascii_lowercase(),
        })
    }

    pub fn phone_number(number: impl AsRef<str>) -> IntelResult<Self> {
        let trimmed = validate_non_empty(number.as_ref(), "EntityValue::PhoneNumber", "number")?;
        let digit_count = trimmed.bytes().filter(|b| b.is_ascii_digit()).count();
        if digit_count < 7 || digit_count > 15 {
            return Err(IntelError::InvalidInput {
                entity: "EntityValue::PhoneNumber",
                field: "number",
                reason: "phone number must contain between 7 and 15 digits",
            });
        }
        Ok(Self::PhoneNumber {
            number: trimmed.to_owned(),
        })
    }

    pub fn social_profile(
        platform: impl AsRef<str>,
        username: impl AsRef<str>,
        display_name: Option<String>,
        profile_url: impl AsRef<str>,
        verified_emails: Vec<String>,
        avatar_sha256: Option<String>,
        linked_domains: Vec<String>,
    ) -> IntelResult<Self> {
        let plat = validate_non_empty(platform.as_ref(), "EntityValue::SocialProfile", "platform")?;
        let user = validate_non_empty(username.as_ref(), "EntityValue::SocialProfile", "username")?;
        let url = validate_non_empty(
            profile_url.as_ref(),
            "EntityValue::SocialProfile",
            "profile_url",
        )?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(IntelError::InvalidInput {
                entity: "EntityValue::SocialProfile",
                field: "profile_url",
                reason: "profile URL must start with http:// or https://",
            });
        }
        let clean_display = display_name
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty());
        let clean_emails = verified_emails
            .into_iter()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| e.contains('@'))
            .collect();
        let clean_domains = linked_domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let clean_avatar = avatar_sha256
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());

        Ok(Self::SocialProfile {
            platform: plat.to_owned(),
            username: user.trim_start_matches('@').to_owned(),
            display_name: clean_display,
            profile_url: url.to_owned(),
            verified_emails: clean_emails,
            avatar_sha256: clean_avatar,
            linked_domains: clean_domains,
        })
    }

    pub fn domain(fqdn: impl AsRef<str>) -> IntelResult<Self> {
        let trimmed = validate_non_empty(fqdn.as_ref(), "EntityValue::Domain", "fqdn")?;
        let normalized = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if !normalized.contains('.')
            || normalized.contains('/')
            || normalized.chars().any(char::is_whitespace)
        {
            return Err(IntelError::InvalidInput {
                entity: "EntityValue::Domain",
                field: "fqdn",
                reason: "domain must be a valid DNS hostname without scheme or path",
            });
        }
        Ok(Self::Domain { fqdn: normalized })
    }

    pub fn ip_address(ip: IpAddr) -> Self {
        Self::IpAddress { ip }
    }

    pub fn organization(name: impl AsRef<str>) -> IntelResult<Self> {
        let n = validate_non_empty(name.as_ref(), "EntityValue::Organization", "name")?;
        Ok(Self::Organization { name: n.to_owned() })
    }

    pub fn content_reference(
        platform: impl AsRef<str>,
        content_url: impl AsRef<str>,
    ) -> IntelResult<Self> {
        let plat = validate_non_empty(
            platform.as_ref(),
            "EntityValue::ContentReference",
            "platform",
        )?;
        let url = validate_non_empty(
            content_url.as_ref(),
            "EntityValue::ContentReference",
            "content_url",
        )?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(IntelError::InvalidInput {
                entity: "EntityValue::ContentReference",
                field: "content_url",
                reason: "content URL must start with http:// or https://",
            });
        }
        Ok(Self::ContentReference {
            platform: plat.to_owned(),
            content_url: url.to_owned(),
        })
    }

    pub fn evidence_reference(reference: EvidenceReference) -> Self {
        Self::EvidenceReference { reference }
    }

    pub const fn entity_type(&self) -> EntityType {
        match self {
            Self::PersonReference { .. } => EntityType::PersonReference,
            Self::Username { .. } => EntityType::Username,
            Self::Email { .. } => EntityType::Email,
            Self::PhoneNumber { .. } => EntityType::PhoneNumber,
            Self::SocialProfile { .. } => EntityType::SocialProfile,
            Self::Domain { .. } => EntityType::Domain,
            Self::IpAddress { .. } => EntityType::IpAddress,
            Self::Organization { .. } => EntityType::Organization,
            Self::ContentReference { .. } => EntityType::ContentReference,
            Self::EvidenceReference { .. } => EntityType::EvidenceReference,
        }
    }

    /// Safe non-sensitive label suitable for graph exports and logs.
    pub fn redacted_descriptor(&self) -> String {
        match self {
            Self::PersonReference { .. } => "PersonReference(<redacted-alias>)".to_owned(),
            Self::Username { .. } => "Username(<redacted>)".to_owned(),
            Self::Email { .. } => "Email(<redacted>)".to_owned(),
            Self::PhoneNumber { .. } => "PhoneNumber(<redacted>)".to_owned(),
            Self::SocialProfile { platform, .. } => {
                format!("SocialProfile(platform={platform}, <redacted>)")
            }
            Self::Domain { .. } => "Domain(<redacted>)".to_owned(),
            Self::IpAddress { .. } => "IpAddress(<redacted>)".to_owned(),
            Self::Organization { .. } => "Organization(<redacted>)".to_owned(),
            Self::ContentReference { platform, .. } => {
                format!("ContentReference(platform={platform}, <redacted>)")
            }
            Self::EvidenceReference { reference } => {
                format!("EvidenceReference({})", reference.evidence_id())
            }
        }
    }
}

impl fmt::Debug for EntityValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_descriptor())
    }
}

/// Construction specification for an evidence-backed [`IntelEntity`].
#[derive(Debug, Clone)]
pub struct EntitySpec {
    pub id: EntityId,
    pub case_id: CaseId,
    pub value: EntityValue,
    pub first_observed: Option<Timestamp>,
    pub last_observed: Option<Timestamp>,
    pub evidence_refs: Vec<EvidenceReference>,
    pub data_origin: DataOrigin,
    pub confidence: ConfidenceAssessment,
}

/// Validated, case-scoped intelligence entity traceable to supporting evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntelEntity {
    id: EntityId,
    case_id: CaseId,
    value: EntityValue,
    first_observed: Option<Timestamp>,
    last_observed: Option<Timestamp>,
    evidence_refs: Vec<EvidenceReference>,
    data_origin: DataOrigin,
    confidence: ConfidenceAssessment,
}

impl IntelEntity {
    pub fn try_new(spec: EntitySpec) -> IntelResult<Self> {
        if spec.evidence_refs.is_empty() {
            return Err(IntelError::MissingEvidence {
                entity: "IntelEntity",
                reason: "every intelligence entity must reference at least one evidence record",
            });
        }
        if let (Some(first), Some(last)) = (spec.first_observed, spec.last_observed) {
            if last < first {
                return Err(IntelError::InvalidInput {
                    entity: "IntelEntity",
                    field: "last_observed",
                    reason: "last_observed timestamp cannot precede first_observed",
                });
            }
        }

        Ok(Self {
            id: spec.id,
            case_id: spec.case_id,
            value: spec.value,
            first_observed: spec.first_observed,
            last_observed: spec.last_observed,
            evidence_refs: spec.evidence_refs,
            data_origin: spec.data_origin,
            confidence: spec.confidence,
        })
    }

    pub fn id(&self) -> &EntityId {
        &self.id
    }

    pub const fn entity_type(&self) -> EntityType {
        self.value.entity_type()
    }

    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    pub fn value(&self) -> &EntityValue {
        &self.value
    }

    pub fn first_observed(&self) -> Option<Timestamp> {
        self.first_observed
    }

    pub fn last_observed(&self) -> Option<Timestamp> {
        self.last_observed
    }

    pub fn evidence_refs(&self) -> &[EvidenceReference] {
        &self.evidence_refs
    }

    pub const fn data_origin(&self) -> DataOrigin {
        self.data_origin
    }

    pub const fn classification(&self) -> EvidenceClassification {
        self.data_origin.classification()
    }

    pub fn confidence(&self) -> &ConfidenceAssessment {
        &self.confidence
    }
}
