//! Deterministic encoding/decoding between core/security domain types and SQL columns.

use std::collections::BTreeMap;

use anviksha_core::{
    AttributeValue, CaseStatus, ConfidenceLevel, DataOrigin, FindingAttribute, FindingPayload,
    FindingStatus, FindingType, InvestigationMode, InvestigationStatus, InvestigatorRole,
    SeverityLevel, SourceLocator, SourceTimestamp, Timestamp, TimestampUnavailableReason,
    TimezoneInfo,
};
use anviksha_security::{
    AuditAction, AuditDecision, AuditMetadata, AuditResourceType, RequestOrigin,
};
use serde_json::{json, Value};

use crate::error::{StorageError, StorageResult};

pub(crate) fn parse_timestamp(
    raw: &str,
    entity: &'static str,
    field: &'static str,
) -> StorageResult<Timestamp> {
    Timestamp::parse_utc_rfc3339(raw).map_err(|_| StorageError::MappingFailure {
        entity,
        field,
        reason: "invalid UTC RFC 3339 timestamp",
    })
}

pub(crate) fn parse_role(raw: &str) -> StorageResult<InvestigatorRole> {
    match raw {
        "ADMIN" => Ok(InvestigatorRole::Admin),
        "LEAD_INVESTIGATOR" => Ok(InvestigatorRole::LeadInvestigator),
        "ANALYST" => Ok(InvestigatorRole::Analyst),
        "AUDITOR" => Ok(InvestigatorRole::Auditor),
        _ => Err(StorageError::MappingFailure {
            entity: "InvestigatorIdentity",
            field: "role",
            reason: "unrecognized investigator role",
        }),
    }
}

pub(crate) fn parse_case_status(raw: &str) -> StorageResult<CaseStatus> {
    match raw {
        "OPEN" => Ok(CaseStatus::Open),
        "ACTIVE" => Ok(CaseStatus::Active),
        "PAUSED" => Ok(CaseStatus::Paused),
        "CLOSED" => Ok(CaseStatus::Closed),
        "ARCHIVED" => Ok(CaseStatus::Archived),
        _ => Err(StorageError::MappingFailure {
            entity: "CaseIdentity",
            field: "status",
            reason: "unrecognized case status",
        }),
    }
}

pub(crate) fn parse_investigation_mode(raw: &str) -> StorageResult<InvestigationMode> {
    match raw {
        "NORMAL_SEARCH" => Ok(InvestigationMode::NormalSearch),
        "DEEP_SEARCH" => Ok(InvestigationMode::DeepSearch),
        "ADVANCED_DEEP_SEARCH" => Ok(InvestigationMode::AdvancedDeepSearch),
        _ => Err(StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "mode",
            reason: "unrecognized investigation mode",
        }),
    }
}

pub(crate) fn parse_investigation_status(raw: &str) -> StorageResult<InvestigationStatus> {
    match raw {
        "PENDING" => Ok(InvestigationStatus::Pending),
        "RUNNING" => Ok(InvestigationStatus::Running),
        "COMPLETED" => Ok(InvestigationStatus::Completed),
        "COMPLETED_WITH_RESTRICTIONS" => Ok(InvestigationStatus::CompletedWithRestrictions),
        "FAILED" => Ok(InvestigationStatus::Failed),
        "CANCELLED" => Ok(InvestigationStatus::Cancelled),
        _ => Err(StorageError::MappingFailure {
            entity: "InvestigationIdentity",
            field: "status",
            reason: "unrecognized investigation status",
        }),
    }
}

pub(crate) const fn data_origin_str(origin: DataOrigin) -> &'static str {
    match origin {
        DataOrigin::PublicWeb => "PUBLIC_WEB",
        DataOrigin::PublicRegistry => "PUBLIC_REGISTRY",
        DataOrigin::AuthorizedApi => "AUTHORIZED_API",
        DataOrigin::AccountOwnerExport => "ACCOUNT_OWNER_EXPORT",
        DataOrigin::LegalSubmission => "LEGAL_SUBMISSION",
    }
}

pub(crate) fn parse_data_origin(raw: &str) -> StorageResult<DataOrigin> {
    match raw {
        "PUBLIC_WEB" => Ok(DataOrigin::PublicWeb),
        "PUBLIC_REGISTRY" => Ok(DataOrigin::PublicRegistry),
        "AUTHORIZED_API" => Ok(DataOrigin::AuthorizedApi),
        "ACCOUNT_OWNER_EXPORT" => Ok(DataOrigin::AccountOwnerExport),
        "LEGAL_SUBMISSION" => Ok(DataOrigin::LegalSubmission),
        _ => Err(StorageError::MappingFailure {
            entity: "Finding",
            field: "data_origin",
            reason: "unrecognized data origin",
        }),
    }
}

pub(crate) fn finding_type_str(ft: &FindingType) -> String {
    match ft {
        FindingType::Profile => "PROFILE".to_owned(),
        FindingType::UsernameMatch => "USERNAME_MATCH".to_owned(),
        FindingType::EmailIntelligence => "EMAIL_INTELLIGENCE".to_owned(),
        FindingType::PhoneIntelligence => "PHONE_INTELLIGENCE".to_owned(),
        FindingType::Post => "POST".to_owned(),
        FindingType::Comment => "COMMENT".to_owned(),
        FindingType::ReactionSummary => "REACTION_SUMMARY".to_owned(),
        FindingType::MediaAsset => "MEDIA_ASSET".to_owned(),
        FindingType::DomainRecord => "DOMAIN_RECORD".to_owned(),
        FindingType::InfrastructureService => "INFRASTRUCTURE_SERVICE".to_owned(),
        FindingType::VulnerabilityMatch => "VULNERABILITY_MATCH".to_owned(),
        FindingType::IdentityCorrelation => "IDENTITY_CORRELATION".to_owned(),
        FindingType::HistoricalSnapshot => "HISTORICAL_SNAPSHOT".to_owned(),
        FindingType::Custom(label) => format!("CUSTOM:{label}"),
    }
}

pub(crate) fn parse_finding_type(raw: &str) -> StorageResult<FindingType> {
    match raw {
        "PROFILE" => Ok(FindingType::Profile),
        "USERNAME_MATCH" => Ok(FindingType::UsernameMatch),
        "EMAIL_INTELLIGENCE" => Ok(FindingType::EmailIntelligence),
        "PHONE_INTELLIGENCE" => Ok(FindingType::PhoneIntelligence),
        "POST" => Ok(FindingType::Post),
        "COMMENT" => Ok(FindingType::Comment),
        "REACTION_SUMMARY" => Ok(FindingType::ReactionSummary),
        "MEDIA_ASSET" => Ok(FindingType::MediaAsset),
        "DOMAIN_RECORD" => Ok(FindingType::DomainRecord),
        "INFRASTRUCTURE_SERVICE" => Ok(FindingType::InfrastructureService),
        "VULNERABILITY_MATCH" => Ok(FindingType::VulnerabilityMatch),
        "IDENTITY_CORRELATION" => Ok(FindingType::IdentityCorrelation),
        "HISTORICAL_SNAPSHOT" => Ok(FindingType::HistoricalSnapshot),
        other => other
            .strip_prefix("CUSTOM:")
            .ok_or(StorageError::MappingFailure {
                entity: "Finding",
                field: "finding_type",
                reason: "unrecognized finding type",
            })
            .and_then(|label| {
                FindingType::custom(label).map_err(|_| StorageError::MappingFailure {
                    entity: "Finding",
                    field: "finding_type",
                    reason: "invalid custom finding type",
                })
            }),
    }
}

pub(crate) const fn locator_kind_str(loc: &SourceLocator) -> &'static str {
    match loc {
        SourceLocator::Url(_) => "URL",
        SourceLocator::Identifier(_) => "IDENTIFIER",
        SourceLocator::ArchiveEntry(_) => "ARCHIVE_ENTRY",
    }
}

pub(crate) fn parse_locator(kind: &str, value: &str) -> StorageResult<SourceLocator> {
    let res = match kind {
        "URL" => SourceLocator::url(value),
        "IDENTIFIER" => SourceLocator::identifier(value),
        "ARCHIVE_ENTRY" => SourceLocator::archive_entry(value),
        _ => {
            return Err(StorageError::MappingFailure {
                entity: "Finding",
                field: "source_locator_kind",
                reason: "unrecognized locator kind",
            })
        }
    };
    res.map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "source_locator",
        reason: "invalid persisted source locator",
    })
}

pub(crate) fn parse_finding_status(raw: &str) -> StorageResult<FindingStatus> {
    match raw {
        "VERIFIED" => Ok(FindingStatus::Verified),
        "OBSERVED" => Ok(FindingStatus::Observed),
        "NOT_FOUND" => Ok(FindingStatus::NotFound),
        "RESTRICTED" => Ok(FindingStatus::Restricted),
        "UNAVAILABLE" => Ok(FindingStatus::Unavailable),
        _ => Err(StorageError::MappingFailure {
            entity: "Finding",
            field: "status",
            reason: "unrecognized finding status",
        }),
    }
}

pub(crate) fn parse_confidence_level(raw: &str) -> StorageResult<ConfidenceLevel> {
    match raw {
        "UNKNOWN" => Ok(ConfidenceLevel::Unknown),
        "LOW" => Ok(ConfidenceLevel::Low),
        "MEDIUM" => Ok(ConfidenceLevel::Medium),
        "HIGH" => Ok(ConfidenceLevel::High),
        _ => Err(StorageError::MappingFailure {
            entity: "Finding",
            field: "confidence_level",
            reason: "unrecognized confidence level",
        }),
    }
}

pub(crate) fn parse_severity_level(raw: &str) -> StorageResult<SeverityLevel> {
    match raw {
        "UNKNOWN" => Ok(SeverityLevel::Unknown),
        "INFORMATIONAL" => Ok(SeverityLevel::Informational),
        "LOW" => Ok(SeverityLevel::Low),
        "MEDIUM" => Ok(SeverityLevel::Medium),
        "HIGH" => Ok(SeverityLevel::High),
        "CRITICAL" => Ok(SeverityLevel::Critical),
        _ => Err(StorageError::MappingFailure {
            entity: "Finding",
            field: "severity_level",
            reason: "unrecognized severity level",
        }),
    }
}

pub(crate) struct EncodedSourceTimestamp {
    pub state: &'static str,
    pub timestamp_rfc3339: Option<String>,
    pub timezone_kind: Option<&'static str>,
    pub timezone_value: Option<String>,
    pub raw_original: Option<String>,
    pub unavailable_reason: Option<&'static str>,
}

pub(crate) fn encode_source_timestamp(ts: &SourceTimestamp) -> EncodedSourceTimestamp {
    match ts {
        SourceTimestamp::Available {
            timestamp,
            timezone,
            raw_original,
        } => {
            let (tz_kind, tz_val) = match timezone {
                TimezoneInfo::Utc => ("UTC", None),
                TimezoneInfo::FixedOffsetMinutes(m) => ("FIXED_OFFSET", Some(m.to_string())),
                TimezoneInfo::Named(name) => ("NAMED", Some(name.clone())),
                TimezoneInfo::Unknown => ("UNKNOWN", None),
            };
            EncodedSourceTimestamp {
                state: "AVAILABLE",
                timestamp_rfc3339: Some(timestamp.to_rfc3339()),
                timezone_kind: Some(tz_kind),
                timezone_value: tz_val,
                raw_original: raw_original.clone(),
                unavailable_reason: None,
            }
        }
        SourceTimestamp::Unavailable { reason } => {
            let reason_str = match reason {
                TimestampUnavailableReason::NotExposedBySource => "NOT_EXPOSED_BY_SOURCE",
                TimestampUnavailableReason::RestrictedBySource => "RESTRICTED_BY_SOURCE",
                TimestampUnavailableReason::UnparseableOriginalFormat => {
                    "UNPARSEABLE_ORIGINAL_FORMAT"
                }
            };
            EncodedSourceTimestamp {
                state: "UNAVAILABLE",
                timestamp_rfc3339: None,
                timezone_kind: None,
                timezone_value: None,
                raw_original: None,
                unavailable_reason: Some(reason_str),
            }
        }
    }
}

pub(crate) fn decode_source_timestamp(
    state: &str,
    timestamp_rfc3339: Option<&str>,
    timezone_kind: Option<&str>,
    timezone_value: Option<&str>,
    raw_original: Option<&str>,
    unavailable_reason: Option<&str>,
) -> StorageResult<SourceTimestamp> {
    match state {
        "AVAILABLE" => {
            let ts_str = timestamp_rfc3339.ok_or(StorageError::MappingFailure {
                entity: "Finding",
                field: "source_timestamp",
                reason: "missing source_timestamp when state is AVAILABLE",
            })?;
            let ts = parse_timestamp(ts_str, "Finding", "source_timestamp")?;
            let tz = match timezone_kind {
                Some("UTC") => TimezoneInfo::Utc,
                Some("UNKNOWN") => TimezoneInfo::Unknown,
                Some("FIXED_OFFSET") => {
                    let mins_str = timezone_value.ok_or(StorageError::MappingFailure {
                        entity: "Finding",
                        field: "source_timezone_value",
                        reason: "missing fixed offset value",
                    })?;
                    let mins: i16 = mins_str.parse().map_err(|_| StorageError::MappingFailure {
                        entity: "Finding",
                        field: "source_timezone_value",
                        reason: "invalid fixed offset integer",
                    })?;
                    TimezoneInfo::fixed_offset_minutes(mins).map_err(|_| {
                        StorageError::MappingFailure {
                            entity: "Finding",
                            field: "source_timezone_value",
                            reason: "fixed offset out of bounds",
                        }
                    })?
                }
                Some("NAMED") => {
                    let name = timezone_value.ok_or(StorageError::MappingFailure {
                        entity: "Finding",
                        field: "source_timezone_value",
                        reason: "missing named timezone",
                    })?;
                    TimezoneInfo::named(name).map_err(|_| StorageError::MappingFailure {
                        entity: "Finding",
                        field: "source_timezone_value",
                        reason: "invalid named timezone",
                    })?
                }
                _ => {
                    return Err(StorageError::MappingFailure {
                        entity: "Finding",
                        field: "source_timezone_kind",
                        reason: "invalid or missing source timezone kind",
                    })
                }
            };
            SourceTimestamp::available(ts, tz, raw_original).map_err(|_| {
                StorageError::MappingFailure {
                    entity: "Finding",
                    field: "source_raw_timestamp",
                    reason: "invalid raw timestamp text",
                }
            })
        }
        "UNAVAILABLE" => {
            let reason = match unavailable_reason {
                Some("NOT_EXPOSED_BY_SOURCE") => TimestampUnavailableReason::NotExposedBySource,
                Some("RESTRICTED_BY_SOURCE") => TimestampUnavailableReason::RestrictedBySource,
                Some("UNPARSEABLE_ORIGINAL_FORMAT") => {
                    TimestampUnavailableReason::UnparseableOriginalFormat
                }
                _ => {
                    return Err(StorageError::MappingFailure {
                        entity: "Finding",
                        field: "source_ts_unavailable_reason",
                        reason: "missing or invalid timestamp unavailable reason",
                    })
                }
            };
            Ok(SourceTimestamp::unavailable(reason))
        }
        _ => Err(StorageError::MappingFailure {
            entity: "Finding",
            field: "source_timestamp_state",
            reason: "unrecognized source_timestamp_state",
        }),
    }
}

pub(crate) fn encode_payload_json(payload: &FindingPayload) -> StorageResult<String> {
    let val = match payload {
        FindingPayload::Present {
            summary,
            attributes,
        } => {
            let attrs: Vec<Value> = attributes
                .iter()
                .map(|attr| {
                    let v = match attr.value() {
                        AttributeValue::Text(s) => json!({ "kind": "text", "value": s }),
                        AttributeValue::Count(c) => json!({ "kind": "count", "value": c }),
                        AttributeValue::Flag(b) => json!({ "kind": "flag", "value": b }),
                        AttributeValue::Timestamp(t) => {
                            json!({ "kind": "timestamp", "value": t.to_rfc3339() })
                        }
                        AttributeValue::Unavailable { reason } => {
                            json!({ "kind": "unavailable", "reason": reason })
                        }
                    };
                    json!({ "key": attr.key(), "val": v })
                })
                .collect();
            json!({
                "variant": "PRESENT",
                "summary": summary,
                "attributes": attrs
            })
        }
        FindingPayload::Absent { query_target } => json!({
            "variant": "ABSENT",
            "query_target": query_target
        }),
        FindingPayload::Restricted {
            reason,
            required_authorization,
        } => json!({
            "variant": "RESTRICTED",
            "reason": reason,
            "required_authorization": required_authorization
        }),
        FindingPayload::Unavailable { reason } => json!({
            "variant": "UNAVAILABLE",
            "reason": reason
        }),
    };
    serde_json::to_string(&val).map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "payload_json",
        reason: "failed to serialize finding payload JSON",
    })
}

pub(crate) fn decode_payload_json(raw: &str) -> StorageResult<FindingPayload> {
    let val: Value = serde_json::from_str(raw).map_err(|_| StorageError::MappingFailure {
        entity: "Finding",
        field: "payload_json",
        reason: "invalid finding payload JSON",
    })?;
    let variant =
        val.get("variant")
            .and_then(Value::as_str)
            .ok_or(StorageError::MappingFailure {
                entity: "Finding",
                field: "payload_json",
                reason: "missing payload variant",
            })?;
    match variant {
        "PRESENT" => {
            let summary = val
                .get("summary")
                .and_then(Value::as_str)
                .ok_or(StorageError::MappingFailure {
                    entity: "Finding",
                    field: "payload_json.summary",
                    reason: "missing summary",
                })?
                .to_owned();
            let attrs_arr = val.get("attributes").and_then(Value::as_array).ok_or(
                StorageError::MappingFailure {
                    entity: "Finding",
                    field: "payload_json.attributes",
                    reason: "missing attributes array",
                },
            )?;
            let mut attributes = Vec::with_capacity(attrs_arr.len());
            for item in attrs_arr {
                let key = item.get("key").and_then(Value::as_str).ok_or(
                    StorageError::MappingFailure {
                        entity: "Finding",
                        field: "payload_json.attributes",
                        reason: "missing attribute key",
                    },
                )?;
                let vobj = item.get("val").ok_or(StorageError::MappingFailure {
                    entity: "Finding",
                    field: "payload_json.attributes",
                    reason: "missing attribute val",
                })?;
                let kind = vobj.get("kind").and_then(Value::as_str).ok_or(
                    StorageError::MappingFailure {
                        entity: "Finding",
                        field: "payload_json.attributes",
                        reason: "missing attribute value kind",
                    },
                )?;
                let attr_val = match kind {
                    "text" => AttributeValue::Text(
                        vobj.get("value")
                            .and_then(Value::as_str)
                            .ok_or(StorageError::MappingFailure {
                                entity: "Finding",
                                field: "payload_json.attributes",
                                reason: "invalid text attribute",
                            })?
                            .to_owned(),
                    ),
                    "count" => {
                        AttributeValue::Count(vobj.get("value").and_then(Value::as_u64).ok_or(
                            StorageError::MappingFailure {
                                entity: "Finding",
                                field: "payload_json.attributes",
                                reason: "invalid count attribute",
                            },
                        )?)
                    }
                    "flag" => {
                        AttributeValue::Flag(vobj.get("value").and_then(Value::as_bool).ok_or(
                            StorageError::MappingFailure {
                                entity: "Finding",
                                field: "payload_json.attributes",
                                reason: "invalid flag attribute",
                            },
                        )?)
                    }
                    "timestamp" => {
                        let ts_s = vobj.get("value").and_then(Value::as_str).ok_or(
                            StorageError::MappingFailure {
                                entity: "Finding",
                                field: "payload_json.attributes",
                                reason: "invalid timestamp attribute",
                            },
                        )?;
                        AttributeValue::Timestamp(parse_timestamp(
                            ts_s,
                            "Finding",
                            "payload_json.attributes",
                        )?)
                    }
                    "unavailable" => AttributeValue::Unavailable {
                        reason: vobj
                            .get("reason")
                            .and_then(Value::as_str)
                            .ok_or(StorageError::MappingFailure {
                                entity: "Finding",
                                field: "payload_json.attributes",
                                reason: "invalid unavailable attribute",
                            })?
                            .to_owned(),
                    },
                    _ => {
                        return Err(StorageError::MappingFailure {
                            entity: "Finding",
                            field: "payload_json.attributes",
                            reason: "unrecognized attribute value kind",
                        })
                    }
                };
                let attr = FindingAttribute::new(key, attr_val).map_err(|_| {
                    StorageError::MappingFailure {
                        entity: "Finding",
                        field: "payload_json.attributes",
                        reason: "attribute failed domain validation",
                    }
                })?;
                attributes.push(attr);
            }
            Ok(FindingPayload::Present {
                summary,
                attributes,
            })
        }
        "ABSENT" => Ok(FindingPayload::Absent {
            query_target: val
                .get("query_target")
                .and_then(Value::as_str)
                .ok_or(StorageError::MappingFailure {
                    entity: "Finding",
                    field: "payload_json.query_target",
                    reason: "missing query_target",
                })?
                .to_owned(),
        }),
        "RESTRICTED" => Ok(FindingPayload::Restricted {
            reason: val
                .get("reason")
                .and_then(Value::as_str)
                .ok_or(StorageError::MappingFailure {
                    entity: "Finding",
                    field: "payload_json.reason",
                    reason: "missing reason",
                })?
                .to_owned(),
            required_authorization: val
                .get("required_authorization")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }),
        "UNAVAILABLE" => Ok(FindingPayload::Unavailable {
            reason: val
                .get("reason")
                .and_then(Value::as_str)
                .ok_or(StorageError::MappingFailure {
                    entity: "Finding",
                    field: "payload_json.reason",
                    reason: "missing reason",
                })?
                .to_owned(),
        }),
        _ => Err(StorageError::MappingFailure {
            entity: "Finding",
            field: "payload_json",
            reason: "unrecognized finding payload variant",
        }),
    }
}

pub(crate) const fn audit_action_str(action: AuditAction) -> &'static str {
    match action {
        AuditAction::AuthorizationCheck => "AUTHORIZATION_CHECK",
        AuditAction::CaseViewed => "CASE_VIEWED",
        AuditAction::CaseCreated => "CASE_CREATED",
        AuditAction::CaseUpdated => "CASE_UPDATED",
        AuditAction::CaseAssigned => "CASE_ASSIGNED",
        AuditAction::CaseClosed => "CASE_CLOSED",
        AuditAction::InvestigationRequested => "INVESTIGATION_REQUESTED",
        AuditAction::InvestigationCancelled => "INVESTIGATION_CANCELLED",
        AuditAction::FindingModified => "FINDING_MODIFIED",
        AuditAction::EvidenceUploaded => "EVIDENCE_UPLOADED",
        AuditAction::EvidenceExported => "EVIDENCE_EXPORTED",
        AuditAction::ReportExported => "REPORT_EXPORTED",
        AuditAction::ConnectorConfigured => "CONNECTOR_CONFIGURED",
        AuditAction::InvestigatorModified => "INVESTIGATOR_MODIFIED",
        AuditAction::SettingsModified => "SETTINGS_MODIFIED",
        AuditAction::AuthenticationSucceeded => "AUTHENTICATION_SUCCEEDED",
        AuditAction::AuthenticationFailed => "AUTHENTICATION_FAILED",
        AuditAction::AuthenticationDeniedDisabledOrUnknown => {
            "AUTHENTICATION_DENIED_DISABLED_OR_UNKNOWN"
        }
        AuditAction::IdentityMappingChanged => "IDENTITY_MAPPING_CHANGED",
        AuditAction::CaseMembershipChanged => "CASE_MEMBERSHIP_CHANGED",
        AuditAction::SessionEvent => "SESSION_EVENT",
    }
}

pub(crate) fn parse_audit_action(raw: &str) -> StorageResult<AuditAction> {
    match raw {
        "AUTHORIZATION_CHECK" => Ok(AuditAction::AuthorizationCheck),
        "CASE_VIEWED" => Ok(AuditAction::CaseViewed),
        "CASE_CREATED" => Ok(AuditAction::CaseCreated),
        "CASE_UPDATED" => Ok(AuditAction::CaseUpdated),
        "CASE_ASSIGNED" => Ok(AuditAction::CaseAssigned),
        "CASE_CLOSED" => Ok(AuditAction::CaseClosed),
        "INVESTIGATION_REQUESTED" => Ok(AuditAction::InvestigationRequested),
        "INVESTIGATION_CANCELLED" => Ok(AuditAction::InvestigationCancelled),
        "FINDING_MODIFIED" => Ok(AuditAction::FindingModified),
        "EVIDENCE_UPLOADED" => Ok(AuditAction::EvidenceUploaded),
        "EVIDENCE_EXPORTED" => Ok(AuditAction::EvidenceExported),
        "REPORT_EXPORTED" => Ok(AuditAction::ReportExported),
        "CONNECTOR_CONFIGURED" => Ok(AuditAction::ConnectorConfigured),
        "INVESTIGATOR_MODIFIED" => Ok(AuditAction::InvestigatorModified),
        "SETTINGS_MODIFIED" => Ok(AuditAction::SettingsModified),
        "AUTHENTICATION_SUCCEEDED" => Ok(AuditAction::AuthenticationSucceeded),
        "AUTHENTICATION_FAILED" => Ok(AuditAction::AuthenticationFailed),
        "AUTHENTICATION_DENIED_DISABLED_OR_UNKNOWN" => {
            Ok(AuditAction::AuthenticationDeniedDisabledOrUnknown)
        }
        "IDENTITY_MAPPING_CHANGED" => Ok(AuditAction::IdentityMappingChanged),
        "CASE_MEMBERSHIP_CHANGED" => Ok(AuditAction::CaseMembershipChanged),
        "SESSION_EVENT" => Ok(AuditAction::SessionEvent),
        _ => Err(StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "action",
            reason: "unrecognized audit action",
        }),
    }
}

pub(crate) const fn audit_resource_str(res: AuditResourceType) -> &'static str {
    match res {
        AuditResourceType::Case => "CASE",
        AuditResourceType::Investigation => "INVESTIGATION",
        AuditResourceType::Finding => "FINDING",
        AuditResourceType::Evidence => "EVIDENCE",
        AuditResourceType::Connector => "CONNECTOR",
        AuditResourceType::Report => "REPORT",
        AuditResourceType::AuditLog => "AUDIT_LOG",
        AuditResourceType::Investigator => "INVESTIGATOR",
        AuditResourceType::SystemSettings => "SYSTEM_SETTINGS",
        AuditResourceType::SecuritySettings => "SECURITY_SETTINGS",
        AuditResourceType::Authentication => "AUTHENTICATION",
        AuditResourceType::IdentityMapping => "IDENTITY_MAPPING",
        AuditResourceType::CaseMembership => "CASE_MEMBERSHIP",
    }
}

pub(crate) fn parse_audit_resource(raw: &str) -> StorageResult<AuditResourceType> {
    match raw {
        "CASE" => Ok(AuditResourceType::Case),
        "INVESTIGATION" => Ok(AuditResourceType::Investigation),
        "FINDING" => Ok(AuditResourceType::Finding),
        "EVIDENCE" => Ok(AuditResourceType::Evidence),
        "CONNECTOR" => Ok(AuditResourceType::Connector),
        "REPORT" => Ok(AuditResourceType::Report),
        "AUDIT_LOG" => Ok(AuditResourceType::AuditLog),
        "INVESTIGATOR" => Ok(AuditResourceType::Investigator),
        "SYSTEM_SETTINGS" => Ok(AuditResourceType::SystemSettings),
        "SECURITY_SETTINGS" => Ok(AuditResourceType::SecuritySettings),
        "AUTHENTICATION" => Ok(AuditResourceType::Authentication),
        "IDENTITY_MAPPING" => Ok(AuditResourceType::IdentityMapping),
        "CASE_MEMBERSHIP" => Ok(AuditResourceType::CaseMembership),
        _ => Err(StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "resource_type",
            reason: "unrecognized audit resource type",
        }),
    }
}

pub(crate) const fn audit_decision_str(d: AuditDecision) -> &'static str {
    match d {
        AuditDecision::Allowed => "ALLOWED",
        AuditDecision::Denied => "DENIED",
    }
}

pub(crate) fn parse_audit_decision(raw: &str) -> StorageResult<AuditDecision> {
    match raw {
        "ALLOWED" => Ok(AuditDecision::Allowed),
        "DENIED" => Ok(AuditDecision::Denied),
        _ => Err(StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "decision",
            reason: "unrecognized audit decision",
        }),
    }
}

pub(crate) fn parse_request_origin(raw: &str) -> StorageResult<RequestOrigin> {
    match raw {
        "CLI" => Ok(RequestOrigin::Cli),
        "API" => Ok(RequestOrigin::Api),
        "INTERNAL_SYSTEM" => Ok(RequestOrigin::InternalSystem),
        _ => Err(StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "origin",
            reason: "unrecognized request origin",
        }),
    }
}

pub(crate) fn encode_audit_metadata(meta: &AuditMetadata) -> StorageResult<String> {
    serde_json::to_string(meta.entries()).map_err(|_| StorageError::MappingFailure {
        entity: "AuditEvent",
        field: "metadata_json",
        reason: "failed to serialize audit metadata",
    })
}

pub(crate) fn decode_audit_metadata(raw: &str) -> StorageResult<AuditMetadata> {
    let map: BTreeMap<String, String> =
        serde_json::from_str(raw).map_err(|_| StorageError::MappingFailure {
            entity: "AuditEvent",
            field: "metadata_json",
            reason: "invalid audit metadata JSON",
        })?;
    let mut meta = AuditMetadata::new();
    for (k, v) in map {
        meta.insert(k, v)
            .map_err(|_| StorageError::MappingFailure {
                entity: "AuditEvent",
                field: "metadata_json",
                reason: "persisted audit metadata failed security hygiene check",
            })?;
    }
    Ok(meta)
}
