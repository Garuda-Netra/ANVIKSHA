//! Deterministic cross-platform extraction of entities, structural relationships,
//! and timeline events from collected [`Finding`] and [`CollectionSnapshot`] records.
//!
//! Covers Bluesky, Mastodon, Reddit, GitHub, NVD, and authorized Evidence Imports
//! without inventing missing fields, fabricating timestamps, or conflating missing
//! content with confirmed deletions.

use std::collections::BTreeMap;
use std::net::IpAddr;

use anviksha_core::{
    AttributeValue, CaseId, CollectionSnapshot, ConfidenceAssessment, ContentRevision, DataOrigin,
    EvidenceReference, Finding, FindingPayload, FindingStatus, FindingType, HistoricalActivity,
    PublicComment, PublicPost, SourceLocator, SourceTimestamp, Timestamp,
    TimestampUnavailableReason, TimezoneInfo,
};

use crate::entity::{
    deterministic_entity_id, EntityId, EntitySpec, EntityType, EntityValue, IntelEntity,
};
use crate::error::{IntelError, IntelResult};
use crate::relationship::{
    canonical_relationship_id, CorrelationClassification, IntelRelationship, RelationshipSpec,
    RelationshipType,
};
use crate::timeline::{
    classify_historical_state, TimelineEventKind, TimelineEventOriginCategory, UnifiedTimelineEvent,
};

/// Combined normalized output extracted from findings and collection snapshots for a single case.
#[derive(Debug, Default, Clone)]
pub struct ExtractionOutput {
    pub entities: Vec<IntelEntity>,
    pub structural_relationships: Vec<IntelRelationship>,
    pub timeline_events: Vec<UnifiedTimelineEvent>,
}

/// Cross-platform extractor building deduplicated entities, structural edges, and timeline events.
pub struct CrossPlatformExtractor;

impl CrossPlatformExtractor {
    pub fn extract(
        case_id: &CaseId,
        findings: &[Finding],
        snapshots: &[CollectionSnapshot],
    ) -> IntelResult<ExtractionOutput> {
        let mut entity_map: BTreeMap<EntityId, IntelEntity> = BTreeMap::new();
        let mut structural_edges: BTreeMap<String, IntelRelationship> = BTreeMap::new();
        let mut timeline_events: Vec<UnifiedTimelineEvent> = Vec::new();

        for finding in findings {
            if finding.case_id() != case_id {
                return Err(IntelError::CrossCaseBoundaryViolation {
                    expected_case: case_id.as_str().to_owned(),
                    actual_case: finding.case_id().as_str().to_owned(),
                });
            }
            extract_from_finding(
                case_id,
                finding,
                &mut entity_map,
                &mut structural_edges,
                &mut timeline_events,
            )?;
        }

        for snap in snapshots {
            if &snap.case_id != case_id {
                return Err(IntelError::CrossCaseBoundaryViolation {
                    expected_case: case_id.as_str().to_owned(),
                    actual_case: snap.case_id.as_str().to_owned(),
                });
            }
            extract_from_snapshot(
                case_id,
                snap,
                &mut entity_map,
                &mut structural_edges,
                &mut timeline_events,
            )?;
        }

        Ok(ExtractionOutput {
            entities: entity_map.into_values().collect(),
            structural_relationships: structural_edges.into_values().collect(),
            timeline_events,
        })
    }
}

fn extract_from_finding(
    case_id: &CaseId,
    finding: &Finding,
    entity_map: &mut BTreeMap<EntityId, IntelEntity>,
    structural_edges: &mut BTreeMap<String, IntelRelationship>,
    timeline_events: &mut Vec<UnifiedTimelineEvent>,
) -> IntelResult<()> {
    let platform = normalize_platform(finding.source().source_name());
    let locator_str = finding.source().locator().as_str().to_owned();
    let collected_at = finding.collection().collected_at();
    let source_ts = finding.collection().source_timestamp().clone();
    let origin = finding.source().data_origin();
    let ev = finding.evidence().clone();
    let confidence = finding.confidence().clone();

    let mut related_ids = Vec::new();

    if matches!(
        finding.status(),
        FindingStatus::Verified | FindingStatus::Observed
    ) {
        if let FindingPayload::Present {
            summary,
            attributes,
        } = finding.payload()
        {
            let attr_map = collect_text_attrs(attributes);
            let plat_hint = attr_map
                .get("platform")
                .and_then(|v| v.first())
                .map(|p| normalize_platform(p))
                .unwrap_or_else(|| platform.clone());

            let username = first_attr(&attr_map, &["username", "handle", "login", "author"]);
            let profile_url = first_url_attr(
                &attr_map,
                &["profile_url", "account_url", "html_url", "url"],
            )
            .or_else(|| {
                if matches!(finding.finding_type(), FindingType::Profile)
                    && matches!(finding.source().locator(), SourceLocator::Url(_))
                {
                    Some(locator_str.clone())
                } else {
                    None
                }
            });
            let display_name = first_attr(&attr_map, &["display_name", "name"]).map(str::to_owned);
            let avatar_sha =
                first_attr(&attr_map, &["avatar_sha256", "avatar_hash"]).map(str::to_owned);
            let account_id = first_attr(
                &attr_map,
                &["account_id", "did", "user_id", "author_id", "actor_id"],
            )
            .map(str::to_owned);
            let verified_emails = collect_multi_attr(&attr_map, &["verified_email", "email"]);
            let linked_domains =
                collect_multi_attr(&attr_map, &["linked_domain", "domain", "website_domain"]);
            let org_names = collect_multi_attr(&attr_map, &["organization", "company", "org"]);

            let mut public_ids = Vec::new();
            if let Some(ref aid) = account_id {
                public_ids.push(format!("{plat_hint}:{aid}"));
            }
            if let Some(did) = first_attr(&attr_map, &["did"]) {
                public_ids.push(did.to_owned());
            }

            let source_obs_ts = source_ts_to_opt(&source_ts);

            // 1. SocialProfile if both profile_url and username exist.
            let mut profile_ent_id = None;
            if let (Some(user), Some(purl)) = (username, profile_url.as_deref()) {
                if let Ok(val) = EntityValue::social_profile(
                    &plat_hint,
                    user,
                    display_name.clone(),
                    purl,
                    verified_emails.clone(),
                    avatar_sha.clone(),
                    linked_domains.clone(),
                ) {
                    let eid = deterministic_entity_id(
                        case_id,
                        EntityType::SocialProfile,
                        &format!("{plat_hint}|{}", purl.trim().to_ascii_lowercase()),
                    )?;
                    let ent = IntelEntity::try_new(EntitySpec {
                        id: eid.clone(),
                        case_id: case_id.clone(),
                        value: val,
                        first_observed: source_obs_ts,
                        last_observed: source_obs_ts,
                        evidence_refs: vec![ev.clone()],
                        data_origin: origin,
                        confidence: confidence.clone(),
                    })?
                    .with_provenance(
                        vec![plat_hint.clone()],
                        vec![locator_str.clone()],
                        public_ids.clone(),
                        org_names.clone(),
                    );
                    upsert_entity(entity_map, ent);
                    related_ids.push(eid.clone());
                    profile_ent_id = Some(eid);
                }
            }

            // 2. Username entity when username is present.
            if let Some(user) = username {
                if let Ok(val) = EntityValue::username(user) {
                    let eid = deterministic_entity_id(
                        case_id,
                        EntityType::Username,
                        &user.trim().trim_start_matches('@').to_ascii_lowercase(),
                    )?;
                    let ent = IntelEntity::try_new(EntitySpec {
                        id: eid.clone(),
                        case_id: case_id.clone(),
                        value: val,
                        first_observed: source_obs_ts,
                        last_observed: source_obs_ts,
                        evidence_refs: vec![ev.clone()],
                        data_origin: origin,
                        confidence: confidence.clone(),
                    })?
                    .with_provenance(
                        vec![plat_hint.clone()],
                        vec![locator_str.clone()],
                        Vec::new(),
                        Vec::new(),
                    );
                    upsert_entity(entity_map, ent);
                    related_ids.push(eid.clone());

                    if let Some(ref pid) = profile_ent_id {
                        insert_structural_edge(
                            structural_edges,
                            case_id,
                            RelationshipType::UsernameObservedOnProfile,
                            &eid,
                            pid,
                            &ev,
                            origin,
                            &confidence,
                            source_ts.clone(),
                            collected_at,
                            &[plat_hint.clone()],
                            &[locator_str.clone()],
                            "Username observed on captured profile record",
                        )?;
                    }
                }
            }

            // 3. Verified / lawfully observed emails.
            for addr in &verified_emails {
                if let Ok(val) = EntityValue::email(addr) {
                    let eid = deterministic_entity_id(case_id, EntityType::Email, addr)?;
                    let ent = IntelEntity::try_new(EntitySpec {
                        id: eid.clone(),
                        case_id: case_id.clone(),
                        value: val,
                        first_observed: source_obs_ts,
                        last_observed: source_obs_ts,
                        evidence_refs: vec![ev.clone()],
                        data_origin: origin,
                        confidence: confidence.clone(),
                    })?
                    .with_provenance(
                        vec![plat_hint.clone()],
                        vec![locator_str.clone()],
                        Vec::new(),
                        Vec::new(),
                    );
                    upsert_entity(entity_map, ent);
                    related_ids.push(eid.clone());
                    if let Some(ref pid) = profile_ent_id {
                        insert_structural_edge(
                            structural_edges,
                            case_id,
                            RelationshipType::EmailObservedInEvidence,
                            &eid,
                            pid,
                            &ev,
                            origin,
                            &confidence,
                            source_ts.clone(),
                            collected_at,
                            &[plat_hint.clone()],
                            &[locator_str.clone()],
                            "Public or authorized email attribute observed on profile evidence",
                        )?;
                    }
                }
            }

            // 4. Domains & IPs.
            let mut domain_ids = Vec::new();
            for fqdn in &linked_domains {
                if let Ok(val) = EntityValue::domain(fqdn) {
                    let eid = deterministic_entity_id(case_id, EntityType::Domain, fqdn)?;
                    let ent = IntelEntity::try_new(EntitySpec {
                        id: eid.clone(),
                        case_id: case_id.clone(),
                        value: val,
                        first_observed: source_obs_ts,
                        last_observed: source_obs_ts,
                        evidence_refs: vec![ev.clone()],
                        data_origin: origin,
                        confidence: confidence.clone(),
                    })?
                    .with_provenance(
                        vec![plat_hint.clone()],
                        vec![locator_str.clone()],
                        Vec::new(),
                        org_names.clone(),
                    );
                    upsert_entity(entity_map, ent);
                    related_ids.push(eid.clone());
                    domain_ids.push(eid.clone());
                    if let Some(ref pid) = profile_ent_id {
                        insert_structural_edge(
                            structural_edges,
                            case_id,
                            RelationshipType::ProfileLinkedToDomain,
                            pid,
                            &eid,
                            &ev,
                            origin,
                            &confidence,
                            source_ts.clone(),
                            collected_at,
                            &[plat_hint.clone()],
                            &[locator_str.clone()],
                            "Profile metadata links to public domain",
                        )?;
                    }
                }
            }

            if let Some(ip_str) = first_attr(&attr_map, &["ip", "ip_address"]) {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let eid =
                        deterministic_entity_id(case_id, EntityType::IpAddress, &ip.to_string())?;
                    let ent = IntelEntity::try_new(EntitySpec {
                        id: eid.clone(),
                        case_id: case_id.clone(),
                        value: EntityValue::ip_address(ip),
                        first_observed: source_obs_ts,
                        last_observed: source_obs_ts,
                        evidence_refs: vec![ev.clone()],
                        data_origin: origin,
                        confidence: confidence.clone(),
                    })?
                    .with_provenance(
                        vec![plat_hint.clone()],
                        vec![locator_str.clone()],
                        Vec::new(),
                        Vec::new(),
                    );
                    upsert_entity(entity_map, ent);
                    related_ids.push(eid.clone());
                    for dom_id in &domain_ids {
                        insert_structural_edge(
                            structural_edges,
                            case_id,
                            RelationshipType::DomainResolvesToIp,
                            dom_id,
                            &eid,
                            &ev,
                            origin,
                            &confidence,
                            source_ts.clone(),
                            collected_at,
                            &[plat_hint.clone()],
                            &[locator_str.clone()],
                            "Observed domain/infrastructure record referencing IP address",
                        )?;
                    }
                }
            }

            // 5. Organizations.
            for org in &org_names {
                if let Ok(val) = EntityValue::organization(org) {
                    let eid = deterministic_entity_id(case_id, EntityType::Organization, org)?;
                    let ent = IntelEntity::try_new(EntitySpec {
                        id: eid.clone(),
                        case_id: case_id.clone(),
                        value: val,
                        first_observed: source_obs_ts,
                        last_observed: source_obs_ts,
                        evidence_refs: vec![ev.clone()],
                        data_origin: origin,
                        confidence: confidence.clone(),
                    })?
                    .with_provenance(
                        vec![plat_hint.clone()],
                        vec![locator_str.clone()],
                        Vec::new(),
                        vec![org.clone()],
                    );
                    upsert_entity(entity_map, ent);
                    related_ids.push(eid.clone());
                    if let Some(ref pid) = profile_ent_id {
                        insert_structural_edge(
                            structural_edges,
                            case_id,
                            RelationshipType::ProfileAssociatedWithOrganization,
                            pid,
                            &eid,
                            &ev,
                            origin,
                            &confidence,
                            source_ts.clone(),
                            collected_at,
                            &[plat_hint.clone()],
                            &[locator_str.clone()],
                            "Profile publicly references organization",
                        )?;
                    }
                }
            }

            // 6. ContentReference for posts/CVEs/repositories with explicit URLs.
            if matches!(
                finding.finding_type(),
                FindingType::Post | FindingType::Comment | FindingType::VulnerabilityMatch
            ) {
                if let Some(content_url) = first_url_attr(
                    &attr_map,
                    &["post_url", "content_url", "reference_url", "url"],
                )
                .or_else(|| {
                    if matches!(finding.source().locator(), SourceLocator::Url(_)) {
                        Some(locator_str.clone())
                    } else {
                        None
                    }
                }) {
                    if let Ok(val) = EntityValue::content_reference(&plat_hint, &content_url) {
                        let eid = deterministic_entity_id(
                            case_id,
                            EntityType::ContentReference,
                            &content_url,
                        )?;
                        let ent = IntelEntity::try_new(EntitySpec {
                            id: eid.clone(),
                            case_id: case_id.clone(),
                            value: val,
                            first_observed: source_obs_ts,
                            last_observed: source_obs_ts,
                            evidence_refs: vec![ev.clone()],
                            data_origin: origin,
                            confidence: confidence.clone(),
                        })?
                        .with_provenance(
                            vec![plat_hint.clone()],
                            vec![content_url.clone()],
                            public_ids.clone(),
                            Vec::new(),
                        );
                        upsert_entity(entity_map, ent);
                        related_ids.push(eid.clone());
                        if let Some(ref pid) = profile_ent_id {
                            insert_structural_edge(
                                structural_edges,
                                case_id,
                                RelationshipType::ProfilePublishedContent,
                                pid,
                                &eid,
                                &ev,
                                origin,
                                &confidence,
                                source_ts.clone(),
                                collected_at,
                                &[plat_hint.clone()],
                                &[content_url],
                                "Captured content attributed to observed profile",
                            )?;
                        }
                    }
                }
            }

            let kind = match finding.finding_type() {
                FindingType::Profile | FindingType::UsernameMatch => {
                    TimelineEventKind::ProfileObservation
                }
                FindingType::Post => TimelineEventKind::PublicPost,
                FindingType::Comment => TimelineEventKind::PublicComment,
                FindingType::HistoricalSnapshot => TimelineEventKind::HistoricalSnapshot,
                _ => TimelineEventKind::CollectionEvent,
            };

            timeline_events.push(UnifiedTimelineEvent {
                event_id: format!("tl-fnd-{}", finding.id().as_str()),
                case_id: case_id.clone(),
                kind,
                origin_category: kind.default_origin_category(),
                platform: plat_hint,
                actor_ref: username.map(ToOwned::to_owned),
                source_url: Some(locator_str),
                source_timestamp: source_ts,
                collected_at,
                confirmed_deletion: false,
                historical_state: None,
                data_origin: origin,
                evidence_refs: vec![ev],
                related_entity_ids: related_ids,
                related_relationship_id: None,
                summary: summary.clone(),
            });
            return Ok(());
        }
    }

    // Even when a finding is NotFound / Restricted / Unavailable, preserve an explicit collection event
    // (without creating any profile entity or treating absence as non-existence).
    timeline_events.push(UnifiedTimelineEvent {
        event_id: format!("tl-fnd-{}", finding.id().as_str()),
        case_id: case_id.clone(),
        kind: TimelineEventKind::CollectionEvent,
        origin_category: TimelineEventOriginCategory::CollectionCapture,
        platform,
        actor_ref: None,
        source_url: Some(locator_str),
        source_timestamp: source_ts,
        collected_at,
        confirmed_deletion: false,
        historical_state: None,
        data_origin: origin,
        evidence_refs: vec![ev],
        related_entity_ids: Vec::new(),
        related_relationship_id: None,
        summary: format!(
            "Connector lookup completed with status {}",
            finding.status().as_str()
        ),
    });

    Ok(())
}

fn extract_from_snapshot(
    case_id: &CaseId,
    snap: &CollectionSnapshot,
    entity_map: &mut BTreeMap<EntityId, IntelEntity>,
    structural_edges: &mut BTreeMap<String, IntelRelationship>,
    timeline_events: &mut Vec<UnifiedTimelineEvent>,
) -> IntelResult<()> {
    let collector_platform = normalize_platform(snap.collector_source.source_name());

    timeline_events.push(UnifiedTimelineEvent {
        event_id: format!("tl-snap-{}", snap.snapshot_id),
        case_id: case_id.clone(),
        kind: TimelineEventKind::HistoricalSnapshot,
        origin_category: TimelineEventOriginCategory::CollectionCapture,
        platform: collector_platform.clone(),
        actor_ref: None,
        source_url: Some(snap.target_locator.as_str().to_owned()),
        source_timestamp: SourceTimestamp::unavailable(
            TimestampUnavailableReason::NotExposedBySource,
        ),
        collected_at: snap.collected_at,
        confirmed_deletion: false,
        historical_state: snap.completeness.as_ref().map(|c| {
            if c.completed {
                "COMPLETE_SNAPSHOT".to_owned()
            } else {
                "PARTIAL_SNAPSHOT".to_owned()
            }
        }),
        data_origin: snap.collector_source.data_origin(),
        evidence_refs: vec![snap.evidence.clone()],
        related_entity_ids: Vec::new(),
        related_relationship_id: None,
        summary: format!(
            "Deep Search snapshot `{}` captured {} post(s), {} comment(s), {} revision(s)",
            snap.snapshot_id,
            snap.posts.len(),
            snap.comments.len(),
            snap.revisions.len()
        ),
    });

    for post in &snap.posts {
        extract_from_post(case_id, post, entity_map, structural_edges, timeline_events)?;
    }

    for comment in &snap.comments {
        extract_from_comment(
            case_id,
            comment,
            entity_map,
            structural_edges,
            timeline_events,
        )?;
    }

    for rev in &snap.revisions {
        extract_from_revision(rev, timeline_events);
    }

    for hist in &snap.historical_records {
        extract_from_history(hist, timeline_events);
    }

    Ok(())
}

fn extract_from_post(
    case_id: &CaseId,
    post: &PublicPost,
    entity_map: &mut BTreeMap<EntityId, IntelEntity>,
    structural_edges: &mut BTreeMap<String, IntelRelationship>,
    timeline_events: &mut Vec<UnifiedTimelineEvent>,
) -> IntelResult<()> {
    let plat = normalize_platform(&post.platform);
    let source_ts_opt = source_ts_to_opt(&post.published_at);
    let post_url_str = post
        .post_url
        .as_ref()
        .map(|l| l.as_str().to_owned())
        .unwrap_or_else(|| post.source.locator().as_str().to_owned());

    let mut related = Vec::new();
    let author_eid = upsert_account_ref(
        case_id,
        &post.author,
        &plat,
        source_ts_opt,
        &post.evidence,
        post.data_origin(),
        &post.confidence,
        entity_map,
    )?;
    if let Some(ref aid) = author_eid {
        related.push(aid.clone());
    }

    if let Some(SourceLocator::Url(ref url)) = post.post_url {
        if let Ok(val) = EntityValue::content_reference(&plat, url) {
            let cid = deterministic_entity_id(case_id, EntityType::ContentReference, url)?;
            let ent = IntelEntity::try_new(EntitySpec {
                id: cid.clone(),
                case_id: case_id.clone(),
                value: val,
                first_observed: source_ts_opt,
                last_observed: source_ts_opt,
                evidence_refs: vec![post.evidence.clone()],
                data_origin: post.data_origin(),
                confidence: post.confidence.clone(),
            })?
            .with_provenance(
                vec![plat.clone()],
                vec![url.clone()],
                vec![post.post_id.clone()],
                Vec::new(),
            );
            upsert_entity(entity_map, ent);
            related.push(cid.clone());

            if let Some(ref aid) = author_eid {
                insert_structural_edge(
                    structural_edges,
                    case_id,
                    RelationshipType::ProfilePublishedContent,
                    aid,
                    &cid,
                    &post.evidence,
                    post.data_origin(),
                    &post.confidence,
                    post.published_at.clone(),
                    post.collected_at,
                    &[plat.clone()],
                    &[url.clone()],
                    "Author account published captured public post",
                )?;
            }
        }
    }

    let (kind, confirmed_deleted, hist_label) = match post.historical_state {
        Some(ref hs) => {
            let (k, del, lbl) = classify_historical_state(hs);
            if k == TimelineEventKind::HistoricalSnapshot {
                (TimelineEventKind::PublicPost, false, Some(lbl.to_owned()))
            } else {
                (k, del, Some(lbl.to_owned()))
            }
        }
        None => (TimelineEventKind::PublicPost, false, None),
    };

    timeline_events.push(UnifiedTimelineEvent {
        event_id: format!("tl-post-{}-{}", plat, sanitize_id_part(&post.post_id)),
        case_id: case_id.clone(),
        kind,
        origin_category: kind.default_origin_category(),
        platform: plat,
        actor_ref: post.author.handle().map(ToOwned::to_owned),
        source_url: Some(post_url_str),
        source_timestamp: post.published_at.clone(),
        collected_at: post.collected_at,
        confirmed_deletion: confirmed_deleted,
        historical_state: hist_label,
        data_origin: post.data_origin(),
        evidence_refs: vec![post.evidence.clone()],
        related_entity_ids: related,
        related_relationship_id: None,
        summary: format!(
            "Observed post `{}` (status={})",
            post.post_id,
            post.status.as_str()
        ),
    });

    Ok(())
}

fn extract_from_comment(
    case_id: &CaseId,
    comment: &PublicComment,
    entity_map: &mut BTreeMap<EntityId, IntelEntity>,
    _structural_edges: &mut BTreeMap<String, IntelRelationship>,
    timeline_events: &mut Vec<UnifiedTimelineEvent>,
) -> IntelResult<()> {
    let plat = normalize_platform(&comment.platform);
    let source_ts_opt = source_ts_to_opt(&comment.published_at);
    let mut related = Vec::new();
    if let Some(aid) = upsert_account_ref(
        case_id,
        &comment.author,
        &plat,
        source_ts_opt,
        &comment.evidence,
        comment.data_origin(),
        &comment.confidence,
        entity_map,
    )? {
        related.push(aid);
    }

    timeline_events.push(UnifiedTimelineEvent {
        event_id: format!("tl-cmt-{}-{}", plat, sanitize_id_part(&comment.comment_id)),
        case_id: case_id.clone(),
        kind: TimelineEventKind::PublicComment,
        origin_category: TimelineEventOriginCategory::SourceActivity,
        platform: plat,
        actor_ref: comment.author.handle().map(ToOwned::to_owned),
        source_url: comment
            .post_url
            .as_ref()
            .map(|u| u.as_str().to_owned())
            .or_else(|| Some(comment.source.locator().as_str().to_owned())),
        source_timestamp: comment.published_at.clone(),
        collected_at: comment.collected_at,
        confirmed_deletion: false,
        historical_state: None,
        data_origin: comment.data_origin(),
        evidence_refs: vec![comment.evidence.clone()],
        related_entity_ids: related,
        related_relationship_id: None,
        summary: format!(
            "Observed comment `{}` on post `{}`",
            comment.comment_id, comment.post_id
        ),
    });
    Ok(())
}

fn extract_from_revision(rev: &ContentRevision, timeline_events: &mut Vec<UnifiedTimelineEvent>) {
    let plat = normalize_platform(&rev.platform);
    let kind = if rev.revision_confirmed {
        TimelineEventKind::ContentEditConfirmed
    } else {
        TimelineEventKind::HistoricalSnapshot
    };
    timeline_events.push(UnifiedTimelineEvent {
        event_id: format!("tl-rev-{}-{}", plat, sanitize_id_part(&rev.revision_id)),
        case_id: rev.case_id.clone(),
        kind,
        origin_category: kind.default_origin_category(),
        platform: plat,
        actor_ref: None,
        source_url: Some(rev.source.locator().as_str().to_owned()),
        source_timestamp: rev.revision_timestamp.clone(),
        collected_at: rev.collected_at,
        confirmed_deletion: false,
        historical_state: Some(if rev.revision_confirmed {
            "EDITED_CONFIRMED".to_owned()
        } else {
            "REVISION_OBSERVED".to_owned()
        }),
        data_origin: rev.source.data_origin(),
        evidence_refs: vec![rev.evidence.clone()],
        related_entity_ids: Vec::new(),
        related_relationship_id: None,
        summary: format!(
            "Revision `{}` recorded for target `{}`",
            rev.revision_id, rev.target_item_id
        ),
    });
}

fn extract_from_history(
    hist: &HistoricalActivity,
    timeline_events: &mut Vec<UnifiedTimelineEvent>,
) {
    let plat = normalize_platform(&hist.platform);
    let (kind, confirmed_deleted, state_label) = classify_historical_state(&hist.integrity_state);
    let source_ts = match (
        &hist.confirmed_deleted_at,
        hist.last_successfully_observed_at,
    ) {
        (Some(del_ts), _) if confirmed_deleted => del_ts.clone(),
        (_, Some(obs)) => {
            SourceTimestamp::available(obs, TimezoneInfo::Utc, None).unwrap_or_else(|_| {
                SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource)
            })
        }
        _ => SourceTimestamp::unavailable(TimestampUnavailableReason::NotExposedBySource),
    };

    timeline_events.push(UnifiedTimelineEvent {
        event_id: format!(
            "tl-hist-{}-{}-{}",
            plat,
            sanitize_id_part(&hist.subject_id),
            hist.collected_at.unix_secs()
        ),
        case_id: hist.case_id.clone(),
        kind,
        origin_category: kind.default_origin_category(),
        platform: plat,
        actor_ref: hist
            .account
            .as_ref()
            .and_then(|a| a.handle().map(ToOwned::to_owned)),
        source_url: Some(hist.source.locator().as_str().to_owned()),
        source_timestamp: source_ts,
        collected_at: hist.collected_at,
        confirmed_deletion: confirmed_deleted,
        historical_state: Some(state_label.to_owned()),
        data_origin: hist.source.data_origin(),
        evidence_refs: vec![hist.evidence.clone()],
        related_entity_ids: Vec::new(),
        related_relationship_id: None,
        summary: format!(
            "Historical record `{}` classified as {}",
            hist.subject_id, state_label
        ),
    });
}

fn upsert_account_ref(
    case_id: &CaseId,
    account: &anviksha_core::PlatformAccountRef,
    platform: &str,
    ts: Option<Timestamp>,
    ev: &EvidenceReference,
    origin: DataOrigin,
    confidence: &ConfidenceAssessment,
    entity_map: &mut BTreeMap<EntityId, IntelEntity>,
) -> IntelResult<Option<EntityId>> {
    let mut public_ids = Vec::new();
    if let Some(aid) = account.account_id() {
        public_ids.push(format!("{platform}:{aid}"));
        if aid.starts_with("did:") {
            public_ids.push(aid.to_owned());
        }
    }

    if let (Some(handle), Some(SourceLocator::Url(purl))) =
        (account.handle(), account.profile_url())
    {
        if let Ok(val) =
            EntityValue::social_profile(platform, handle, None, purl, Vec::new(), None, Vec::new())
        {
            let eid = deterministic_entity_id(
                case_id,
                EntityType::SocialProfile,
                &format!("{platform}|{}", purl.trim().to_ascii_lowercase()),
            )?;
            let ent = IntelEntity::try_new(EntitySpec {
                id: eid.clone(),
                case_id: case_id.clone(),
                value: val,
                first_observed: ts,
                last_observed: ts,
                evidence_refs: vec![ev.clone()],
                data_origin: origin,
                confidence: confidence.clone(),
            })?
            .with_provenance(
                vec![platform.to_owned()],
                vec![purl.clone()],
                public_ids,
                Vec::new(),
            );
            upsert_entity(entity_map, ent);
            return Ok(Some(eid));
        }
    }

    if let Some(handle) = account.handle() {
        if let Ok(val) = EntityValue::username(handle) {
            let eid = deterministic_entity_id(
                case_id,
                EntityType::Username,
                &handle.trim().trim_start_matches('@').to_ascii_lowercase(),
            )?;
            let locs = account
                .profile_url()
                .map(|u| vec![u.as_str().to_owned()])
                .unwrap_or_default();
            let ent = IntelEntity::try_new(EntitySpec {
                id: eid.clone(),
                case_id: case_id.clone(),
                value: val,
                first_observed: ts,
                last_observed: ts,
                evidence_refs: vec![ev.clone()],
                data_origin: origin,
                confidence: confidence.clone(),
            })?
            .with_provenance(vec![platform.to_owned()], locs, public_ids, Vec::new());
            upsert_entity(entity_map, ent);
            return Ok(Some(eid));
        }
    }

    Ok(None)
}

fn upsert_entity(entity_map: &mut BTreeMap<EntityId, IntelEntity>, incoming: IntelEntity) {
    if let Some(existing) = entity_map.get_mut(incoming.id()) {
        let first = match (existing.first_observed(), incoming.first_observed()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let last = match (existing.last_observed(), incoming.last_observed()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let mut refs = existing.evidence_refs().to_vec();
        for r in incoming.evidence_refs() {
            if !refs.iter().any(|e| e.evidence_id() == r.evidence_id()) {
                refs.push(r.clone());
            }
        }
        let merged_origin = if existing.data_origin().is_authorized_private() {
            existing.data_origin()
        } else {
            incoming.data_origin()
        };
        let merged_conf = if incoming.confidence().level() >= existing.confidence().level() {
            incoming.confidence().clone()
        } else {
            existing.confidence().clone()
        };
        let mut plats = existing.source_platforms().to_vec();
        plats.extend(incoming.source_platforms().iter().cloned());
        let mut locs = existing.source_locators().to_vec();
        locs.extend(incoming.source_locators().iter().cloned());
        let mut pids = existing.public_identifiers().to_vec();
        pids.extend(incoming.public_identifiers().iter().cloned());
        let mut orgs = existing.organizations().to_vec();
        orgs.extend(incoming.organizations().iter().cloned());

        if let Ok(rebuilt) = IntelEntity::try_new(EntitySpec {
            id: existing.id().clone(),
            case_id: existing.case_id().clone(),
            value: existing.value().clone(),
            first_observed: first,
            last_observed: last,
            evidence_refs: refs,
            data_origin: merged_origin,
            confidence: merged_conf,
        }) {
            *existing = rebuilt.with_provenance(plats, locs, pids, orgs);
        }
    } else {
        entity_map.insert(incoming.id().clone(), incoming);
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_structural_edge(
    structural_edges: &mut BTreeMap<String, IntelRelationship>,
    case_id: &CaseId,
    rel_type: RelationshipType,
    source: &EntityId,
    target: &EntityId,
    ev: &EvidenceReference,
    origin: DataOrigin,
    confidence: &ConfidenceAssessment,
    observed_at: SourceTimestamp,
    collected_at: Timestamp,
    platforms: &[String],
    locators: &[String],
    explanation: &str,
) -> IntelResult<()> {
    if source == target {
        return Ok(());
    }
    let rel_id = canonical_relationship_id(rel_type, source, target)?;
    let key = rel_id.as_str().to_owned();
    if structural_edges.contains_key(&key) {
        return Ok(());
    }
    let rel = IntelRelationship::try_new(RelationshipSpec {
        id: rel_id,
        case_id: case_id.clone(),
        relationship_type: rel_type,
        source_entity_id: source.clone(),
        target_entity_id: target.clone(),
        evidence_refs: vec![ev.clone()],
        confidence: confidence.clone(),
        classification: CorrelationClassification::ModerateEvidence,
        observed_at,
        data_origins: vec![origin],
        explanation: explanation.to_owned(),
    })?
    .with_source_provenance(platforms.to_vec(), locators.to_vec(), Some(collected_at));
    structural_edges.insert(key, rel);
    Ok(())
}

fn collect_text_attrs(attrs: &[anviksha_core::FindingAttribute]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for attr in attrs {
        if let AttributeValue::Text(ref val) = attr.value() {
            let clean = val.trim();
            if !clean.is_empty() {
                map.entry(attr.key().trim().to_ascii_lowercase())
                    .or_default()
                    .push(clean.to_owned());
            }
        }
    }
    map
}

fn first_attr<'a>(map: &'a BTreeMap<String, Vec<String>>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(vals) = map.get(*k) {
            if let Some(first) = vals.first() {
                return Some(first.as_str());
            }
        }
    }
    None
}

fn first_url_attr(map: &BTreeMap<String, Vec<String>>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(vals) = map.get(*k) {
            for val in vals {
                if val.starts_with("https://") || val.starts_with("http://") {
                    return Some(val.clone());
                }
            }
        }
    }
    None
}

fn collect_multi_attr(map: &BTreeMap<String, Vec<String>>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for k in keys {
        if let Some(vals) = map.get(*k) {
            for val in vals {
                for item in val.split(',') {
                    let clean = item.trim().to_owned();
                    if !clean.is_empty() && !out.contains(&clean) {
                        out.push(clean);
                    }
                }
            }
        }
    }
    out
}

fn normalize_platform(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("bluesky") {
        "bluesky".to_owned()
    } else if lower.contains("mastodon") {
        "mastodon".to_owned()
    } else if lower.contains("reddit") {
        "reddit".to_owned()
    } else if lower.contains("github") {
        "github".to_owned()
    } else if lower.contains("nvd") {
        "nvd".to_owned()
    } else if lower.contains("evidence") || lower.contains("import") {
        "evidence-import".to_owned()
    } else if lower.is_empty() {
        "unknown".to_owned()
    } else {
        lower
    }
}

fn source_ts_to_opt(ts: &SourceTimestamp) -> Option<Timestamp> {
    match ts {
        SourceTimestamp::Available { timestamp, .. } => Some(*timestamp),
        SourceTimestamp::Unavailable { .. } => None,
    }
}

fn sanitize_id_part(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect()
}
