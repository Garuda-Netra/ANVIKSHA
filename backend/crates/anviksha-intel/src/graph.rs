//! Case-scoped in-memory intelligence graph foundation.
//!
//! Enforces strict case isolation, RBAC authorization via `PolicyEngine`,
//! duplicate-entity rejection, evidence traceability, and redacted structured exports.

use std::collections::{BTreeMap, BTreeSet};

use anviksha_core::{CaseId, EvidenceClassification, EvidenceReference};
use anviksha_security::{AccessContext, AuthorizationRequest, Permission, PolicyEngine};
use serde::Serialize;

use crate::entity::{EntityId, IntelEntity};
use crate::error::{IntelError, IntelResult};
use crate::relationship::{IntelRelationship, RelationshipId};

/// Neighboring entity coupled with the connecting relationship edge.
#[derive(Debug, Clone)]
pub struct ConnectedEntity<'a> {
    pub relationship: &'a IntelRelationship,
    pub entity: &'a IntelEntity,
}

/// Privacy-safe structured export of a case-scoped intelligence graph.
///
/// Contains structural metadata, evidence references, data origins, and redacted
/// entity descriptors so serialized exports never leak raw PII unintentionally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportedGraph {
    pub case_id: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub contains_authorized_private_data: bool,
    pub contains_public_osint_data: bool,
    pub nodes: Vec<ExportedNode>,
    pub edges: Vec<ExportedEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportedNode {
    pub id: String,
    pub entity_type: String,
    pub redacted_value: String,
    pub data_origin_classification: &'static str,
    pub confidence_level: &'static str,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportedEdge {
    pub id: String,
    pub relationship_type: String,
    pub source_entity_id: String,
    pub target_entity_id: String,
    pub classification: String,
    pub data_origin_classification: &'static str,
    pub evidence_ids: Vec<String>,
    pub explanation: String,
}

/// In-memory graph strictly isolated to a single `CaseId`.
#[derive(Debug, Clone)]
pub struct IntelligenceGraph {
    case_id: CaseId,
    entities: BTreeMap<EntityId, IntelEntity>,
    relationships: BTreeMap<RelationshipId, IntelRelationship>,
    outgoing: BTreeMap<EntityId, Vec<RelationshipId>>,
    incoming: BTreeMap<EntityId, Vec<RelationshipId>>,
}

impl IntelligenceGraph {
    /// Creates an empty intelligence graph bound to `case_id`.
    pub fn new(case_id: CaseId) -> Self {
        Self {
            case_id,
            entities: BTreeMap::new(),
            relationships: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
        }
    }

    pub fn case_id(&self) -> &CaseId {
        &self.case_id
    }

    /// Adds an evidence-backed entity to the case graph after verifying `FindingManage` access.
    pub fn add_entity(
        &mut self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        entity: IntelEntity,
    ) -> IntelResult<()> {
        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::FindingManage, self.case_id.clone()),
            )
            .map_err(IntelError::AuthorizationDenied)?;

        if entity.case_id() != &self.case_id {
            return Err(IntelError::CrossCaseBoundaryViolation {
                expected_case: self.case_id.as_str().to_owned(),
                actual_case: entity.case_id().as_str().to_owned(),
            });
        }
        if entity.evidence_refs().is_empty() {
            return Err(IntelError::MissingEvidence {
                entity: "IntelEntity",
                reason: "graph refuses entities lacking supporting evidence",
            });
        }
        if self.entities.contains_key(entity.id()) {
            return Err(IntelError::DuplicateEntity {
                entity_id: entity.id().as_str().to_owned(),
            });
        }

        self.entities.insert(entity.id().clone(), entity);
        Ok(())
    }

    /// Adds an evidence-backed relationship linking two existing entities in this case graph.
    pub fn add_relationship(
        &mut self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        rel: IntelRelationship,
    ) -> IntelResult<()> {
        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::FindingManage, self.case_id.clone()),
            )
            .map_err(IntelError::AuthorizationDenied)?;

        if rel.case_id() != &self.case_id {
            return Err(IntelError::CrossCaseBoundaryViolation {
                expected_case: self.case_id.as_str().to_owned(),
                actual_case: rel.case_id().as_str().to_owned(),
            });
        }
        if rel.evidence_refs().is_empty() {
            return Err(IntelError::MissingEvidence {
                entity: "IntelRelationship",
                reason: "graph refuses relationships lacking supporting evidence",
            });
        }
        if self.relationships.contains_key(rel.id()) {
            return Err(IntelError::DuplicateRelationship {
                relationship_id: rel.id().as_str().to_owned(),
            });
        }
        if !self.entities.contains_key(rel.source_entity_id()) {
            return Err(IntelError::EntityNotFound {
                entity_id: rel.source_entity_id().as_str().to_owned(),
            });
        }
        if !self.entities.contains_key(rel.target_entity_id()) {
            return Err(IntelError::EntityNotFound {
                entity_id: rel.target_entity_id().as_str().to_owned(),
            });
        }

        let rel_id = rel.id().clone();
        self.outgoing
            .entry(rel.source_entity_id().clone())
            .or_default()
            .push(rel_id.clone());
        self.incoming
            .entry(rel.target_entity_id().clone())
            .or_default()
            .push(rel_id.clone());
        self.relationships.insert(rel_id, rel);
        Ok(())
    }

    /// Retrieves an entity by ID after verifying `FindingView` access on this case.
    pub fn get_entity(
        &self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        entity_id: &EntityId,
    ) -> IntelResult<&IntelEntity> {
        self.authorize_view(access_ctx, policy)?;
        self.entities
            .get(entity_id)
            .ok_or_else(|| IntelError::EntityNotFound {
                entity_id: entity_id.as_str().to_owned(),
            })
    }

    /// Retrieves all entities connected (outgoing or incoming) to `entity_id`.
    pub fn connected_entities(
        &self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        entity_id: &EntityId,
    ) -> IntelResult<Vec<ConnectedEntity<'_>>> {
        self.authorize_view(access_ctx, policy)?;
        if !self.entities.contains_key(entity_id) {
            return Err(IntelError::EntityNotFound {
                entity_id: entity_id.as_str().to_owned(),
            });
        }

        let mut rel_ids = BTreeSet::new();
        if let Some(out) = self.outgoing.get(entity_id) {
            for rid in out {
                rel_ids.insert(rid);
            }
        }
        if let Some(inc) = self.incoming.get(entity_id) {
            for rid in inc {
                rel_ids.insert(rid);
            }
        }

        let mut connected = Vec::with_capacity(rel_ids.len());
        for rid in rel_ids {
            if let Some(rel) = self.relationships.get(rid) {
                let neighbor_id = if rel.source_entity_id() == entity_id {
                    rel.target_entity_id()
                } else {
                    rel.source_entity_id()
                };
                if let Some(neighbor) = self.entities.get(neighbor_id) {
                    connected.push(ConnectedEntity {
                        relationship: rel,
                        entity: neighbor,
                    });
                }
            }
        }
        Ok(connected)
    }

    /// Retrieves all supporting [`EvidenceReference`] records for a given relationship.
    pub fn relationship_evidence(
        &self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
        relationship_id: &RelationshipId,
    ) -> IntelResult<&[EvidenceReference]> {
        self.authorize_view(access_ctx, policy)?;
        let rel = self.relationships.get(relationship_id).ok_or_else(|| {
            IntelError::RelationshipNotFound {
                relationship_id: relationship_id.as_str().to_owned(),
            }
        })?;
        Ok(rel.evidence_refs())
    }

    /// Exports a deterministic, PII-redacted structured representation of the case graph.
    pub fn export_structured(
        &self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
    ) -> IntelResult<ExportedGraph> {
        self.authorize_view(access_ctx, policy)?;

        let mut has_private = false;
        let mut has_public = false;

        let nodes = self
            .entities
            .values()
            .map(|e| {
                let origin_class = match e.classification() {
                    EvidenceClassification::PublicOsint => {
                        has_public = true;
                        "PUBLIC_OSINT"
                    }
                    EvidenceClassification::AuthorizedPrivate => {
                        has_private = true;
                        "AUTHORIZED_PRIVATE"
                    }
                };
                ExportedNode {
                    id: e.id().as_str().to_owned(),
                    entity_type: e.entity_type().as_str().to_owned(),
                    redacted_value: e.value().redacted_descriptor(),
                    data_origin_classification: origin_class,
                    confidence_level: e.confidence().level().as_str(),
                    evidence_ids: e
                        .evidence_refs()
                        .iter()
                        .map(|r| r.evidence_id().as_str().to_owned())
                        .collect(),
                }
            })
            .collect::<Vec<_>>();

        let edges = self
            .relationships
            .values()
            .map(|r| {
                let origin_class = match r.evidence_classification() {
                    EvidenceClassification::PublicOsint => {
                        has_public = true;
                        "PUBLIC_OSINT"
                    }
                    EvidenceClassification::AuthorizedPrivate => {
                        has_private = true;
                        "AUTHORIZED_PRIVATE"
                    }
                };
                ExportedEdge {
                    id: r.id().as_str().to_owned(),
                    relationship_type: r.relationship_type().as_str().to_owned(),
                    source_entity_id: r.source_entity_id().as_str().to_owned(),
                    target_entity_id: r.target_entity_id().as_str().to_owned(),
                    classification: r.classification().as_str().to_owned(),
                    data_origin_classification: origin_class,
                    evidence_ids: r
                        .evidence_refs()
                        .iter()
                        .map(|ev| ev.evidence_id().as_str().to_owned())
                        .collect(),
                    explanation: r.explanation().to_owned(),
                }
            })
            .collect::<Vec<_>>();

        Ok(ExportedGraph {
            case_id: self.case_id.as_str().to_owned(),
            node_count: nodes.len(),
            edge_count: edges.len(),
            contains_authorized_private_data: has_private,
            contains_public_osint_data: has_public,
            nodes,
            edges,
        })
    }

    fn authorize_view(
        &self,
        access_ctx: Option<&AccessContext>,
        policy: &PolicyEngine,
    ) -> IntelResult<()> {
        policy
            .enforce(
                access_ctx,
                &AuthorizationRequest::for_case(Permission::FindingView, self.case_id.clone()),
            )
            .map(|_| ())
            .map_err(IntelError::AuthorizationDenied)
    }
}
