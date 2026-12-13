//! Accurate OpenAPI 3.1 document covering ONLY implemented `anviksha-api` routes.

use serde_json::{json, Value};

/// Builds the machine-readable OpenAPI 3.1 specification for the implemented v1 API
/// running in unauthenticated loopback local workstation mode.
pub fn build_openapi_spec() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "ANVIKSHA (अन्वीक्षा) REST API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Evidence-backed OSINT and digital forensics platform REST API (unauthenticated loopback local workstation mode)."
        },
        "components": {
            "schemas": {
                "ErrorEnvelope": {
                    "type": "object",
                    "required": ["success", "error_code", "message", "request_id"],
                    "properties": {
                        "success": { "type": "boolean", "const": false },
                        "error_code": { "type": "string" },
                        "message": { "type": "string" },
                        "request_id": { "type": "string" }
                    }
                },
                "CreateCaseRequest": {
                    "type": "object",
                    "required": ["id", "case_code", "title"],
                    "properties": {
                        "id": { "type": "string" },
                        "case_code": { "type": "string" },
                        "title": { "type": "string" }
                    }
                },
                "StartInvestigationRequest": {
                    "type": "object",
                    "required": ["investigation_id", "mode", "input_kind", "input_value"],
                    "properties": {
                        "investigation_id": { "type": "string" },
                        "mode": { "type": "string", "enum": ["normal_search", "advanced_deep_search"] },
                        "input_kind": { "type": "string", "enum": ["username", "email", "phone_number", "profile_url", "post_url", "domain", "ip_address", "cve_id"] },
                        "input_value": { "type": "string" },
                        "allowed_connectors": { "type": ["array", "null"], "items": { "type": "string" } }
                    }
                },
                "StartDeepInvestigationRequest": {
                    "type": "object",
                    "required": ["investigation_id", "capability", "input_kind", "input_value"],
                    "properties": {
                        "investigation_id": { "type": "string" },
                        "capability": {
                            "type": "string",
                            "enum": [
                                "public_post_discovery",
                                "public_comment_collection",
                                "public_engagement_collection",
                                "public_media_references",
                                "historical_snapshots",
                                "content_revision_comparison"
                            ]
                        },
                        "input_kind": { "type": "string", "enum": ["username", "profile_url", "post_url", "evidence_reference"] },
                        "input_value": { "type": "string" },
                        "allow_media_download": { "type": "boolean", "default": false },
                        "allowed_connectors": { "type": ["array", "null"], "items": { "type": "string" } }
                    }
                },
                "GenerateReportRequest": {
                    "type": "object",
                    "required": ["report_id", "investigation_id", "format"],
                    "properties": {
                        "report_id": { "type": "string" },
                        "investigation_id": { "type": "string" },
                        "format": { "type": "string", "enum": ["json", "csv", "html"] },
                        "redaction_policy": { "type": "string", "enum": ["standard", "strict"] },
                        "report_version": { "type": "integer", "minimum": 1 },
                        "notes": { "type": "array", "items": { "type": "string" } }
                    }
                },
                "ReviewRelationshipRequest": {
                    "type": "object",
                    "required": ["review_state", "expected_version", "reason"],
                    "properties": {
                        "review_state": { "type": "string", "enum": ["SUGGESTED", "ACCEPTED", "REJECTED", "NEEDS_REVIEW"] },
                        "expected_version": { "type": "integer", "minimum": 1 },
                        "reason": { "type": "string", "minLength": 1 }
                    }
                }
            }
        },
        "paths": {
            "/health": {
                "get": {
                    "summary": "Liveness & database connectivity health check",
                    "responses": {
                        "200": { "description": "Service and database pool healthy" },
                        "503": { "description": "Database pool unavailable or service overloaded" }
                    }
                }
            },
            "/api/v1/health": {
                "get": {
                    "summary": "Versioned liveness & database connectivity health check",
                    "responses": {
                        "200": { "description": "Service and database pool healthy" },
                        "503": { "description": "Database pool unavailable or service overloaded" }
                    }
                }
            },
            "/api/v1/openapi.json": {
                "get": {
                    "summary": "OpenAPI 3.1 specification for implemented endpoints",
                    "responses": {
                        "200": { "description": "OpenAPI JSON document" }
                    }
                }
            },
            "/api/v1/deep-investigations/capabilities": {
                "get": {
                    "summary": "List registered Deep Search connectors, explicit capability descriptors, and safe diagnostics",
                    "responses": {
                        "200": { "description": "Deep Search connector capability list" }
                    }
                }
            },
            "/api/v1/cases": {
                "post": {
                    "summary": "Create a new investigation case assigned to the local workstation operator",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CreateCaseRequest" } } } },
                    "responses": {
                        "201": { "description": "Case created in CaseResponse envelope" },
                        "400": { "description": "Validation or JSON error" },
                        "409": { "description": "Duplicate case ID or case_code" },
                        "413": { "description": "Payload exceeds max body size" }
                    }
                },
                "get": {
                    "summary": "List all investigation cases in local database",
                    "responses": {
                        "200": { "description": "Cases list" }
                    }
                }
            },
            "/api/v1/cases/{case_id}": {
                "get": {
                    "summary": "Get case details by ID",
                    "responses": {
                        "200": { "description": "Case details" },
                        "400": { "description": "Invalid case_id" },
                        "404": { "description": "API case resource not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/investigations": {
                "post": {
                    "summary": "Execute an investigation run inside a case",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/StartInvestigationRequest" } } } },
                    "responses": {
                        "201": { "description": "Investigation completed or completed with restrictions" },
                        "400": { "description": "Invalid request, malformed JSON, or SSRF policy block" },
                        "404": { "description": "Target case not found" },
                        "413": { "description": "Payload too large" }
                    }
                },
                "get": {
                    "summary": "List investigations for a case",
                    "responses": {
                        "200": { "description": "Case investigations list" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/deep-investigations": {
                "post": {
                    "summary": "Execute a capability-checked Deep Search investigation (Bluesky public AppView, allowlisted Mastodon federated instances, Reddit OAuth2 public REST API, or vaulted historical snapshots)",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/StartDeepInvestigationRequest" } } } },
                    "responses": {
                        "201": { "description": "Deep investigation completed or completed with restrictions" },
                        "400": { "description": "Invalid capability, search input, malformed JSON, or policy block" },
                        "404": { "description": "Target case not found" },
                        "501": { "description": "Requested Deep Search capability unsupported by registered connectors" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/investigations/{investigation_id}": {
                "get": {
                    "summary": "Retrieve investigation details and findings preserving epistemic statuses",
                    "responses": {
                        "200": { "description": "Investigation and persisted findings" },
                        "404": { "description": "Investigation not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/findings": {
                "get": {
                    "summary": "List findings for a case preserving VERIFIED/OBSERVED/NOT_FOUND/RESTRICTED/UNAVAILABLE",
                    "responses": {
                        "200": { "description": "Case findings list" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/correlate": {
                "post": {
                    "summary": "Run cross-platform intelligence extraction and conservative correlation across case findings and verified vault snapshots",
                    "responses": {
                        "200": { "description": "Correlation summary metrics" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/entities": {
                "get": {
                    "summary": "List persisted case intelligence entities with redacted labels and bounded pagination",
                    "responses": {
                        "200": { "description": "Case intelligence entities" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/entities/{entity_id}": {
                "get": {
                    "summary": "Retrieve intelligence entity details, connected relationships, and related timeline events",
                    "responses": {
                        "200": { "description": "Intelligence entity detail" },
                        "404": { "description": "Entity or case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/relationships": {
                "get": {
                    "summary": "List case intelligence relationships filtered by review_state, classification, or unresolved conflicts",
                    "responses": {
                        "200": { "description": "Case intelligence relationships" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/relationships/{relationship_id}": {
                "get": {
                    "summary": "Retrieve relationship detail with endpoints, investigator review decisions, and correlation history",
                    "responses": {
                        "200": { "description": "Relationship detail" },
                        "404": { "description": "Relationship or case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/relationships/{relationship_id}/review": {
                "post": {
                    "summary": "Submit an optimistic-locked human review decision (SUGGESTED, ACCEPTED, REJECTED, NEEDS_REVIEW)",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ReviewRelationshipRequest" } } } },
                    "responses": {
                        "200": { "description": "Updated relationship with incremented version" },
                        "400": { "description": "Empty reason or invalid review_state" },
                        "404": { "description": "Relationship or case not found" },
                        "409": { "description": "Optimistic concurrency version conflict" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/intel/query": {
                "get": {
                    "summary": "Run structured cross-platform intelligence queries within a case",
                    "responses": {
                        "200": { "description": "Cross-platform query results" },
                        "400": { "description": "Unsupported query kind or missing query parameter" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/timeline": {
                "get": {
                    "summary": "Build unified chronological case timeline preserving unavailable timestamps and deletion vs missing distinctions",
                    "responses": {
                        "200": { "description": "Unified chronological case timeline" },
                        "404": { "description": "Target case not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/reports": {
                "post": {
                    "summary": "Generate and export a redacted report artifact (JSON/CSV/HTML) with SHA-256 checksum",
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/GenerateReportRequest" } } } },
                    "responses": {
                        "201": { "description": "Generated report artifact" },
                        "400": { "description": "Invalid report request or unsupported format" },
                        "404": { "description": "Case or investigation not found" }
                    }
                }
            },
            "/api/v1/cases/{case_id}/reports/{report_id}": {
                "get": {
                    "summary": "Retrieve a previously generated report artifact from the case report cache",
                    "responses": {
                        "200": { "description": "Generated report artifact" },
                        "404": { "description": "Report not found in case report cache" }
                    }
                }
            }
        }
    })
}
