//! Initial, well-scoped ANVIKSHA connector implementations.

pub mod evidence_import;
pub mod github;
pub mod nvd;
pub mod public_api;

pub use evidence_import::EvidenceImportConnector;
pub use github::{GitHubConnector, DEFAULT_GITHUB_API_BASE};
pub use nvd::{NvdConnector, DEFAULT_NVD_API_BASE};
pub use public_api::{PublicApiConfig, PublicJsonApiConnector};
