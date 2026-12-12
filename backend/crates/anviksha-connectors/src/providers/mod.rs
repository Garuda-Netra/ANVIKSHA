//! Initial, well-scoped ANVIKSHA connector implementations.

pub mod bluesky;
pub mod evidence_import;
pub mod github;
pub mod mastodon;
pub mod nvd;
pub mod public_api;
pub mod reddit;

pub use bluesky::{
    is_valid_atproto_did, is_valid_atproto_handle, is_valid_bluesky_search_input,
    BlueskyCollectionBounds, BlueskyConnector, BLUESKY_ALLOWED_API_HOSTS, BLUESKY_CONNECTOR_ID,
    DEFAULT_BLUESKY_PUBLIC_API_BASE,
};
pub use evidence_import::EvidenceImportConnector;
pub use github::{GitHubConnector, DEFAULT_GITHUB_API_BASE};
pub use mastodon::{
    is_valid_mastodon_search_input, MastodonCollectionBounds, MastodonConnector,
    MASTODON_CONNECTOR_ID,
};
pub use nvd::{NvdConnector, DEFAULT_NVD_API_BASE};
pub use public_api::{PublicApiConfig, PublicJsonApiConnector};
pub use reddit::{
    is_valid_reddit_search_input, RedditCollectionBounds, RedditConnector, DEFAULT_REDDIT_API_BASE,
    DEFAULT_REDDIT_AUTH_URL, REDDIT_CONNECTOR_ID,
};
