//! Evidence vault storage configuration and path safety validation.

use std::path::{Component, Path, PathBuf};

use crate::error::{ConfigError, ConfigResult};

pub const DEFAULT_EVIDENCE_STORAGE_PATH: &str = "./data/evidence_vault";
pub const DEFAULT_MAX_CAPTURE_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_ALLOWED_CAPTURE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Validated configuration for immutable evidence artifact storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceStorageConfig {
    root_path: PathBuf,
    max_capture_bytes: u64,
    explicitly_configured: bool,
}

impl EvidenceStorageConfig {
    /// Development default evidence vault location.
    pub fn development_default() -> Self {
        Self {
            root_path: PathBuf::from(DEFAULT_EVIDENCE_STORAGE_PATH),
            max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            explicitly_configured: false,
        }
    }

    /// Creates a validated evidence storage configuration from a user-supplied path.
    pub fn new(raw_path: impl AsRef<str>, max_capture_bytes: u64) -> ConfigResult<Self> {
        let trimmed = raw_path.as_ref().trim();
        validate_storage_path_str(trimmed, Some("ANVIKSHA_EVIDENCE_STORAGE_PATH"))?;
        validate_max_capture(max_capture_bytes)?;

        Ok(Self {
            root_path: PathBuf::from(trimmed),
            max_capture_bytes,
            explicitly_configured: true,
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub const fn max_capture_bytes(&self) -> u64 {
        self.max_capture_bytes
    }

    pub const fn is_explicitly_configured(&self) -> bool {
        self.explicitly_configured
    }

    /// Validates storage configuration, enforcing explicit non-default paths in production.
    pub fn validate(&self, is_production: bool) -> ConfigResult<()> {
        let raw = self.root_path.to_string_lossy();
        validate_storage_path_str(&raw, Some("ANVIKSHA_EVIDENCE_STORAGE_PATH"))?;
        validate_max_capture(self.max_capture_bytes)?;

        if is_production && !self.explicitly_configured {
            return Err(ConfigError::MissingRequired {
                field: "storage.root_path",
                env_var: "ANVIKSHA_EVIDENCE_STORAGE_PATH",
                context: "production environment",
            });
        }
        Ok(())
    }
}

fn validate_storage_path_str(raw: &str, env_var: Option<&'static str>) -> ConfigResult<()> {
    if raw.is_empty() {
        return Err(ConfigError::InvalidValue {
            field: "storage.root_path",
            env_var,
            reason: "evidence storage path cannot be empty",
        });
    }
    if raw.contains('\0') {
        return Err(ConfigError::InvalidValue {
            field: "storage.root_path",
            env_var,
            reason: "evidence storage path cannot contain NUL bytes",
        });
    }
    let path = Path::new(raw);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ConfigError::InvalidValue {
            field: "storage.root_path",
            env_var,
            reason: "evidence storage path must not contain parent traversal (`..`)",
        });
    }
    Ok(())
}

fn validate_max_capture(bytes: u64) -> ConfigResult<()> {
    if bytes == 0 || bytes > MAX_ALLOWED_CAPTURE_BYTES {
        return Err(ConfigError::InvalidValue {
            field: "storage.max_capture_bytes",
            env_var: Some("ANVIKSHA_EVIDENCE_MAX_CAPTURE_BYTES"),
            reason: "max capture bytes must be between 1 byte and 2 GiB",
        });
    }
    Ok(())
}
