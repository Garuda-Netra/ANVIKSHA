//! Secure OS credential storage abstraction and trusted investigator session state.
//!
//! - Access, refresh, and ID tokens are wrapped in `SecretString`, redacted from all
//!   `Debug` output, and never written to plaintext files or logs.
//! - On Linux, `OsKeyringTokenStore` delegates persistence to Freedesktop Secret Service
//!   (`secret-tool`) over piped stdin so tokens never appear in process argv.
//! - When no OS keyring is available, persistence fails cleanly with
//!   [`CliError::SecureStorageUnavailable`] and refuses plaintext fallback.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::RwLock;

use anviksha_config::SecretString;
use anviksha_core::CaseId;
use serde::{Deserialize, Serialize};

use crate::error::{CliError, CliResult};

#[cfg(target_os = "linux")]
const KEYRING_SERVICE: &str = "anviksha-cli";

/// Trusted investigator identity returned by `GET /api/v1/auth/session`.
///
/// Never constructed from untrusted CLI flags or unverified token role claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInvestigatorIdentity {
    pub investigator_id: String,
    pub username: String,
    pub role: String,
    pub active: bool,
    pub authorized_case_ids: Vec<String>,
}

/// Token bundle wrapped with `SecretString` and secret-free `Debug`.
#[derive(Clone)]
pub struct StoredTokens {
    access_token: SecretString,
    refresh_token: Option<SecretString>,
    id_token: Option<SecretString>,
    expires_at_unix: u64,
    issuer: String,
    client_id: String,
}

impl fmt::Debug for StoredTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredTokens")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("expires_at_unix", &self.expires_at_unix)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl StoredTokens {
    pub fn try_new(
        access_token: &str,
        refresh_token: Option<&str>,
        id_token: Option<&str>,
        expires_at_unix: u64,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
    ) -> CliResult<Self> {
        let access =
            SecretString::new(access_token).map_err(|_| CliError::AuthenticationRequired {
                reason: "empty access token returned by identity provider".to_owned(),
            })?;
        let refresh = match refresh_token {
            Some(r) if !r.trim().is_empty() => {
                Some(
                    SecretString::new(r).map_err(|_| CliError::AuthenticationRequired {
                        reason: "invalid refresh token format".to_owned(),
                    })?,
                )
            }
            _ => None,
        };
        let id =
            match id_token {
                Some(tok) if !tok.trim().is_empty() => Some(SecretString::new(tok).map_err(
                    |_| CliError::AuthenticationRequired {
                        reason: "invalid ID token format".to_owned(),
                    },
                )?),
                _ => None,
            };

        Ok(Self {
            access_token: access,
            refresh_token: refresh,
            id_token: id,
            expires_at_unix,
            issuer: issuer.into(),
            client_id: client_id.into(),
        })
    }

    pub fn expose_access_token(&self) -> &str {
        self.access_token.expose_secret()
    }

    pub fn expose_refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_ref().map(SecretString::expose_secret)
    }

    pub fn expose_id_token(&self) -> Option<&str> {
        self.id_token.as_ref().map(SecretString::expose_secret)
    }

    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at_unix
    }
}

#[derive(Serialize, Deserialize)]
struct SerializedTokens {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_at_unix: u64,
    issuer: String,
    client_id: String,
}

impl SerializedTokens {
    fn from_tokens(tokens: &StoredTokens) -> Self {
        Self {
            access_token: tokens.expose_access_token().to_owned(),
            refresh_token: tokens.expose_refresh_token().map(ToOwned::to_owned),
            id_token: tokens.expose_id_token().map(ToOwned::to_owned),
            expires_at_unix: tokens.expires_at_unix(),
            issuer: tokens.issuer().to_owned(),
            client_id: tokens.client_id().to_owned(),
        }
    }

    fn into_tokens(self) -> CliResult<StoredTokens> {
        StoredTokens::try_new(
            &self.access_token,
            self.refresh_token.as_deref(),
            self.id_token.as_deref(),
            self.expires_at_unix,
            self.issuer,
            self.client_id,
        )
    }
}

/// Persistent or ephemeral token store contract (plaintext disk files are forbidden).
pub trait TokenStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn save(&self, account_key: &str, tokens: &StoredTokens) -> CliResult<()>;
    fn load(&self, account_key: &str) -> CliResult<Option<StoredTokens>>;
    fn clear(&self, account_key: &str) -> CliResult<()>;
}

/// Deterministic RAM-only store for unit tests or explicit non-persistent CLI sessions.
#[derive(Default)]
pub struct InMemoryTokenStore {
    entries: RwLock<BTreeMap<String, StoredTokens>>,
}

impl fmt::Debug for InMemoryTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryTokenStore")
            .field(
                "entry_count",
                &self.entries.read().map(|g| g.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl InMemoryTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl TokenStore for InMemoryTokenStore {
    fn backend_name(&self) -> &'static str {
        "in-memory-ephemeral"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn save(&self, account_key: &str, tokens: &StoredTokens) -> CliResult<()> {
        validate_account_key(account_key)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CliError::SecureStorageUnavailable {
                reason: "in-memory credential store lock poisoned".to_owned(),
            })?;
        guard.insert(account_key.to_owned(), tokens.clone());
        Ok(())
    }

    fn load(&self, account_key: &str) -> CliResult<Option<StoredTokens>> {
        validate_account_key(account_key)?;
        let guard = self
            .entries
            .read()
            .map_err(|_| CliError::SecureStorageUnavailable {
                reason: "in-memory credential store lock poisoned".to_owned(),
            })?;
        Ok(guard.get(account_key).cloned())
    }

    fn clear(&self, account_key: &str) -> CliResult<()> {
        validate_account_key(account_key)?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CliError::SecureStorageUnavailable {
                reason: "in-memory credential store lock poisoned".to_owned(),
            })?;
        guard.remove(account_key);
        Ok(())
    }
}

/// OS-native keyring credential store using Freedesktop Secret Service (`secret-tool`) on Linux.
///
/// Never stores tokens in plaintext files. Fails safely with [`CliError::SecureStorageUnavailable`]
/// when no supported OS keyring daemon or tool is present.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringTokenStore;

impl OsKeyringTokenStore {
    pub const fn new() -> Self {
        Self
    }

    #[cfg(target_os = "linux")]
    fn probe_linux_keyring() -> CliResult<()> {
        let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        if !has_dbus {
            return Err(CliError::SecureStorageUnavailable {
                reason: "Linux Secret Service unavailable (DBUS_SESSION_BUS_ADDRESS unset); refusing plaintext token storage".to_owned(),
            });
        }

        match Command::new("secret-tool")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) if status.success() => Ok(()),
            _ => Err(CliError::SecureStorageUnavailable {
                reason: "Freedesktop `secret-tool` keyring CLI is not installed or unavailable; install `libsecret-tools` or use interactive in-session auth without plaintext persistence".to_owned(),
            }),
        }
    }
}

impl TokenStore for OsKeyringTokenStore {
    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "linux-secret-service"
        }
        #[cfg(not(target_os = "linux"))]
        {
            "unsupported-os-keyring"
        }
    }

    fn is_available(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            Self::probe_linux_keyring().is_ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn save(&self, account_key: &str, tokens: &StoredTokens) -> CliResult<()> {
        validate_account_key(account_key)?;
        #[cfg(target_os = "linux")]
        {
            Self::probe_linux_keyring()?;
            let serialized =
                serde_json::to_vec(&SerializedTokens::from_tokens(tokens)).map_err(|_| {
                    CliError::SecureStorageUnavailable {
                        reason: "failed serializing session credentials for keyring".to_owned(),
                    }
                })?;

            let mut child = Command::new("secret-tool")
                .args([
                    "store",
                    "--label=ANVIKSHA CLI OIDC Session",
                    "service",
                    KEYRING_SERVICE,
                    "account",
                    account_key,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| CliError::SecureStorageUnavailable {
                    reason: "failed invoking `secret-tool` for OS credential store".to_owned(),
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&serialized);
            }

            let status = child
                .wait()
                .map_err(|_| CliError::SecureStorageUnavailable {
                    reason: "failed waiting for `secret-tool` credential store".to_owned(),
                })?;
            if status.success() {
                Ok(())
            } else {
                Err(CliError::SecureStorageUnavailable {
                    reason: "OS keyring refused storing session credentials (check unlocked keyring session)".to_owned(),
                })
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tokens;
            Err(CliError::SecureStorageUnavailable {
                reason: "OS keyring driver is only available on Linux Secret Service; refusing plaintext disk fallback".to_owned(),
            })
        }
    }

    fn load(&self, account_key: &str) -> CliResult<Option<StoredTokens>> {
        validate_account_key(account_key)?;
        #[cfg(target_os = "linux")]
        {
            Self::probe_linux_keyring()?;
            let out = Command::new("secret-tool")
                .args(["lookup", "service", KEYRING_SERVICE, "account", account_key])
                .stdin(Stdio::null())
                .output()
                .map_err(|_| CliError::SecureStorageUnavailable {
                    reason: "failed reading from `secret-tool` keyring".to_owned(),
                })?;

            if !out.status.success() || out.stdout.is_empty() {
                return Ok(None);
            }

            let parsed: SerializedTokens = serde_json::from_slice(&out.stdout).map_err(|_| {
                CliError::SecureStorageUnavailable {
                    reason: "stored keyring credential entry was unreadable; re-authenticate"
                        .to_owned(),
                }
            })?;
            parsed.into_tokens().map(Some)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(CliError::SecureStorageUnavailable {
                reason: "OS keyring driver is only available on Linux Secret Service; refusing plaintext disk fallback".to_owned(),
            })
        }
    }

    fn clear(&self, account_key: &str) -> CliResult<()> {
        validate_account_key(account_key)?;
        #[cfg(target_os = "linux")]
        {
            Self::probe_linux_keyring()?;
            let status = Command::new("secret-tool")
                .args(["clear", "service", KEYRING_SERVICE, "account", account_key])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|_| CliError::SecureStorageUnavailable {
                    reason: "failed clearing credential from `secret-tool`".to_owned(),
                })?;
            if status.success() {
                Ok(())
            } else {
                Err(CliError::SecureStorageUnavailable {
                    reason: "OS keyring returned non-zero status clearing credentials".to_owned(),
                })
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(CliError::SecureStorageUnavailable {
                reason: "OS keyring driver is only available on Linux Secret Service".to_owned(),
            })
        }
    }
}

/// Explicitly fails all operations; useful for testing degraded/unavailable keyring paths.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableTokenStore;

impl TokenStore for UnavailableTokenStore {
    fn backend_name(&self) -> &'static str {
        "unavailable"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn save(&self, _account_key: &str, _tokens: &StoredTokens) -> CliResult<()> {
        Err(CliError::SecureStorageUnavailable {
            reason: "no secure OS credential store is available; refusing plaintext file storage"
                .to_owned(),
        })
    }

    fn load(&self, _account_key: &str) -> CliResult<Option<StoredTokens>> {
        Err(CliError::SecureStorageUnavailable {
            reason: "no secure OS credential store is available".to_owned(),
        })
    }

    fn clear(&self, _account_key: &str) -> CliResult<()> {
        Err(CliError::SecureStorageUnavailable {
            reason: "no secure OS credential store is available".to_owned(),
        })
    }
}

/// Active authenticated CLI session metadata (never stores raw access tokens in `Debug`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvestigatorSession {
    pub account_key: String,
    pub issuer: String,
    pub client_id: String,
    pub expires_at_unix: u64,
    pub has_refresh_token: bool,
    pub trusted_identity: Option<TrustedInvestigatorIdentity>,
    pub active_case_id: Option<CaseId>,
}

impl InvestigatorSession {
    pub fn from_tokens(
        account_key: impl Into<String>,
        tokens: &StoredTokens,
        trusted_identity: Option<TrustedInvestigatorIdentity>,
    ) -> Self {
        Self {
            account_key: account_key.into(),
            issuer: tokens.issuer().to_owned(),
            client_id: tokens.client_id().to_owned(),
            expires_at_unix: tokens.expires_at_unix(),
            has_refresh_token: tokens.expose_refresh_token().is_some(),
            trusted_identity,
            active_case_id: None,
        }
    }

    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at_unix
    }
}

/// Derives a safe deterministic keyring lookup key from `(api_base_url, issuer, client_id)`.
pub fn derive_account_key(api_url: &str, issuer: &str, client_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(api_url.as_bytes());
    hasher.update(b"|");
    hasher.update(issuer.as_bytes());
    hasher.update(b"|");
    hasher.update(client_id.as_bytes());
    let digest = hasher.finalize();
    let hex_prefix: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("anviksha-{hex_prefix}")
}

fn validate_account_key(key: &str) -> CliResult<()> {
    if key.is_empty()
        || key.len() > 128
        || key.contains("..")
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@'))
    {
        return Err(CliError::InvalidInput {
            field: "account_key",
            reason: "invalid credential store account key format",
        });
    }
    Ok(())
}

pub fn current_unix_secs() -> CliResult<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CliError::AuthenticationRequired {
            reason: "system clock is before UNIX epoch".to_owned(),
        })
}
