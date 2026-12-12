//! Standards-based OIDC Authorization Code Flow with PKCE (`S256`) for native CLI login.
//!
//! Security properties:
//! - Generates cryptographically random `code_verifier`, `state`, and `nonce` using `ring`.
//! - Binds loopback redirect listener exclusively to `127.0.0.1` on an ephemeral or configured port.
//! - Uses zero embedded client secrets (public native client PKCE only).
//! - Validates OP discovery endpoints, enforces HTTPS/dev-localhost policy, disables redirects,
//!   bounds all JSON responses, verifies ID token signatures via OP JWKS, and validates `iss`,
//!   `aud`, `exp`, `nbf`, `sub`, and `nonce`.
//! - Never asks for passwords in terminal prompts and never stores tokens in plaintext.

use std::fmt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::redirect::Policy;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use anviksha_config::SecretString;

use crate::config::{validate_endpoint_url, CliApiConfig};
use crate::error::{CliError, CliResult};
use crate::token_store::{current_unix_secs, derive_account_key, StoredTokens, TokenStore};

const MAX_OIDC_RESPONSE_BYTES: usize = 262_144; // 256 KiB
const MAX_CALLBACK_HTTP_BYTES: usize = 8192;
const DEFAULT_TOKEN_TTL_SECS: u64 = 3600;
const ALLOWED_ID_TOKEN_ALGS: [Algorithm; 6] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Discovery document subset validated from `{issuer}/.well-known/openid-configuration`.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponseDto {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct VerifiedIdTokenClaims {
    iss: String,
    sub: String,
    aud: AudClaim,
    #[serde(default)]
    azp: Option<String>,
    iat: u64,
    #[serde(default)]
    nonce: Option<String>,
    #[allow(dead_code)]
    exp: u64,
}

/// Cryptographically generated PKCE + OIDC state & nonce bundle (never leaks `code_verifier` in `Debug`).
#[derive(Clone)]
pub struct PkceAuthChallenge {
    code_verifier: SecretString,
    code_challenge: String,
    state: String,
    nonce: String,
}

impl fmt::Debug for PkceAuthChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceAuthChallenge")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge_method", &"S256")
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .finish()
    }
}

impl PkceAuthChallenge {
    pub fn generate() -> CliResult<Self> {
        let rng = SystemRandom::new();
        let mut verifier_bytes = [0u8; 32];
        let mut state_bytes = [0u8; 24];
        let mut nonce_bytes = [0u8; 24];

        rng.fill(&mut verifier_bytes)
            .and_then(|()| rng.fill(&mut state_bytes))
            .and_then(|()| rng.fill(&mut nonce_bytes))
            .map_err(|_| CliError::AuthenticationRequired {
                reason: "OS CSPRNG unavailable to generate PKCE verifier".to_owned(),
            })?;

        let verifier_raw = URL_SAFE_NO_PAD.encode(verifier_bytes);
        let challenge_digest = Sha256::digest(verifier_raw.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(challenge_digest);

        let code_verifier =
            SecretString::new(&verifier_raw).map_err(|_| CliError::AuthenticationRequired {
                reason: "failed constructing PKCE verifier".to_owned(),
            })?;

        Ok(Self {
            code_verifier,
            code_challenge,
            state: URL_SAFE_NO_PAD.encode(state_bytes),
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
        })
    }

    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn expose_verifier(&self) -> &str {
        self.code_verifier.expose_secret()
    }
}

/// Ephemeral localhost-only (`127.0.0.1`) loopback callback server.
pub struct LoopbackCallbackServer {
    listener: TcpListener,
    redirect_uri: String,
}

impl LoopbackCallbackServer {
    /// Binds exclusively to `127.0.0.1:<port>` (never `0.0.0.0` or external interfaces).
    pub async fn bind(port: u16) -> CliResult<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|_| {
            CliError::BackendUnavailable {
                reason: "failed binding localhost OIDC loopback callback port on 127.0.0.1"
                    .to_owned(),
            }
        })?;

        let local_addr = listener
            .local_addr()
            .map_err(|_| CliError::BackendUnavailable {
                reason: "failed inspecting bound loopback callback port".to_owned(),
            })?;

        Ok(Self {
            listener,
            redirect_uri: format!("http://127.0.0.1:{}/callback", local_addr.port()),
        })
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Waits for a single loopback HTTP callback, validates `state`, and extracts authorization `code`.
    pub async fn wait_for_code(self, expected_state: &str, timeout: Duration) -> CliResult<String> {
        let (mut stream, peer) = tokio::time::timeout(timeout, self.listener.accept())
            .await
            .map_err(|_| CliError::RequestTimeout {
                reason: "timed out waiting for OIDC browser login callback".to_owned(),
            })?
            .map_err(|_| CliError::AuthenticationRequired {
                reason: "loopback callback accept failed".to_owned(),
            })?;

        if !peer.ip().is_loopback() {
            return Err(CliError::AuthenticationRequired {
                reason: "rejected non-loopback connection on OIDC callback listener".to_owned(),
            });
        }

        let mut buf = [0u8; MAX_CALLBACK_HTTP_BYTES];
        let mut read_len = 0usize;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf[read_len..]))
                .await
                .map_err(|_| CliError::RequestTimeout {
                    reason: "loopback callback HTTP read timed out".to_owned(),
                })?
                .map_err(|_| CliError::AuthenticationRequired {
                    reason: "failed reading OIDC loopback callback request".to_owned(),
                })?;
            if n == 0 {
                break;
            }
            read_len += n;
            if buf[..read_len].windows(4).any(|w| w == b"\r\n\r\n")
                || read_len >= MAX_CALLBACK_HTTP_BYTES
            {
                break;
            }
        }

        let req_text = std::str::from_utf8(&buf[..read_len]).map_err(|_| {
            CliError::AuthenticationRequired {
                reason: "malformed non-UTF8 loopback callback request".to_owned(),
            }
        })?;

        let first_line = req_text.lines().next().unwrap_or_default();
        let mut line_parts = first_line.split_whitespace();
        let method = line_parts.next().unwrap_or_default();
        if method != "GET" {
            let _ = write_callback_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "ANVIKSHA OAuth callback accepts HTTP GET only.",
            )
            .await;
            return Err(CliError::AuthenticationRequired {
                reason: "rejected non-GET HTTP method on OIDC loopback callback".to_owned(),
            });
        }

        let target_path = line_parts
            .next()
            .ok_or_else(|| CliError::AuthenticationRequired {
                reason: "malformed HTTP request line in OIDC callback".to_owned(),
            })?;

        if target_path.contains('#') || !target_path.starts_with("/callback?") {
            let _ = write_callback_http_response(
                &mut stream,
                "400 Bad Request",
                "ANVIKSHA authentication error: invalid callback path or missing parameters.",
            )
            .await;
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC loopback callback used unexpected path or missing query parameters"
                    .to_owned(),
            });
        }

        let query = &target_path["/callback?".len()..];
        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut error_param: Option<String> = None;

        for pair in query.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| CliError::AuthenticationRequired {
                    reason: "malformed query parameter in OIDC callback".to_owned(),
                })?;
            let decoded_k = percent_decode_component(k)?;
            let decoded_v = percent_decode_component(v)?;
            match decoded_k.as_str() {
                "code" => {
                    if code.is_some() {
                        let _ = write_callback_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "ANVIKSHA authentication rejected: duplicate callback parameter.",
                        )
                        .await;
                        return Err(CliError::AuthenticationRequired {
                            reason: "rejected duplicate `code` parameter in OIDC callback"
                                .to_owned(),
                        });
                    }
                    code = Some(decoded_v);
                }
                "state" => {
                    if state.is_some() {
                        let _ = write_callback_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "ANVIKSHA authentication rejected: duplicate callback parameter.",
                        )
                        .await;
                        return Err(CliError::AuthenticationRequired {
                            reason: "rejected duplicate `state` parameter in OIDC callback"
                                .to_owned(),
                        });
                    }
                    state = Some(decoded_v);
                }
                "error" => {
                    if error_param.is_some() {
                        return Err(CliError::AuthenticationRequired {
                            reason: "rejected duplicate `error` parameter in OIDC callback"
                                .to_owned(),
                        });
                    }
                    error_param = Some(decoded_v);
                }
                _ => {}
            }
        }

        if let Some(err_code) = error_param {
            let _ = write_callback_http_response(
                &mut stream,
                "400 Bad Request",
                "ANVIKSHA authentication failed or was denied by the identity provider.",
            )
            .await;
            let safe_code: String = err_code
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .take(48)
                .collect();
            return Err(CliError::AuthenticationRequired {
                reason: format!("identity provider returned OAuth error `{safe_code}`"),
            });
        }

        let returned_state = match state {
            Some(s) if !s.is_empty() => s,
            _ => {
                let _ = write_callback_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "ANVIKSHA authentication rejected: missing OAuth state.",
                )
                .await;
                return Err(CliError::AuthenticationRequired {
                    reason: "OIDC callback missing required `state` parameter".to_owned(),
                });
            }
        };

        if !constant_time_eq(returned_state.as_bytes(), expected_state.as_bytes()) {
            let _ = write_callback_http_response(
                &mut stream,
                "400 Bad Request",
                "ANVIKSHA authentication rejected: OAuth state mismatch.",
            )
            .await;
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC callback `state` mismatch (possible CSRF attempt); login aborted"
                    .to_owned(),
            });
        }

        let auth_code = match code {
            Some(c) if !c.trim().is_empty() => c,
            _ => {
                let _ = write_callback_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "ANVIKSHA authentication failed: missing authorization code.",
                )
                .await;
                return Err(CliError::AuthenticationRequired {
                    reason: "OIDC callback did not contain an authorization `code`".to_owned(),
                });
            }
        };

        let _ = write_callback_http_response(
            &mut stream,
            "200 OK",
            "ANVIKSHA login completed. You may close this browser tab and return to the terminal.",
        )
        .await;

        Ok(auth_code)
    }
}

/// Outcome returned when logging out of the CLI session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutReport {
    pub local_credentials_cleared: bool,
    pub server_revocation_supported: bool,
    pub end_session_endpoint_hint: Option<String>,
    pub notice: String,
}

/// Standards-based OIDC PKCE native client.
pub struct OidcPkceClient {
    config: CliApiConfig,
    http: reqwest::Client,
    token_store: Arc<dyn TokenStore>,
}

impl fmt::Debug for OidcPkceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcPkceClient")
            .field("config", &self.config)
            .field("token_store", &self.token_store.backend_name())
            .finish()
    }
}

impl OidcPkceClient {
    pub fn new(config: CliApiConfig, token_store: Arc<dyn TokenStore>) -> CliResult<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(config.connect_timeout())
            .timeout(config.request_timeout())
            .build()
            .map_err(|_| CliError::BackendUnavailable {
                reason: "failed initializing OIDC HTTP client".to_owned(),
            })?;

        Ok(Self {
            config,
            http,
            token_store,
        })
    }

    pub fn token_store(&self) -> &dyn TokenStore {
        self.token_store.as_ref()
    }

    pub fn account_key(&self) -> CliResult<String> {
        let api_url = self
            .config
            .api_base_url()
            .ok_or_else(|| CliError::ConfigFailure("ANVIKSHA_API_URL is unset".to_owned()))?;
        let issuer = self.config.oidc_issuer_url().ok_or_else(|| {
            CliError::ConfigFailure("ANVIKSHA_OIDC_ISSUER_URL is unset".to_owned())
        })?;
        let client_id = self.config.oidc_client_id().ok_or_else(|| {
            CliError::ConfigFailure("ANVIKSHA_OIDC_CLIENT_ID is unset".to_owned())
        })?;
        Ok(derive_account_key(api_url, issuer, client_id))
    }

    /// Fetches and validates OP metadata from `{issuer}/.well-known/openid-configuration`.
    pub async fn discover_metadata(&self) -> CliResult<OidcProviderMetadata> {
        let issuer =
            self.config
                .oidc_issuer_url()
                .ok_or_else(|| CliError::AuthenticationRequired {
                    reason: "ANVIKSHA_OIDC_ISSUER_URL is not configured".to_owned(),
                })?;

        let discovery_url = format!("{issuer}/.well-known/openid-configuration");
        let bytes = self
            .get_bounded(&discovery_url, MAX_OIDC_RESPONSE_BYTES)
            .await?;
        let meta: OidcProviderMetadata =
            serde_json::from_slice(&bytes).map_err(|_| CliError::AuthenticationRequired {
                reason: "invalid OIDC discovery document returned by provider".to_owned(),
            })?;

        if meta.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC discovery document `issuer` mismatch with configured issuer URL"
                    .to_owned(),
            });
        }

        let env = self.config.environment();
        let allow_http = self.config.allow_insecure_localhost_http();
        let auth_ep = validate_endpoint_url(
            "OIDC authorization_endpoint",
            &meta.authorization_endpoint,
            env,
            allow_http,
        )?;
        let token_ep =
            validate_endpoint_url("OIDC token_endpoint", &meta.token_endpoint, env, allow_http)?;
        let jwks_uri = validate_endpoint_url("OIDC jwks_uri", &meta.jwks_uri, env, allow_http)?;
        let end_session = match meta.end_session_endpoint {
            Some(ref url) if !url.trim().is_empty() => Some(validate_endpoint_url(
                "OIDC end_session_endpoint",
                url,
                env,
                allow_http,
            )?),
            _ => None,
        };

        Ok(OidcProviderMetadata {
            issuer: meta.issuer.trim_end_matches('/').to_owned(),
            authorization_endpoint: auth_ep,
            token_endpoint: token_ep,
            jwks_uri,
            end_session_endpoint: end_session,
        })
    }

    /// Builds the standards-compliant PKCE `S256` authorization URL for a bound loopback callback.
    pub fn build_authorization_url(
        &self,
        metadata: &OidcProviderMetadata,
        redirect_uri: &str,
        pkce: &PkceAuthChallenge,
    ) -> CliResult<String> {
        let client_id =
            self.config
                .oidc_client_id()
                .ok_or_else(|| CliError::AuthenticationRequired {
                    reason: "ANVIKSHA_OIDC_CLIENT_ID is not configured".to_owned(),
                })?;
        let scopes = self.config.oidc_scopes().join(" ");

        Ok(format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            metadata.authorization_endpoint,
            percent_encode_component(client_id),
            percent_encode_component(redirect_uri),
            percent_encode_component(&scopes),
            percent_encode_component(pkce.state()),
            percent_encode_component(pkce.nonce()),
            percent_encode_component(pkce.code_challenge()),
        ))
    }

    /// Prepares discovery, PKCE challenge, loopback listener, and authorization URL.
    pub async fn prepare_browser_login(
        &self,
        persist_to_store: bool,
    ) -> CliResult<(
        OidcProviderMetadata,
        PkceAuthChallenge,
        LoopbackCallbackServer,
        String,
        bool,
    )> {
        if persist_to_store && !self.token_store.is_available() {
            return Err(CliError::SecureStorageUnavailable {
                reason: format!(
                    "token store `{}` is unavailable on this host; refusing plaintext credential persistence",
                    self.token_store.backend_name()
                ),
            });
        }

        let metadata = self.discover_metadata().await?;
        let pkce = PkceAuthChallenge::generate()?;
        let callback = LoopbackCallbackServer::bind(self.config.oidc_callback_port()).await?;
        let auth_url = self.build_authorization_url(&metadata, callback.redirect_uri(), &pkce)?;
        let browser_opened = try_open_system_browser(&auth_url);
        Ok((metadata, pkce, callback, auth_url, browser_opened))
    }

    /// Waits for loopback callback, validates state, exchanges authorization code, and persists tokens.
    pub async fn complete_browser_login(
        &self,
        metadata: OidcProviderMetadata,
        pkce: PkceAuthChallenge,
        callback: LoopbackCallbackServer,
        persist_to_store: bool,
    ) -> CliResult<StoredTokens> {
        let redirect_uri = callback.redirect_uri().to_owned();
        let code = callback
            .wait_for_code(pkce.state(), Duration::from_secs(180))
            .await?;

        self.exchange_authorization_code(&metadata, &code, &redirect_uri, &pkce, persist_to_store)
            .await
    }

    /// Executes full browser PKCE login against OP discovery, loopback callback, and JWKS validation.
    pub async fn login_interactive_browser(
        &self,
        persist_to_store: bool,
        on_auth_url: impl FnOnce(&str, bool) -> CliResult<()>,
    ) -> CliResult<StoredTokens> {
        let (metadata, pkce, callback, auth_url, browser_opened) =
            self.prepare_browser_login(persist_to_store).await?;
        on_auth_url(&auth_url, browser_opened)?;
        self.complete_browser_login(metadata, pkce, callback, persist_to_store)
            .await
    }

    /// Exchanges an authorization `code` + PKCE `code_verifier` (public client; NO client secret)
    /// and validates the returned ID token signature, `iss`, `aud`, `exp`, `nbf`, `sub`, and `nonce`.
    pub async fn exchange_authorization_code(
        &self,
        metadata: &OidcProviderMetadata,
        code: &str,
        redirect_uri: &str,
        pkce: &PkceAuthChallenge,
        persist_to_store: bool,
    ) -> CliResult<StoredTokens> {
        let client_id =
            self.config
                .oidc_client_id()
                .ok_or_else(|| CliError::AuthenticationRequired {
                    reason: "ANVIKSHA_OIDC_CLIENT_ID is not configured".to_owned(),
                })?;

        let form_body = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
            percent_encode_component(code),
            percent_encode_component(redirect_uri),
            percent_encode_component(client_id),
            percent_encode_component(pkce.expose_verifier()),
        );

        let dto = self
            .post_form_token(&metadata.token_endpoint, &form_body)
            .await?;

        let tokens = self
            .validate_token_response(metadata, client_id, dto, Some(pkce.nonce()), None)
            .await?;

        if persist_to_store {
            let key = self.account_key()?;
            self.token_store.save(&key, &tokens)?;
        }

        Ok(tokens)
    }

    /// Refreshes expired tokens ONLY if the provider previously issued a `refresh_token`.
    pub async fn refresh_tokens(
        &self,
        metadata: &OidcProviderMetadata,
        current: &StoredTokens,
        persist_to_store: bool,
    ) -> CliResult<StoredTokens> {
        let refresh_tok = current.expose_refresh_token().ok_or_else(|| {
            CliError::AuthenticationRequired {
                reason: "session expired and provider did not issue a refresh_token; re-authenticate via OIDC login".to_owned(),
            }
        })?;

        let client_id =
            self.config
                .oidc_client_id()
                .ok_or_else(|| CliError::AuthenticationRequired {
                    reason: "ANVIKSHA_OIDC_CLIENT_ID is not configured".to_owned(),
                })?;

        let form_body = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            percent_encode_component(refresh_tok),
            percent_encode_component(client_id),
        );

        let dto = self
            .post_form_token(&metadata.token_endpoint, &form_body)
            .await?;

        let expected_subject = current
            .expose_id_token()
            .and_then(extract_untrusted_sub_for_continuity);

        let tokens = self
            .validate_token_response(metadata, client_id, dto, None, expected_subject.as_deref())
            .await?;

        if persist_to_store {
            let key = self.account_key()?;
            self.token_store.save(&key, &tokens)?;
        }

        Ok(tokens)
    }

    /// Clears stored local credentials and returns honest logout status (never claims stateless JWT revocation).
    pub async fn logout(&self, check_op_metadata: bool) -> CliResult<LogoutReport> {
        let mut cleared = false;
        if let Ok(key) = self.account_key() {
            if self.token_store.is_available() {
                self.token_store.clear(&key)?;
                cleared = true;
            }
        }

        let end_session_hint = if check_op_metadata && self.config.is_oidc_configured() {
            self.discover_metadata()
                .await
                .ok()
                .and_then(|m| m.end_session_endpoint)
        } else {
            None
        };

        Ok(LogoutReport {
            local_credentials_cleared: cleared,
            server_revocation_supported: false,
            end_session_endpoint_hint: end_session_hint,
            notice: "Local CLI credentials cleared. Note: ANVIKSHA API validates stateless OIDC JWTs until their `exp`; server-side JWT revocation is not implemented.".to_owned(),
        })
    }

    async fn validate_token_response(
        &self,
        metadata: &OidcProviderMetadata,
        client_id: &str,
        dto: OAuthTokenResponseDto,
        expected_nonce: Option<&str>,
        expected_subject: Option<&str>,
    ) -> CliResult<StoredTokens> {
        if let Some(ref tt) = dto.token_type {
            if !tt.eq_ignore_ascii_case("bearer") {
                return Err(CliError::AuthenticationRequired {
                    reason: "OIDC token response returned unsupported non-Bearer token_type"
                        .to_owned(),
                });
            }
        }

        if dto.expires_in == Some(0) {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC token response contained invalid zero `expires_in`".to_owned(),
            });
        }

        let id_token_str =
            dto.id_token
                .as_deref()
                .ok_or_else(|| CliError::AuthenticationRequired {
                    reason: "OIDC provider token response omitted required `id_token`".to_owned(),
                })?;

        self.verify_id_token(
            metadata,
            client_id,
            id_token_str,
            expected_nonce,
            expected_subject,
        )
        .await?;

        let now = current_unix_secs()?;
        let ttl = dto
            .expires_in
            .unwrap_or(DEFAULT_TOKEN_TTL_SECS)
            .clamp(1, 86_400);
        StoredTokens::try_new(
            &dto.access_token,
            dto.refresh_token.as_deref(),
            dto.id_token.as_deref(),
            now.saturating_add(ttl),
            &metadata.issuer,
            client_id,
        )
    }

    async fn verify_id_token(
        &self,
        metadata: &OidcProviderMetadata,
        client_id: &str,
        id_token: &str,
        expected_nonce: Option<&str>,
        expected_subject: Option<&str>,
    ) -> CliResult<()> {
        let header = decode_header(id_token).map_err(|_| CliError::AuthenticationRequired {
            reason: "malformed OIDC id_token JWT header".to_owned(),
        })?;

        if header.jku.is_some() || header.x5u.is_some() || header.jwk.is_some() {
            return Err(CliError::AuthenticationRequired {
                reason: "rejected id_token containing untrusted jku/x5u/jwk header".to_owned(),
            });
        }

        if !ALLOWED_ID_TOKEN_ALGS.contains(&header.alg) {
            return Err(CliError::AuthenticationRequired {
                reason: "rejected id_token with disallowed signing algorithm".to_owned(),
            });
        }

        let kid = header
            .kid
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| CliError::AuthenticationRequired {
                reason: "OIDC id_token header missing required `kid`".to_owned(),
            })?;

        let jwks_bytes = self
            .get_bounded(&metadata.jwks_uri, MAX_OIDC_RESPONSE_BYTES)
            .await?;
        let jwk_set: JwkSet =
            serde_json::from_slice(&jwks_bytes).map_err(|_| CliError::AuthenticationRequired {
                reason: "invalid JWKS document returned by OIDC provider".to_owned(),
            })?;

        let jwk: &Jwk = jwk_set
            .keys
            .iter()
            .find(|k| k.common.key_id.as_deref().map(str::trim) == Some(kid))
            .ok_or_else(|| CliError::AuthenticationRequired {
                reason: "id_token `kid` not found in OIDC provider JWKS".to_owned(),
            })?;

        if let Some(jwk_alg) = jwk.common.key_algorithm {
            if !jwk_alg_matches(jwk_alg, header.alg) {
                return Err(CliError::AuthenticationRequired {
                    reason: "id_token algorithm does not match JWK key_algorithm".to_owned(),
                });
            }
        }

        let decoding_key =
            DecodingKey::from_jwk(jwk).map_err(|_| CliError::AuthenticationRequired {
                reason: "OIDC JWKS key material could not be parsed".to_owned(),
            })?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[metadata.issuer.as_str()]);
        validation.set_audience(&[client_id]);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 30;
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "iat"]);

        let decoded = decode::<VerifiedIdTokenClaims>(id_token, &decoding_key, &validation)
            .map_err(|_| CliError::AuthenticationRequired {
                reason: "OIDC id_token signature or claims validation failed".to_owned(),
            })?;

        if decoded.claims.iss != metadata.issuer {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC id_token exact `iss` validation failed".to_owned(),
            });
        }

        if decoded.claims.sub.trim().is_empty() {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC id_token `sub` claim cannot be empty".to_owned(),
            });
        }

        if let Some(prev_sub) = expected_subject {
            if decoded.claims.sub != prev_sub {
                return Err(CliError::AuthenticationRequired {
                    reason: "refreshed OIDC id_token `sub` does not match original session subject"
                        .to_owned(),
                });
            }
        }

        // Enforce OIDC Core 1.0 §2 & §3.1.3.7: bounded `iat` skew + `aud`/`azp` validation.
        let now = current_unix_secs()?;
        if decoded.claims.iat > now.saturating_add(30) {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC id_token `iat` claim is too far in the future".to_owned(),
            });
        }

        match &decoded.claims.aud {
            AudClaim::Single(aud) => {
                if aud != client_id {
                    return Err(CliError::AuthenticationRequired {
                        reason: "OIDC id_token `aud` claim does not match client_id".to_owned(),
                    });
                }
                if let Some(ref azp) = decoded.claims.azp {
                    if azp != client_id {
                        return Err(CliError::AuthenticationRequired {
                            reason: "OIDC id_token `azp` claim does not match client_id".to_owned(),
                        });
                    }
                }
            }
            AudClaim::Multiple(auds) => {
                if !auds.iter().any(|a| a == client_id) {
                    return Err(CliError::AuthenticationRequired {
                        reason: "OIDC id_token `aud` list does not contain client_id".to_owned(),
                    });
                }
                let azp = decoded.claims.azp.as_deref().ok_or_else(|| {
                    CliError::AuthenticationRequired {
                        reason:
                            "OIDC id_token with multiple audiences is missing required `azp` claim"
                                .to_owned(),
                    }
                })?;
                if azp != client_id {
                    return Err(CliError::AuthenticationRequired {
                        reason: "OIDC id_token `azp` claim does not match client_id".to_owned(),
                    });
                }
            }
        }

        if let Some(expected) = expected_nonce {
            let actual = decoded.claims.nonce.as_deref().ok_or_else(|| {
                CliError::AuthenticationRequired {
                    reason: "OIDC id_token missing expected `nonce` claim".to_owned(),
                }
            })?;
            if !constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(CliError::AuthenticationRequired {
                    reason: "OIDC id_token `nonce` validation failed".to_owned(),
                });
            }
        }

        Ok(())
    }

    async fn get_bounded(&self, url: &str, max_bytes: usize) -> CliResult<Vec<u8>> {
        let resp = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    CliError::RequestTimeout {
                        reason: "OIDC provider request timed out".to_owned(),
                    }
                } else {
                    CliError::BackendUnavailable {
                        reason: "OIDC identity provider endpoint unavailable".to_owned(),
                    }
                }
            })?;

        if resp.status().is_redirection() {
            return Err(CliError::AuthenticationRequired {
                reason: "rejected HTTP redirect from OIDC provider endpoint".to_owned(),
            });
        }
        if !resp.status().is_success() {
            return Err(CliError::AuthenticationRequired {
                reason: format!(
                    "OIDC provider returned HTTP {} error",
                    resp.status().as_u16()
                ),
            });
        }

        read_bounded_oidc_body(resp, max_bytes).await
    }

    async fn post_form_token(
        &self,
        url: &str,
        form_body: &str,
    ) -> CliResult<OAuthTokenResponseDto> {
        let resp = self
            .http
            .post(url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form_body.to_owned())
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    CliError::RequestTimeout {
                        reason: "OIDC token endpoint request timed out".to_owned(),
                    }
                } else {
                    CliError::BackendUnavailable {
                        reason: "OIDC token endpoint unreachable".to_owned(),
                    }
                }
            })?;

        if resp.status().is_redirection() {
            return Err(CliError::AuthenticationRequired {
                reason: "rejected HTTP redirect from OIDC token endpoint".to_owned(),
            });
        }

        if !resp.status().is_success() {
            return Err(CliError::AuthenticationRequired {
                reason: format!(
                    "OIDC token exchange rejected with HTTP {}",
                    resp.status().as_u16()
                ),
            });
        }

        let bytes = read_bounded_oidc_body(resp, MAX_OIDC_RESPONSE_BYTES).await?;
        serde_json::from_slice::<OAuthTokenResponseDto>(&bytes).map_err(|_| {
            CliError::AuthenticationRequired {
                reason: "malformed JSON returned by OIDC token endpoint".to_owned(),
            }
        })
    }
}

async fn read_bounded_oidc_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> CliResult<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC provider response exceeded maximum size limit".to_owned(),
            });
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| CliError::AuthenticationRequired {
            reason: "failed streaming response from OIDC provider".to_owned(),
        })?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CliError::AuthenticationRequired {
                reason: "OIDC provider response exceeded maximum byte limit".to_owned(),
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn write_callback_http_response(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>ANVIKSHA</title></head><body><h3>ANVIKSHA</h3><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn try_open_system_browser(url: &str) -> bool {
    if !url.starts_with("https://")
        && !url.starts_with("http://127.0.0.1")
        && !url.starts_with("http://localhost")
    {
        return false;
    }

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return false;
        }
        Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "windows")]
    {
        false // Windows `cmd /c start` parses `&` in query strings unless carefully escaped; fallback displays exact URL safely.
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_component(raw: &str) -> CliResult<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| {
                    CliError::AuthenticationRequired {
                        reason: "invalid percent encoding in callback query".to_owned(),
                    }
                })?;
                let val =
                    u8::from_str_radix(hex, 16).map_err(|_| CliError::AuthenticationRequired {
                        reason: "invalid hex escape in callback query".to_owned(),
                    })?;
                out.push(val);
                i += 3;
            }
            b'%' => {
                return Err(CliError::AuthenticationRequired {
                    reason: "truncated percent escape in callback query".to_owned(),
                });
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| CliError::AuthenticationRequired {
        reason: "non-UTF8 query parameter in callback".to_owned(),
    })
}

const fn jwk_alg_matches(jwk_alg: KeyAlgorithm, alg: Algorithm) -> bool {
    matches!(
        (jwk_alg, alg),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_untrusted_sub_for_continuity(id_token: &str) -> Option<String> {
    let payload_b64 = id_token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("sub")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
}
