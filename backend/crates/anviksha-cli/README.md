# `anviksha-cli`

Professional interactive and scriptable Rust terminal client for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Architecture Overview

- **`cli.rs`:** Clap v4 parser preserving the 4 main options (`interactive`, `normal-search`, `deep-search`, `advanced-search`, `settings`) plus scriptable `auth`, `cases`, and `intel` subcommands.
- **`menu.rs`:** Strict 4-option main menu (`Normal Search`, `Deep Search`, `Advanced Deep Search`, `Settings`) plus separate `Back` / `Exit`.
- **`config.rs` (`CliApiConfig`):** Validates `ANVIKSHA_API_URL`, OIDC client settings, timeouts, and HTTPS / dev-localhost transport rules; forbids `ANVIKSHA_OIDC_CLIENT_SECRET`.
- **`oidc_client.rs` (`OidcPkceClient`):** Standards-based OIDC Authorization Code Flow with `S256` PKCE, `127.0.0.1` loopback listener, `state` & `nonce` verification, JWKS-backed ID token verification, refresh (when issued), and explicit stateless-JWT logout semantics.
- **`token_store.rs` (`TokenStore`):** Wraps tokens in `SecretString` with redacted `Debug`. Uses Linux Freedesktop Secret Service (`secret-tool` over piped stdin) when available and refuses plaintext disk fallback (`CliError::SecureStorageUnavailable`) when unavailable.
- **`api_client.rs` (`AnvikshaApiClient`):** Authenticated `reqwest` + `rustls` client with automatic redirects disabled (`Policy::none()`), strict connect/request timeouts, streamed byte-size caps, standard JSON envelope parsing, `X-Request-Id` propagation, and zero bearer-token logging.
- **`backend.rs` (`CliBackend`):** Houses both `UnconfiguredCliBackend` (standalone) and `ApiCliBackend` (REST API + `BackendCapabilities` guards preventing silent scope downgrades).
- **`workflows.rs` & `settings.rs`:** Interactive and direct workflows enforcing explicit case selection, masked confirmation, distinct epistemic statuses, and redacted diagnostics.

---

## 2. API Connection & Environment Configuration

### Production Configuration (HTTPS Enforced)
```bash
export ANVIKSHA_ENV=production
export ANVIKSHA_API_URL=https://api.anviksha.example
export ANVIKSHA_OIDC_ISSUER_URL=https://idp.anviksha.example
export ANVIKSHA_OIDC_CLIENT_ID=anviksha-native-cli
export ANVIKSHA_OIDC_SCOPES="openid profile"
export ANVIKSHA_API_CONNECT_TIMEOUT_SECS=5
export ANVIKSHA_API_REQUEST_TIMEOUT_SECS=30
```

### Local Development Configuration (`http://127.0.0.1` Explicit Opt-In)
```bash
export ANVIKSHA_ENV=development
export ANVIKSHA_ALLOW_INSECURE_LOCALHOST_HTTP=true
export ANVIKSHA_API_URL=http://127.0.0.1:8080
export ANVIKSHA_OIDC_ISSUER_URL=http://127.0.0.1:9000
export ANVIKSHA_OIDC_CLIENT_ID=anviksha-native-cli
```

Remote `http://` URLs, embedded credentials (`user:pass@`), non-HTTP schemes, and `ANVIKSHA_OIDC_CLIENT_SECRET` are rejected cleanly at startup.

---

## 3. OIDC Client Registration & PKCE Flow

Register the CLI as a **public native OIDC client** (no client secret) with loopback redirect URIs allowed (`http://127.0.0.1/callback`, dynamic ephemeral ports permitted per RFC 8252).

1. CLI binds `127.0.0.1:<ephemeral_port>` exclusively on IPv4 loopback.
2. Generates CSPRNG `code_verifier` (`S256`), `state`, and `nonce` via `ring`.
3. Fetches & validates OP `.well-known/openid-configuration` (exact `issuer` match, redirects disabled).
4. Opens the system browser (`xdg-open` on Linux) or displays the URL safely without password prompts.
5. Verifies `state` in constant time on loopback callback, exchanges `code` + `code_verifier` (no client secret), validates `id_token` signature via OP `jwks_uri` (`iss`, `aud`, `exp`, `nbf`, `sub`, `nonce`), and queries `GET /api/v1/auth/session` so investigator ID, role, and authorized case IDs come strictly from the trusted API database.

---

## 4. Secure Token Storage & Logout Semantics

- **Linux (`OsKeyringTokenStore`):** Stores tokens inside Freedesktop Secret Service via `secret-tool` over stdin (`DBUS_SESSION_BUS_ADDRESS` required).
- **Unavailable Keyring:** Fails safely with `SecureStorageUnavailable` and never writes plaintext token files to disk. In interactive mode, users may opt into RAM-only session tokens.
- **Logout:** Clears local keyring and in-memory session state. Because `anviksha-api` verifies stateless OIDC JWTs until `exp`, ANVIKSHA explicitly reports that **server-side JWT revocation is not implemented**.

---

## 5. Workflows, Error Handling & Capability Boundaries

- **Case Management:** `anviksha cases list`, `show --id <CASE_ID>`, `create --id ... --code ... --title ...`, or via **Settings -> Case Management**. Search submission always requires an explicitly authorized case (`--case` in CLI mode or interactive case selection).
- **Option 1 — Normal Search:** Dispatches `POST /api/v1/cases/{case_id}/investigations` with `mode = "normal_search"` for `phone_number`, `email`, `username`, `profile_url`, and `post_url`; renders `investigation_id`, `request_id`, `connector_reports`, and findings preserving `VERIFIED`, `OBSERVED`, `NOT_FOUND`, `RESTRICTED`, and `UNAVAILABLE`.
- **Option 2 — Deep Search:** Checks `BackendCapabilities::deep_scope` and validates platform target compatibility before dispatch. Currently connects **Bluesky** (validated ATProto handles and `https://bsky.app` URLs), **Mastodon** (`https://<instance>/@<user>`, `/users/<user>`, status URLs on configured allowlisted instances, plus local usernames on the default instance), and **Reddit** (`https://www.reddit.com/user/<name>`, `/r/<subreddit>`, `/r/<sub>/comments/<id>` post URLs, and `[A-Za-z0-9_-]{3,20}` usernames when OAuth2 is enabled via `ANVIKSHA_REDDIT_*`) (`PublicPostsAndComments`, `EngagementInformation`, `PublicMediaReferences` references-only, `HistoricalActivity`) via `POST /api/v1/cases/{case_id}/deep-investigations`. Unsupported platforms (`example.org`, other social sites) and `EvidenceBackedTimeline` fail honestly with `UnsupportedCapability` and **never silently downgrade** to Normal Search. Settings also report `mastodon-public` and `reddit-public` operational diagnostics safely without leaking credentials.
- **Option 3 — Advanced Deep Search & Intelligence Review:** Checks `BackendCapabilities::advanced_scope`. Dispatches **Known CVE Intelligence** (`CVE-YYYY-NNNN` via NVD), and exposes persistent **Cross-Platform Correlation & Evidence-Backed Relationship Analysis** interactively inside Option 3 and via scriptable `anviksha intel <correlate|entities|entity|relationships|relationship|review|timeline|query>` commands (`POST /intel/correlate`, optimistic-locked `POST /intel/relationships/{id}/review`, `GET /timeline`, `GET /intel/query`). DNS/RDAP infrastructure and passive attack-surface connectors still fail honestly without substitution.
- **Option 4 — Settings:** Queries `GET /api/v1/health`, `session_status`, and (when authenticated) `GET /api/v1/deep-investigations/capabilities` to display redacted connector status, reachability, and bounded counters (`ok`, `fail`, `429`, `timeout`, `partial`) without exposing secrets or raw search targets. Remote `database_status` comes strictly from the API response; remote `evidence_storage_status` remains `NOT_EXPOSED` rather than inferring from local config. Partial Deep Search completions also surface `[PARTIAL COLLECTION: ...]` in execution summaries.
- **API Errors Handled:** `401`, `403`, `404`, `408`, `429`, `500`, transport timeouts, connection refused, `REDIRECT_BLOCKED`, and `RESPONSE_TOO_LARGE`.

---

## 6. Testing & Known Limitations

Run tests inside WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):
```bash
cargo test -p anviksha-cli
```

**Known Limitations:**
- Desktop keyring persistence requires an unlocked Freedesktop Secret Service (`secret-tool` + D-Bus session); headless environments must re-authenticate or use ephemeral interactive memory sessions.
- Refresh tokens are only supported when the configured OIDC provider issues one; otherwise expired sessions prompt for browser PKCE re-login.
- Unsupported platforms in Deep Search (`example.org`, unsupported social platforms) and unimplemented live DNS/RDAP/Shodan/Censys scopes fail closed rather than downgrading. Live `POST /deep-investigations` does not expose a standalone timeline connector (`anviksha intel timeline` / Option 3 views the persisted unified case timeline via `GET /api/v1/cases/{case_id}/timeline`).
