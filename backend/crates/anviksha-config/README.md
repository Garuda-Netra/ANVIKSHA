# `anviksha-config`

Strongly typed runtime configuration management and secret-redaction primitives for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

## Purpose

`anviksha-config` loads, parses, and validates runtime settings from `ANVIKSHA_*` environment variables supplied by the host shell, container runtime, or `systemd` service unit. It never reads `.env` files directly, never invents missing credentials, and never silently substitutes development defaults when running in production mode.

---

## Supported Environment Variables

### Core, Server, Database, Storage & Logging

| Variable | Dev Default | Production Requirement | Description |
|---|---|---|---|
| `ANVIKSHA_ENV` | `development` | Required (`production`) or explicit mode | `development`, `test`, `staging`, `production` |
| `ANVIKSHA_SERVER_HOST` | `127.0.0.1` | Optional (defaults to `127.0.0.1`) | Bind IPv4/IPv6 literal or valid hostname (no scheme/port) |
| `ANVIKSHA_SERVER_PORT` | `8080` | Optional (defaults to `8080`) | TCP port `1..=65535` |
| `ANVIKSHA_DATABASE_URL` | `sqlite://./data/anviksha.db` | **Required** | `sqlite://...`, `postgres://...`, or `postgresql://...` (no `:memory:` or `CHANGE_ME` placeholders in production) |
| `ANVIKSHA_EVIDENCE_STORAGE_PATH` | `./data/evidence_vault` | **Required** | Immutable evidence vault directory (rejects empty paths, NUL bytes, and `..` traversal) |
| `ANVIKSHA_EVIDENCE_MAX_CAPTURE_BYTES` | `52428800` (50 MiB) | Optional | Max single raw payload capture size (`1 B ..= 2 GiB`) |
| `ANVIKSHA_LOG_LEVEL` | `info` | Optional (defaults to `info`) | `trace`, `debug`, `info`, `warn`, `error` |
| `ANVIKSHA_LOG_FORMAT` | `pretty` (dev) / `json` (prod) | Optional | `pretty` or `json` |
| `ANVIKSHA_PROXY_URL` | None | Optional | `http://`, `https://`, `socks5://`, or `socks5h://` outbound proxy URL |

### Optional Connector Credentials

All connector credentials are optional. Unset or empty (`""`) values leave the corresponding connector key as `None` (whitespace-only values are rejected as invalid).

- `ANVIKSHA_GITHUB_TOKEN`
- `ANVIKSHA_YOUTUBE_API_KEY`
- `ANVIKSHA_SHODAN_API_KEY`
- `ANVIKSHA_CENSYS_API_ID` & `ANVIKSHA_CENSYS_API_SECRET` *(must be configured as a pair)*
- `ANVIKSHA_VIRUSTOTAL_API_KEY`
- `ANVIKSHA_HIBP_API_KEY`
- `ANVIKSHA_NVD_API_KEY`

### Optional External OIDC Authentication Configuration

Leave unset to keep protected API endpoints fail-closed (`401 UNAUTHORIZED`). If any primary OIDC setting is supplied, `ANVIKSHA_OIDC_ISSUER_URL`, `ANVIKSHA_OIDC_AUDIENCE`, and `ANVIKSHA_OIDC_JWKS_URL` are all required (and **must use `https://` in production**):

- `ANVIKSHA_OIDC_ISSUER_URL`
- `ANVIKSHA_OIDC_AUDIENCE`
- `ANVIKSHA_OIDC_JWKS_URL`
- `ANVIKSHA_OIDC_DISCOVERY_URL` *(optional)*
- `ANVIKSHA_OIDC_ALLOWED_ALGS` *(defaults to `RS256,ES256`; never permits `none`)*
- `ANVIKSHA_OIDC_CLOCK_SKEW_SECS` *(defaults to `30`, max `300`)*
- `ANVIKSHA_OIDC_JWKS_CACHE_TTL_SECS` *(defaults to `300`, range `30..=86400`)*
- `ANVIKSHA_OIDC_JWKS_MAX_KEYS` *(defaults to `32`, max `256`)*
- `ANVIKSHA_OIDC_JWKS_MIN_REFRESH_SECS` *(defaults to `30`, range `5..=3600`)*

---

## Secret Handling

- Sensitive strings use `SecretString`, which **never implements `Display`** and prints `SecretString([REDACTED])` in `Debug`.
- `DatabaseConfig` and `ProxyConfig` redact embedded URL userinfo passwords in `Debug` and `redacted_url()`.
- `ConfigError` never echoes raw input strings or passwords in error variants.
- Authorized consumers must explicitly invoke `SecretString::expose_secret()`, `DatabaseConfig::expose_url()`, or `ProxyConfig::expose_url()` at the point of use and never log the returned slice.

---

## Example Development Configuration

```bash
export ANVIKSHA_ENV=development
export ANVIKSHA_LOG_LEVEL=debug
export ANVIKSHA_SERVER_HOST=127.0.0.1
export ANVIKSHA_SERVER_PORT=8080
export ANVIKSHA_DATABASE_URL=sqlite://./data/anviksha.db
export ANVIKSHA_EVIDENCE_STORAGE_PATH=./data/evidence_vault
```

*(Supply variables via your shell, container, or `systemd` `EnvironmentFile=` rather than expecting the binary to parse `.env`.)*

---

## Consuming `AppConfig` in Other Crates

- **Startup (`anviksha-api`, `anviksha-cli`):** Call `anviksha_config::load_from_process_env()` once at startup, log `config.redacted_summary()`, and pass `&AppConfig` (or specific sub-configs) down into subsystems.
- **Persistence (`anviksha-storage`):** Read `&config.database` (`backend()` and `expose_url()`).
- **Evidence Vault (`anviksha-evidence`):** Read `&config.storage` (`root_path()` and `max_capture_bytes()`).
- **Connectors (`anviksha-connectors`):** Read `&config.proxy` and `&config.credentials`, mapping missing optional keys cleanly to `UNAVAILABLE`.
- **Unit Testing:** Call `anviksha_config::load_from_pairs(...)` with local test maps instead of mutating process-wide environment variables.
