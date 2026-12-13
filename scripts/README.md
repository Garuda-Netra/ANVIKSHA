# ANVIKSHA Helper Scripts

Development and verification utilities for ANVIKSHA:

- `verify-postgres.sh` — Runs PostgreSQL runtime and migration (`0001`–`0004`) contract verification against `ANVIKSHA_TEST_POSTGRES_URL` or an ephemeral Docker PostgreSQL 16 container (`--ephemeral-docker`).

See [PostgreSQL Runtime Testing Guide](../docs/POSTGRES_TESTING.md) for usage instructions.
