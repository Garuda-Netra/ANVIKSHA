# `anviksha-evidence`

Forensic evidence vault, streaming SHA-256 integrity verification, typed provenance, and append-oriented Chain-of-Custody models for **ANVIKSHA (अन्वीक्षा)** — *The Eye of Intelligence*.

---

## 1. Evidence Vault Architecture & Storage Layout

`EvidenceVault` manages immutable artifact files on disk inside the configured `EvidenceStorageConfig::root_path()`, keeping raw bytes strictly outside SQL databases while indexing metadata in `anviksha-storage::EvidenceMetadataRepository`.

```text
<evidence_root>/
├── cases/
│   └── <case_id>/
│       └── objects/
│           └── <evidence_id>.evd    # Sealed read-only object (0440 on Unix)
├── tmp/                             # Exclusive staging files (.staging_*.part, 0600)
└── quarantine/
    └── <evidence_id>.evd.quarantine # Unindexed objects if DB persistence fails (0400)
```

- Vault paths are constructed solely from validated internal `CaseId` and `EvidenceId` identifiers—user-supplied filenames are stored only as sanitized `OriginalFilename` metadata.
- Entire files are never buffered in RAM; ingestion, verification, and export stream in 64 KiB chunks.

---

## 2. SHA-256 Integrity Process

- `compute_sha256_streaming` and `copy_and_hash_streaming` compute normalized 64-character lowercase hexadecimal SHA-256 digests directly from streamed bytes (`sha2`).
- `EmptyPayloadPolicy` rejects 0-byte payloads by default unless explicitly opted in.
- `EvidenceVault::verify_integrity` re-hashes stored object bytes and returns explicit `VerificationStatus`:
  - `Verified` — stored file bytes matched the recorded digest and length.
  - `Mismatch` — stored file differed from expected digest; the vault **never** modifies stored evidence to force a match.
  - `Unavailable` — payload was never captured or the object file is missing.

> **Important Distinction:** A matching SHA-256 hash proves only that the stored bytes have remained unchanged since ingestion into the vault. It does **not** by itself prove that the source data was originally authentic, unaltered prior to collection, or legally admissible.

---

## 3. Provenance Model

`EvidenceProvenance` records:
- `evidence_id`, `case_id`, `original_filename` (metadata only), `media_type`
- `source_locator` (`Option<SourceLocator>`), `collected_at` (UTC), `source_timestamp` (`Available` with timezone/raw text or explicit `Unavailable`)
- `collector_id`, `collection_method`, `origin` (`EvidenceSourceOrigin` distinguishing public OSINT from authorized private/investigator sources)
- `sha256`, `byte_len`, `storage_ref` (`VaultStorageRef`), and validated secret-free `notes`.

---

## 4. Chain-of-Custody Event Model

`CustodyLedger` appends immutable `CustodyEvent` records (`EvidenceCreated`, `EvidenceVerified`, `EvidenceAccessed`, `EvidenceExported`, `EvidenceIntegrityFailed`), linking `previous_event_id`, enforcing chronological ordering, and rejecting credential/raw-payload metadata keys.

- Verification (`EvidenceVerified`) and inspection (`EvidenceAccessed`) emit distinct events.
- No update or delete APIs are exposed on `CustodyLedger`.
- **Limitation:** Custody events are currently in-memory append-oriented records; persistent cryptographic hash-chaining across storage is deferred to future stages.

---

## 5. Ingestion, Retrieval, Export & Authorization Boundary

1. **Ingestion (`ingest_stream`):** Validates spec -> writes exclusive temp file (`tmp/`) while streaming SHA-256 -> hard-links atomically to `objects/<id>.evd` (`0440`) without overwriting -> persists `EvidenceMetadataRecord`. If DB persistence fails, the file is quarantined (`quarantine/`) and `FileDisposition::Quarantined` is reported explicitly.
2. **Controlled Read (`open_controlled_read`):** Verifies SHA-256 first, records `EvidenceVerified` + `EvidenceAccessed`, and returns a read-only `ControlledEvidenceReader`.
3. **Export (`export_evidence`):** Requires callers to supply `AccessContext` + `PolicyEngine` from `anviksha-security` (`Permission::EvidenceExport` + case authorization), rejects `..` traversal/symlinks/existing destinations, verifies SHA-256 before copying, and records `EvidenceExported`.

---

## 6. Filesystem Security & Limitations

- Rejects `..` path traversal, NUL bytes, symlinked vault roots/objects/destinations, and non-regular files.
- Uses `OpenOptions::create_new(true)` and `fs::hard_link` to prevent silent overwrites without requiring root privileges.
- **Limitation:** POSIX permissions (`0750` / `0440` / `0400`) and Unix symlink protections apply on Linux/Unix targets; Windows hosts use read-only attributes where applicable. Kernel-level TOCTOU between `symlink_metadata` and `open` is minimized by canonicalizing parent/target within the vault root, though `openat2(..., RESOLVE_NO_SYMLINKS)` is Linux-specific and not yet used in pure `std`.

---

## 7. Running Tests

Inside WSL2 Ubuntu (`/mnt/d/ANVIKSHA/backend`):
```bash
cargo test -p anviksha-evidence
```
