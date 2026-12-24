# FastCert Storage and Certificate Publishing Contract

English · [中文](storage.zh.md) · [Cookbook](README.md)

FastCert separates **internal state persistence (`Store`)** from **external PEM file publishing (`Publisher` / CLI export)**:

- **Internal state ledger (`Store`)**: persists certificate records, adopted certificate chains and private keys (`CertificateBundle`), ACME accounts, crash-safe order checkpoints (`OrderCheckpoint`), and DNS credentials. This is the single source of truth.
- **External file publishing (`Publisher` / CLI `certExporter`)**: writes verified PEM materials to host directories for reverse proxies, external processes, or `tlsstore.ServingFileSource`. A deployment hook may publish a verified **candidate** before adoption; a later managed export uses the adopted bundle. File publication alone is not proof that a process loaded the certificate or that the Manager adopted it.

---

## 1. Internal State Storage (`Store`)

### Logical Collections

`FileStore`, `store/sql`, and `MemoryStore` share 9 logical collections (defined in [`types.go`](../../types.go)):

| Collection | Constant | Key (`id`) | Purpose |
| --- | --- | --- | --- |
| `certs` | `CollCerts` | `certID` | Certificate spec, issuance metadata, `CurrentGeneration`, and parsed `CertInfo` (`CertificateRecord`) |
| `bundles` | `CollBundles` | `certID` | Adopted certificate payload: `generation`, `cert_url`, `leaf_pem`, `chain_pem`, `fullchain_pem`, `key_pem`, `info` (`CertificateBundle`) |
| `accounts` | `CollAccounts` | account key | ACME account registration metadata and private key |
| `operations` | `CollOperations` | `operationID` | Issuance/renewal runs, candidate bundles, and crash-recovery checkpoints (`Order.Ordering`, `Order.Finalizing`) |
| `http01` | `CollHTTP01` | token | HTTP-01 challenge responses |
| `tlsalpn01` | `CollTLSALPN01` | host / IP key | TLS-ALPN-01 challenge certificates |
| `fences` | `CollFences` | 256 SHA-256 buckets | Concurrent write-transaction serialization fences |
| `settings` | `CollSettings` | settings key | Global runtime, network stack, and DNS propagation settings |
| `dns_credentials` | `CollDNSCreds` | credential ID | Persisted DNS-01 provider credentials |

### 1.1 Local Filesystem Store: `FileStore`

Implemented in [`store_file.go`](../../store_file.go) and [`store_file_journal.go`](../../store_file_journal.go).

#### Directory and File Layout

The root directory uses mode `0700` (and must satisfy `fsx.OperatorManaged`). Both collection directory names and record filenames are **lowercase hex-encoded**, and record files use mode `0600` (16 MiB max per envelope):

```text
<state_dir>/
├── .fastcert.lock                      # Exclusive lock file (OwnerOnly)
├── .fastcert-journal/                  # Multi-record redo journal (0700)
│   └── committed/manifest.json         # Committed transaction manifest (0600, 64 MiB max)
├── 6365727473/                         # hex("certs")
│   └── <hex(certID)>.json              # CertificateRecord envelope (0600)
├── 62756e646c6573/                     # hex("bundles")
│   └── <hex(certID)>.json              # CertificateBundle envelope (0600, includes private key)
└── ...                                 # Other collection directories
```

#### Record Envelope and At-Rest Encryption

Each `.json` file stores a `fileEnvelope`:

```json
{
  "collection": "bundles",
  "id": "example.com",
  "updated_at_ms": 1700000000000,
  "revision": 3,
  "encrypted": true,
  "ciphertext": "..."
}
```

- **With a `Sealer`** (for example [`SecretBoxSealer`](../../sealer_default.go), versioned AES-256-GCM): payloads are sealed into `ciphertext` with AEAD AAD bound to `fastcert_file/<len(collection)>:<collection>/<id>` to prevent cross-collection or cross-ID record swapping.
- **Without a `Sealer`**: raw payload bytes are stored in `plaintext` (Base64-encoded by JSON) with `encrypted: false`. Opening encrypted records without a `Sealer` fails explicitly rather than silently overwriting or resetting revisions.

#### Atomic Commits, Crash Recovery, and Read-Only Diagnostics

- Multi-record transactions seal and self-verify every mutated record, atomically commit `.fastcert-journal/committed/manifest.json` via `fsx.StageDir`, apply each record via `.record-<nonce>` (`0600`) + `fsync` + atomic rename, and then atomically retire and remove the journal entry.
- Every normal locked operation runs `recoverJournal` first to replay any pending committed manifest before reading or writing records.
- If a commit decision's durability or replay cannot be completed, `FileStore` returns `ErrCommitPending`. Callers must re-read through the store to reconcile state rather than treating it as rolled back or repeating external side effects.
- Older binaries that do not understand `.fastcert-journal` **must not** co-open or downgrade a store with pending recovery.
- Use `NewReadOnlyFileStore(dir, sealer)` for inspection/diagnosis: it never creates files, never replays journals, forbids mutations, and reports pending recovery as `ErrCommitPending`.

### 1.2 SQL Database Store: `store/sql`

Implemented in [`store/sql/schema.go`](../../store/sql/schema.go), [`store/sql/store.go`](../../store/sql/store.go), and [`store/sql/lease.go`](../../store/sql/lease.go).

- Built purely on standard-library `database/sql`, supporting `DialectSQLite` (default), `DialectPostgres`, and `DialectMySQL`. New MySQL ledger and lease tables use byte-exact `VARBINARY` keys rather than a case-insensitive text collation. `Migrate` creates missing tables, not a conversion of existing column types; verify any existing schema separately before using it.
- **Ledger table** (default `fastcert_ledger`, configurable via `WithTableName`):
  - Columns: `collection`, `id`, `ciphertext`, `updated_at_ms`, `revision`; primary key `(collection, id)`.
  - With a `Sealer`, values are AEAD-sealed with default AAD `<table>/<len(collection)>:<collection>/<id>` (overridable via `WithAADFunc`). Without a `Sealer`, values fall back to standard Base64 encoding (non-sensitive tests only).
  - Transactions serialize concurrent writers in-database by fencing into 256 SHA-256 buckets in `CollFences`.
- **Optional distributed lease table** (default `fastcert_ledger_leases`, created via `MigrateLeases` and used by `NewLeaser`):
  - Columns: `name` (primary key), `owner`, `expires_at_ms`, for multi-replica maintenance leadership. The physical `owner` column stores the per-acquisition lease token; the configured replica identity is reported by the lease object.

---

## 2. External PEM Publishing and Export

### 2.1 `publisher.VersionedPublisher` (Recommended for Production)

Implemented in [`publisher/versioned.go`](../../publisher/versioned.go).

```text
<baseDir>/<id>/                                               # 0700, constrained by allowedRoots
├── current -> versions/00000001-<SHA256FINGERPRINT>-<mode>   # Atomically switched relative symlink
└── versions/                                                 # 0700
    └── 00000001-<SHA256FINGERPRINT>-key/                     # mode is "public" or "key"
        ├── cert.pem                                          # 0644, leaf certificate
        ├── fullchain.pem                                     # 0644, full certificate chain
        ├── chain.pem                                         # 0644, intermediate chain (when present)
        └── privkey.pem                                       # 0600, written only when includeKey=true
```

Key guarantees and security boundaries:
- **Allowlisted roots**: `allowedRoots` restricts destination paths; directories must be clean absolute paths owned by the operator and compliant with `fsx.OperatorManaged`.
- **No shell execution**: `Publish` rejects any non-empty `reload_cmd`.
- **Two-phase and monotonic promotions**: supports `Stage` → `Promote` → `Prune` as well as single-lock `Publish`; re-verifies the X.509 chain, fingerprint, and keypair from DER bytes, and rejects stale or lower-generation regressions.
- **Durability and retention**: a post-rename directory sync error returns `ErrPublishPending` (reconcile `Current`/`Promote` rather than blindly rolling back). After durable promotion, cleanup retains **`current` and its immediate predecessor**. Cleanup failure may leave older generations; inspect `PromoteResult.PruneError` and retry with the matching `Prune` receipt, not an arbitrary deletion.
- **Audit gate**: when an `AuditHook` is configured, publication fails closed if the hook rejects the request.

### 2.2 `publisher.FlatPublisher` (Flat Directory Mirror)

Implemented in [`publisher/flat.go`](../../publisher/flat.go).

```text
<root>/
├── .export-<domain>.lock               # Per-domain export lock
└── <domain>/                           # 0750, wildcard * sanitized to _wildcard_
    ├── fullchain.pem                   # 0644
    ├── privkey.pem                     # 0600
    └── revision                        # 0644, SHA-256(certPEM || 0x00 || keyPEM)
```

- Strictly parses the bounded PEM certificate/key pair and verifies the presented chain validity and target domain. Requires actual operator-managed non-symlink destination directories. Under its per-domain lock, skips writes only when existing content and permissions already match.
- Stages and `fsync`s all files before renaming into place; rolls back previously renamed files from staged backups on a detected mid-commit failure. The separate renames are not a crash-atomic group; use the versioned publisher for atomic selection of a complete generation. Fresh versioned promotion rechecks certificate validity at promotion time.

### 2.3 CLI Export and Default Paths

Implemented in [`cmd/fastcert/internal/cli/config.go`](../../cmd/fastcert/internal/cli/config.go), [`manager.go`](../../cmd/fastcert/internal/cli/manager.go), and [`output.go`](../../cmd/fastcert/internal/cli/output.go).

- Default `--path` is `.fastcert`; the internal `FileStore` lives at `<path>/state/` (optionally encrypted via `--sealer-key-file` or `--sealer-key-env`).
- Export directory `--out` defaults to `--path` and supports `--layout lego|flat|versioned`:
  - **`lego` (CLI default)**: writes to `<out>/certificates/` (`0700`, wildcard `*` sanitized to `_`):
    - `<base>.crt` (`0644`, fullchain PEM)
    - `<base>.key` (`0600`, private key PEM)
    - `<base>.issuer.crt` (`0644`, intermediate chain when present)
    - `<base>.json` (`0644`, metadata including `domain`, `cert_id`, `certUrl`, `generation`, `sans`, `ips`, `key_type`, `issuer`, `not_before`, `not_after`, `sha256_fingerprint`)
  - **`flat`** and **`versioned`**: delegate directly to `publisher.FlatPublisher` and `publisher.VersionedPublisher`.
- See [cmd/fastcert/README.md](../../cmd/fastcert/README.md) for CLI flags and export commands.

---

## 3. Embedded `https` Runtime and Disk Consumption

- **Embedded `https` ACME mode** ([`https/acme.go`](../../https/acme.go), [`https/acme_settings.go`](../../https/acme_settings.go)):
  - Requires absolute `StateDir` and `SealKeyFile` paths and holds an exclusive directory lock on `StateDir`.
  - Persists certificates only in the encrypted `FileStore` and updates in-memory TLS slots through `DeployHook` without exporting plaintext PEM files to disk.
- **Disk PEM consumer (`tlsstore.OpenServingFileSource`)** ([`tlsstore/serving_file.go`](../../tlsstore/serving_file.go)):
  - Consumes regular files in one directory (`CertPath` / `KeyPath`) or atomic `current -> versions/<id>` rotations under a stable `RootDir` managed by `VersionedPublisher`.
  - Polls and validates every 10 minutes by default; invalid replacements keep the last verified chain active until a chain member expires.

---

## 4. Operations, Backup, and Recovery

1. **Primary backup targets**:
   - Back up the `Store` (`FileStore` directory or SQL ledger table) together with the **`Sealer` master key** (stored separately from the data backup).
   - Exported PEM directories (`lego`/`flat`/`versioned`) are derived artifacts and can be regenerated from adopted ledger bundles (`fastcert export` or publisher re-run).
2. **`FileStore` backup consistency**:
   - Quiesce writers or use filesystem-level snapshots so `.fastcert-journal/` and collection directories come from a consistent point in time.
3. **`Sealer` key custody**:
   - Enable `SecretBoxSealer` in production with a 32-byte key stored in a KMS or restricted key file. Losing the sealer key makes existing encrypted bundles, ACME accounts, and DNS credentials unrecoverable.
4. **Permission baseline**:
   - Keep `FileStore` roots, `versions/`, and publication directories operator-owned (`0700`); keep state records, journal manifests, and exported private keys `0600` (`0640` is accepted only where a consumer such as `tlsstore.ServingFileSource` explicitly uses a trusted service group).
