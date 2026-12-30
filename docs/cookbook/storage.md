# FastCert Storage and Certificate Publishing Contract

English · [中文](storage.zh.md) · [Cookbook](README.md)

FastCert separates **internal state persistence (`fastkit/objstore.Store`)** from **external PEM file publishing (`Publisher` / CLI export)**:

- **Internal state ledger (`objstore.Store`)**: persists certificate records, adopted certificate chains and private keys (`CertificateBundle`), archived bundle versions (default 20 per certificate), ACME accounts, crash-safe order checkpoints (`OrderCheckpoint`), and DNS credentials. This is the single source of truth.
- **External file publishing (`Publisher` / CLI `certExporter`)**: writes verified PEM materials to host directories for reverse proxies, external processes, or `tlsstore.ServingFileSource`. A deployment hook may publish a verified **candidate** before adoption; a later managed export uses the adopted bundle. File publication alone is not proof that a process loaded the certificate or that the Manager adopted it.

---

## 1. Internal State Storage (`fastkit/objstore`)

### Logical Collections (`objstore.Key.Kind`)

All `objstore.Store` backends share 10 logical kinds under `WithStoreScope` (default `objstore.DefaultScope`, defined in [`types.go`](../../types.go)):

| Kind | Constant | Key (`Name`) | Purpose |
| --- | --- | --- | --- |
| `certs` | `CollCerts` | `certID` | Certificate spec, issuance metadata, `CurrentGeneration`, and parsed `CertInfo` (`CertificateRecord`) |
| `bundles` | `CollBundles` | `certID` | Active adopted certificate payload: `generation`, `cert_url`, `leaf_pem`, `chain_pem`, `fullchain_pem`, `key_pem`, `info` (`CertificateBundle`) |
| `bundle_versions` | `CollBundleVersions` | `<certID>/<20-digit-gen>` | Archived adopted certificate bundle generations (default **20** per certificate via `DefaultMaxBundleVersions`, configurable via `WithMaxBundleVersions` or `Settings.History.MaxBundleVersions`; query with `ListBundleVersions` / `GetBundleVersion` and restore monotonically with `RollbackBundleVersion`) |
| `accounts` | `CollAccounts` | account key | ACME account registration metadata and private key |
| `operations` | `CollOperations` | `operationID` | Issuance/renewal runs, candidate bundles, and crash-recovery checkpoints (`Order.Ordering`, `Order.Finalizing`) |
| `http01` | `CollHTTP01` | token | HTTP-01 challenge responses |
| `tlsalpn01` | `CollTLSALPN01` | host / IP key | TLS-ALPN-01 challenge certificates |
| `fences` | `CollFences` | 128-bit SHA-256 hex | Optimistic CAS transaction serialization fences |
| `settings` | `CollSettings` | settings key | Global runtime, network stack, history retention, and DNS propagation settings |
| `dns_credentials` | `CollDNSCreds` | credential ID | Persisted DNS-01 provider credentials |

### 1.1 Backends & At-Rest Encryption (`fastkit/objstore`)

FastCert delegates persistence, WAL durability, encryption, and distributed leasing directly to [`github.com/fastabc/fastkit/objstore`](https://github.com/fastabc/fastkit) and [`store_tx.go`](../../store_tx.go):

- **`objstore/memory`** (`memory.New()`): default in-memory store for tests and ephemeral workloads.
- **`objstore/file`** (`file.Open(absDir, file.Options{})`): durable single-node storage combining an atomic checkpoint (`snapshot.fks`) with an append-only CRC32C binary WAL (`wal/`), enforcing a private `0700` non-symlink directory and an exclusive directory lock. Unconfirmed post-write durability errors (`objstore.ErrCommitUncertain`) are translated to `fastcert.ErrCommitPending`; callers must reconcile through the store before retrying.
- **`objstore/etcd`**: optional distributed HA store and `objstore.LeaseStore` for multi-replica deployments. `Manager` automatically discovers `objstore.LeaseStore` via `objstore.LeaseStoreOf(store)` (or accepts `WithLeaseStore`), and `WithWatchSync(true)` enables sub-second push synchronization via `objstore.Follow`.
- **Transparent AES-256-GCM Encryption (`objstore/encrypted.Wrap`)**: wrap any `objstore.Store` with `encrypted.Policy{Scope: ..., ProtectAll: true, Keys: keyRing}` backed by `cryptox.StaticKeyRing`, `cryptox.OpenFileKeyRing`, or `cryptox.CachedKeyRing`. Ciphertext AAD binds `(policy.Scope, Key.Scope, Key.Kind, Key.Name, KeyID)`, preventing cross-collection/cross-deployment replay while preserving zero-decryption `ListMeta` and online `encrypted.Rekey`.
- **Read-Only Diagnostics (`file.OpenReadOnly` / `objstore.NewReadOnly`)**: check for initialized file state with `file.HasStateWithOptions`, open non-locking snapshots concurrently with `file.OpenReadOnly` (even while an active writer holds the directory lock), and wrap any `objstore.Store` with `objstore.NewReadOnly` so every mutating and lease operation fails closed.

### 1.2 Archived Bundle Versions (Default 20)

Implemented in [`bundle_versions.go`](../../bundle_versions.go) and [`bundle_rollback.go`](../../bundle_rollback.go).

- Every adopted certificate generation is archived atomically alongside the active bundle in `CollBundleVersions` under `<certID>/<20-digit-generation>`.
- By default (`DefaultMaxBundleVersions = 20`), the 20 most recent generations per certificate are retained and older generations are pruned automatically. Tune per manager via `WithMaxBundleVersions(n)` (pass `0` to disable) or globally via `Settings.History.MaxBundleVersions`.
- `ListBundleVersions(ctx, certID)` returns summaries newest-first without private keys; `GetBundleVersion(ctx, certID, gen)` returns public certificate material only (use `ExportBundleVersionKey(ctx, certID, gen, actor)` for audited private-key retrieval); `RollbackBundleVersion(ctx, certID, gen, opts)` enforces fail-closed auditing, atomic `ExpectedConfigVersion` precondition checks, and lock-before-deploy `DeployHook`/`DeployReceipt` verification before promoting the historical bundle monotonically as `CurrentGeneration + 1`, updating SNI serving, and emitting a `certificate.rollback` audit event.
- With a deploy hook, the Manager checks ownership and expiry before the call and again before adoption. `Shutdown` cancels the rollback and waits for the hook and ledger cleanup. Hooks should honor cancellation. A lost commit response prompts a durable reread without another deployment. If deployment remains uncertain, the previous generation stays active. Reconcile the destination and history before using `ResetOperation` to abandon that operation.
- Deletion removes older archives in bounded transactions. The final transaction removes the current archive, certificate record and active bundle together. Background retention checks the scanned revision so a reused certificate ID cannot cause it to prune a replacement archive.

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
- **Allowlisted roots & ownership**: `allowedRoots` restricts destination paths; directories must be clean absolute paths owned by the operator and compliant with `fsx.OperatorManaged`. When run as `root` on Unix, both `VersionedPublisher` and `FlatPublisher` retain permission to write into a non-root service user's directory and automatically preserve that directory's `(uid, gid)` on created subdirectories and staged files. For versioned publication, the switch of `current` precedes the ownership update on that link.
- **No shell execution**: `Publish` accepts no reload command parameter; external process reloads stay outside the publisher.
- **Two-phase and monotonic promotions**: supports `Stage` → `Promote` → `Prune` as well as single-lock `Publish`; re-verifies the X.509 chain, fingerprint, and keypair from DER bytes, and rejects stale or lower-generation regressions.
- **Durability and retention**: if the switch of `current` is visible but updating its ownership or syncing the directory fails, `Promote` returns `ErrPublishPending` with `Durable=false`. Check `Current` and retry `Promote` with the same staged generation. Do not acknowledge a durable deployment, prune, or blindly roll back. After durable promotion, cleanup retains **`current` and its immediate predecessor**. Cleanup failure may leave older generations; inspect `PromoteResult.PruneError` and retry with the matching `Prune` receipt, not an arbitrary deletion.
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

- Strictly parses the bounded PEM certificate/key pair and verifies the presented chain validity and target domain. Requires actual operator-managed non-symlink destination directories. Under its per-domain lock, a retry with matching content and permissions skips rewriting the files but still syncs the destination directory. This lets it finish an earlier publish that renamed the files but failed its final directory sync.
- Stages and `fsync`s all files before renaming into place; rolls back previously renamed files from staged backups on a detected mid-commit failure. The separate renames are not a crash-atomic group; use the versioned publisher for atomic selection of a complete generation. Fresh versioned promotion rechecks certificate validity at promotion time.

### 2.3 CLI Export and Default Paths

Implemented in [`cmd/fastcert/internal/cli/config_schema.go`](../../cmd/fastcert/internal/cli/config_schema.go), [`config_flags.go`](../../cmd/fastcert/internal/cli/config_flags.go), [`config_loader.go`](../../cmd/fastcert/internal/cli/config_loader.go), [`manager.go`](../../cmd/fastcert/internal/cli/manager.go), [`output.go`](../../cmd/fastcert/internal/cli/output.go), and [`export_lego.go`](../../cmd/fastcert/internal/cli/export_lego.go).

- Default `--path` is `.fastcert`; the internal `objstore/file` state lives at `<path>/state/` (optionally wrapped with `objstore/encrypted` via `--state-key-file`, `--state-key-env`, or `--state-keyring-dir` + `--state-key-scope`).
- Export directory `--out` defaults to `--path` and supports `--layout lego|flat|versioned`:
  - **`lego` (CLI default)**: writes to `<out>/certificates/` (`0700`, wildcard `*` sanitized to `_`):
    - `<base>.crt` (`0644`, fullchain PEM)
    - `<base>.key` (`0600`, private key PEM)
    - `<base>.issuer.crt` (`0644`, optional issuer chain; removed when the new bundle has none)
    - `<base>.json` (`0644`, metadata including `domain`, `cert_id`, `certUrl`, `generation`, `sans`, `ips`, `key_type`, `issuer`, `not_before`, `not_after`, `sha256_fingerprint`)
    - Each file is replaced atomically within an owner-only directory; existing file backups are bounded, a conflicting slot owner or stale generation is rejected, and a detected write or directory-sync failure attempts rollback. Choose another layout for primary names ending with `.issuer`.
  - **`flat`** and **`versioned`**: delegate directly to `publisher.FlatPublisher` and `publisher.VersionedPublisher`.
- See [cmd/fastcert/README.md](../../cmd/fastcert/README.md) for CLI flags and export commands.

---

## 3. Embedded `https` Runtime and Disk Consumption

- **Embedded `https` ACME mode** ([`https/acme.go`](../../https/acme.go), [`https/acme_settings.go`](../../https/acme_settings.go)):
  - Requires absolute `StateDir` and `SealKeyFile` paths and holds an exclusive directory lock on `StateDir`.
  - Persists certificates only in the encrypted `objstore/file` state and updates in-memory TLS slots through `DeployHook` without exporting plaintext PEM files to disk.
- **Disk PEM consumer (`tlsstore.OpenServingFileSource`)** (`github.com/fastabc/fastkit/tlsstore`):
  - Consumes regular files in one directory (`CertPath` / `KeyPath`) or atomic `current -> versions/<id>` rotations under a stable `RootDir` managed by `VersionedPublisher`.
  - Polls and validates every 10 minutes by default; invalid replacements keep the last verified chain active until a chain member expires.

---

## 4. Operations, Backup, and Recovery

1. **Primary backup targets**:
   - Back up the `objstore` backend (`objstore/file` directory containing `snapshot.fks` + `wal/`, or `etcd` snapshot) together with the **`cryptox.KeyRing` master key(s)** (stored separately from the data backup).
   - Exported PEM directories (`lego`/`flat`/`versioned`) are derived artifacts and can be regenerated from adopted ledger bundles (`fastcert export` or publisher re-run).
2. **`objstore/file` backup consistency**:
   - Quiesce writers (or call `Compact()` / close the store) or use filesystem-level snapshots so `snapshot.fks` and `wal/` come from a consistent point in time.
3. **Encryption key custody**:
   - Wrap production stores with `objstore/encrypted.Wrap` (`ProtectAll: true`) using a 32-byte key stored in a KMS or restricted key file (`cryptox.OpenFileKeyRing` / `cryptox.StaticKeyRing`). Losing the active/historical key makes existing encrypted bundles, archived versions, ACME accounts, and DNS credentials unrecoverable.
4. **Permission baseline**:
   - Keep `objstore/file` roots, `versions/`, and publication directories operator-owned (`0700`); keep snapshots, WAL segments, and exported private keys `0600` (`0640` is accepted only where a consumer such as `tlsstore.ServingFileSource` explicitly uses a trusted service group).
