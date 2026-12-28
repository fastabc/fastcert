# FastCert changelog

[Release qualification](#release-qualification)

## [v0.3.5] — unreleased

### SDK

- The optional x/crypto ACME issuer is now `github.com/fastabc/fastcert/issuer/acmex` (package `acmex`); the new module path requires its own SDK tag. No alias or historical tag is moved.
- Hosts can atomically seed settings with `Manager.InitializeSettings` and resolve rollback sources explicitly via `DeployRequest.RollbackSource`. `httpapi.Routes()` exposes the management handler's actual registry and baseline actions without granting access or enabling private forwarding.

- Added validated public certificate labels, conditional label replacement and exact list filtering. Deployment hooks receive current labels, a lifecycle trigger and an explicit rollback flag. Routing changes follow the existing deployment conflict and reconciliation rules.
- Added `https.ModeExternal` and `https.NewManagerSource` for strict multi-origin serving from an existing Manager. The host membership method is now `Origins.AllowsHost` (previously `HasHost`). Host-trusted hostname-to-record bindings use the exact adopted certificate, never another record with an overlapping SAN. Default HTTPS builds exclude the FastCert root, ACME issuers and DNS drivers.
- Updated the FastKit dependency to v0.3.5 and refreshed DNS and ACME dependencies. The root stays at Go 1.25.5; DNS propagation and libdns adapters (including the cloud drivers) now require Go 1.26.0 because the latest miekg/dns and Oracle Cloud adapter require it. External SDKs remain isolated from the root.

- Certificate management now lives in `fastcert/httpapi`. History and SSE share `/certificates/{id}/operations/{operationId}` and `operation_id`; details use `last_operation_id` and `last_operation_state`. The existing `certificates.runs` authorization grant is unchanged. Stored records retain their operation identity and retention policy on upgrade.
- The Manager distinguishes `UpsertCertificate`, `GetCertificateRecord`, `ListCertificateRecords` and version-conditional mutations. TLS `GetCertificate` is unchanged. Register descriptor and factory together with `RegisterDNSProvider`, or register either explicitly.
- **Release review:** require current deployment ownership and a valid receipt before adopting rollback; retain unresolved deployment/order state until explicit reconciliation, validate archived generation identity, isolate deployment hook material, and avoid duplicate IP SANs on transaction retries.
- **DNS and ACME correctness:** honor propagation cancellation, retry stale authoritative nameservers, reject invalid options, typed-nil providers and ambiguous credentials. Both issuers share a pure issuance-profile resolver, prevalidate orders and propagate account/challenge failures. Environment-only lego factories explicitly reject supplied credential maps.
- **Cloud DNS:** direct and registered factories share credential validation; Google Cloud DNS accepts service-account JSON or host ADC, bridges the upstream file-only option with a short-lived private file per synchronous operation, and rejects host paths in managed credentials. Route53/OCI reject invalid values rather than silently using defaults.
- **HTTP contract:** EAB authorization is bound to the actual certificate ID and unset operation timestamps are omitted. FastUI plugin-cert consumes the current API.
- **Transitive dependency security:** updated x/net v0.65.0, Google API v0.319.0, gRPC v1.86.0 and OpenTelemetry v1.48.0 (HTTP instrumentation v0.73.0) in the isolated dependency closures; root stays Go 1.25.5 with FastKit as its only dependency.

### CLI

- Updated the configuration dependency to FastConf v1.11.0, alongside FastKit v0.3.5. Use explicit directory-discovery disablement and reject invalid explicit config/env-file paths. Pending TLS handshakes cancel on shutdown; Google service-account CLI file input is read via protected-file policy and stored as JSON, not a path. Reject unknown commands, extra operands and conflicting renewal identifiers while preserving supported flag ordering and explicit positional renewal targets.
- Certificate inspection JSON uses `operations` for its history list; the `fastcert run` verb is unchanged.
- With the same-version SDK, JSON certificate views include public labels and updates preserve them. Labels are managed through the SDK or Web API.

## [v0.3.0] — release candidate (not yet published)

### SDK

- **FastKit v0.3.2 & unified `objstore` / `tlsstore` architecture**: upgraded all 15 Go modules to `github.com/fastabc/fastkit v0.3.2`; removed the public `github.com/fastabc/fastcert/tlsstore` import path; embedders that use these helpers must import `github.com/fastabc/fastkit/tlsstore` instead; migrated read-only diagnostics from `fastcert.NewReadOnlyStore` and `snapshot.json` checks to `file.HasStateWithOptions`, non-locking `file.OpenReadOnly`, and `objstore.NewReadOnly`; added `WithWatchSync(bool)` for sub-second push synchronization via `objstore.Follow` with expiry-driven wakeups.
- **Core reliability & crash-safe invariants**: guarded `assertOwnership` reads with `withReadCheck`, fenced certificate deletion and bundle-version pruning via `tx.DeleteFence` with bounded `maxBatchDeletes`, scoped maintenance leases with native `m.store.Fenced`, switched `Refresh` to a single consistent `Store.View` + `objstore.SortObjectMeta`, made `WithPublishedBundle` read-only via `Store.View` + `CheckOnly`, hardened `RollbackBundleVersion` with fail-closed audit, atomic `ExpectedConfigVersion`, and lock-before-deploy `DeployHook`/`DeployReceipt` validation, added audited `ExportBundleVersionKey`, fixed HTTP-01/TLS-ALPN-01 challenge clock/expiry edges, validated `RecursiveNameservers` consistently across settings and `dns/prop`, and made self-signed bootstrap idempotent.
- **Gateway TLS, On-Demand & Publisher**: added `Manager.IssueOnDemand` (`OnDemandTemplate`, `OnDemandCertID`); rewrote `tlsstore.InstallACMEHandshake` via `GetConfigForClient` with an isolated mTLS-safe ACME challenge `tls.Config`; added `SlotOptions.TrustRoots`, `VerifyPolicy.AllowAnyServerName`, and `ServingFileOptions.AllowAnyServerName`; unified `TicketKeySource.Reload(ctx)` with `fsx.ReadProtectedFile` and `cryptox.DecodeKey32`; removed `VersionedPublisher.Publish`'s 5th `reloadCmd` parameter and `DeployConfig.ReloadCmd`; preserved non-root target directory `(uid, gid)` ownership when `VersionedPublisher` or `FlatPublisher` runs as `root` on Unix (fail-closed if `Stat_t` is unavailable); unified `https` ACME helpers onto `tlsstore.InstallACMEHandshake`, `fsx.CheckOwner`, `cryptox.ReadKey32File`, and `jsonx.DecodeBytes`.
- **Management API & SPI cleanup**: removed unused SPIs (`BatchGetter`, `DNSClientConfigurer`, `DNSConnectivityTester`, `NetworkStackIssuer`); simplified `dns/lego.WrapChallengeProvider(p) (DNSProvider, error)`; fixed EAB Base64 padding in `issuer/lego`; removed `webapi.Config.AuditHook` in favor of unified `Manager.EmitAudit` (`WithAuditHook`); added `webapi.Action*` constants, `webapi.AllActions()`, `webapi.ErrStepUpTOTPRequired`, and bundle-version endpoints (`GET /certificates/{id}/versions`, `GET /certificates/{id}/versions/{generation}/bundle`, `POST /certificates/{id}/versions/{generation}/rollback`); aligned `POST /certificates/{id}/cancel` to `operation_id`.
- **Publish recovery**: a retry with unchanged flat PEM files re-syncs the destination directory. Versioned promotion reports `ErrPublishPending` and `Durable=false` if applying the inherited owner or syncing the selected link fails after it becomes visible. Reconcile the same generation before acknowledging deployment.
- **v0.3.0 review fixes**: guarded serving-view reconciliation against stale snapshots and isolated damaged records; kept template EAB settings during on-demand issuance; verified run identity during history and recovery; finalized SSE streams on broker shutdown and supported standard host middleware. HTTPS deployment receipts and persisted generations are validated before adoption. FastUI plugin-cert (separate repository) now handles custom CA directory replacement, EAB preflight, and DNS provider selection against the actual Web API.
- **Release process**: during development, historical API compatibility is an explicit optional diagnostic, not a CI or release gate; no historical compatibility shims. Current contracts and consumer/release-integrity checks remain mandatory. Repository tooling uses one module inventory and separates local checkout, isolated candidate and published-source verification; future SDK releases use one approved source commit for every SDK module (see [tooling and release guide](tools/README.md)).

### CLI

- **State encryption & key rotation**: replaced `--sealer-key-env` / `--sealer-key-file` with `--state-key-env`, `--state-key-file` (0400/0600 non-zero 32-byte raw/hex/base64 via `cryptox.ReadKey32File`), `--state-keyring-dir` (`cryptox.OpenFileKeyRing` multi-key rotation), and `--state-key-scope`.
- **Bundle versions & read-only operations**: added `fastcert versions [id]` and `fastcert rollback <id> <generation>` subcommands; switched `fastcert export` (alongside `list`, `inspect`, `env`, `preflight`, `dns cred list`) to non-locking read-only state inspection (`file.OpenReadOnly`) so reads and exports run safely alongside an active writer.
- **Hardening**: added startup `Recover(ctx)` before `run`/`renew`, bounded TLS-ALPN-01 server concurrency (32-slot semaphore + `WaitGroup`), hardened `lego` export with `fsx.AcquireLockContext` + backup rollback + `fsx.SyncDir`, and enforced `fsx.ReadProtectedFile` on GCP service account key files.
- **Review fixes**: propagate CA account registration errors from lego, permit delay-only DNS propagation without unused recursive resolvers, and require explicit interactive confirmation for manual DNS rather than treating EOF as consent.
- **Release packaging**: release preparation uses an explicit 12-archive Full/Lite matrix and verifies the exact `SHA256SUMS` set before publication.

## v0.2.0 — 2026-12-24

Changes since the root tag `v0.1.0`. The [root SDK](https://github.com/fastabc/fastcert/releases/tag/v0.2.0), all 12 nested SDK modules, and the [CLI](https://github.com/fastabc/fastcert/releases/tag/cmd/fastcert/v0.2.0) are published at their own immutable `v0.2.0` versions. The 12 CLI archives and checksum file are built and published by the separate release workflow.

- **Embedded HTTPS** supports multiple origins, explicit host mappings, proxy and PEM configurations, and optional ACME and DNS builds. [HTTPS integration](https/README.md) covers each mode.
- **PEM rotation** adds `tlsstore.OpenServingFileSource` with initial validation, a 10-minute default polling interval and host overrides. A failed rotation keeps the last verified chain until its validity window ends. The default for the existing `FileWatcher` also changes from 5 seconds to 10 minutes. Set `FileWatcherOptions.Interval` explicitly to keep a shorter interval.
- **Issuance and recovery** add fenced operations, reconciliation of interrupted work, candidate checks on deployment retries, FileStore journal replay, and retry tracking for eligible DNS cleanup.
- **Management** adds conditional writes, durable run outcomes over SSE, DNS provider field descriptions and host-defined publication targets. Private-key publication requires separate authorization and step-up approval. CLI and HTTP share read-only projections.
- **Configuration** — Review `enabled` and `auto_renew` before enabling background renewal. Update management clients to use the current version with `If-Match` for conditional edits and deletes, and identify the specific operation when resetting or cancelling a run. Configure named server targets in the host. A publish receipt confirms file placement only.
- **Candidate follow-up** keeps a single recoverable owner of draft/candidate material, honors ACME polling hints within the available budget and retains ambiguous finalization evidence until reconciliation/reset, closes owned idle transports, and validates CA selectors and DNS timing before writing settings. Both PEM readers detect content changes even with unchanged file size and modification time; each watcher run owns its cancellation and completion. The periodic registrar only requires `RegisterPeriodic`; issuance stays in the Manager. Native certificate rows expose coarse activity independently of serving generation and gate detailed operation fields by the host’s run permission. Current records require explicit version tokens and deterministic HTTPS certificate IDs; malformed persisted records are rejected rather than automatically rewritten.
- **Final review** preserves unresolved deployment responsibility across destination changes, retains verified chain renewal timing on bundle read errors, bounds and revalidates PEM publishing, rejects canceled HTTPS setup, protects run details with independent authorization, respects explicit CLI configuration provenance, validates preflight signing options, prevents expired SQL leadership and preserves exact MySQL identities in newly provisioned tables. ACME locator/terminal-state handling and directory cancellation are checked conservatively; DNS delay-only mode does not report success before the configured wait. Existing MySQL schemas are not automatically migrated.
- **Documentation** reorganizes practical integration, automatic renewal, management and storage into the bilingual [Cookbook](docs/cookbook/README.md) with verified local examples.
- **Packaging** raises the minimum Go version for the root and `dns/prop` modules to 1.25.5. The root uses FastKit v0.2.0. The CLI requires Go 1.27.5. New CLI archives use directory-prefixed CLI tags. See the [CLI guide](cmd/fastcert/README.md).

## v0.1.0 — 2026-12-23

The root release included the embedded certificate manager, TLS store, optional issuer and DNS modules in the source tree, CLI tooling, installation script and CI workflows.

## Release qualification

FastCert uses independently versioned Go modules. A Git tag for the root does not publish any nested module. The [tooling guide](tools/README.md) describes the commands, prerequisites, candidate isolation, publication checks and stop conditions; a candidate section is not evidence that its SDK tags or CLI artifacts have been published.

### Source module inventory

The single [module-role policy](tools/release-policy.json) and each module's `go.mod` define the 15 modules, Go minimums and dependency graph. The root and 12 nested SDK modules, plus the CLI module, are independently published. `test/pebble` is a test module, not a release product. FastKit is the root's only external Go module dependency.

A candidate verification can use exact proposed FastCert versions through a temporary file proxy. It is **not** evidence that public source tags or their checksums exist. Synthetic candidate checksums stay out of the original manifests. Published-source verification uses exact tags, fresh consumer caches and normal checksum verification; missing real versions or sums must not be treated as candidate success.

### Local and CI qualification

Local checks cover the module minimums (Go 1.25.5, 1.26.0 and 1.27.5), root and optional-module vet/race, production/test dependency boundaries, feature-tag combinations, isolated Pebble flows, and independent consumers. Six cross-platform root build/test targets are compile-only where they are not native.

The CLI matrix supports Full and Lite across Linux, macOS and Windows on amd64 and arm64: 12 archives, a strict SHA256SUMS set and native smoke checks. Only smoke tests on the available native platforms prove runtime execution; cross builds alone do not. See the [tool command reference](tools/README.md) for the current gates.

### Actual source and CLI publication (separate authorization)

For future versions, select one explicit version and approved signed source commit; prepare and verify the candidate and its exact, non-empty SDK and CLI changelog sections before any tag is created. SDK tags go first as an atomic batch, followed by verified real source consumption, then the separate CLI trigger tag `cmd/fastcert/vX.Y.Z`. The release workflow verifies their common commit independently and uses the approved version's notes and verified archives. SDK Release title is `vX.Y.Z (SDK)` (not Latest); CLI title is `vX.Y.Z (CLI)` (Latest only for a stable version). Manual workflow dispatch does not publish.

The already published v0.2.0 followed the earlier dependency-ordered release process. Its tags legitimately point at different reviewed commits; the future shared-commit rules are not retroactive. Public tags are immutable: a failed upload can be retried with the same verified source and artifacts; a source correction after tag publication requires a new version. Do not retag, force push, or publish just because a candidate passes.
