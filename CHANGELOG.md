# FastCert changelog

[Release qualification](#release-qualification)

## [Unreleased]

### SDK

- Repository tooling uses one module inventory and separates local checkout, isolated candidate and published-source verification. This changes the release process, not the embedded API or its minimum Go versions.
- Future SDK releases use one approved source commit for every SDK module; see the [tooling and release guide](tools/README.md) for candidate qualification and the publication boundary.

### CLI

- The installer and Full/Lite runtime interfaces remain unchanged. Release preparation uses an explicit archive matrix and verifies the exact checksum set before publication.
- Future CLI Release Notes describe command, configuration, installation and upgrade changes separately from the SDK, using the exact version's changelog.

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

FastCert uses independently versioned Go modules. A Git tag for the root does not publish any nested module. The [tooling guide](tools/README.md) describes the commands, prerequisites, candidate isolation, publication checks and stop conditions; no new version is implied by the `Unreleased` section.

### Source module inventory

The single [module-role policy](tools/release-policy.json) and each module's `go.mod` define the 16 modules, Go minimums and dependency graph. The root and 12 nested SDK modules, plus the CLI module, are independently published. `store/sql/integration` and `test/pebble` are test modules, not release products. FastKit is the root's only external Go module dependency.

A candidate verification can use exact proposed FastCert versions through a temporary file proxy. It is **not** evidence that public source tags or their checksums exist. Synthetic candidate checksums stay out of the original manifests. Published-source verification uses exact tags, fresh consumer caches and normal checksum verification; missing real versions or sums must not be treated as candidate success.

### Local and CI qualification

Local checks cover the module minimums (Go 1.25.5, 1.26.0 and 1.27.5), root and optional-module vet/race, production/test dependency boundaries, feature-tag combinations, isolated Pebble flows, and independent consumers. Six cross-platform root build/test targets are compile-only where they are not native. PostgreSQL/MySQL integrations are opt-in; the default suite is not proof that those services were tested.

The CLI matrix supports Full and Lite across Linux, macOS and Windows on amd64 and arm64: 12 archives, a strict SHA256SUMS set and native smoke checks. Only smoke tests on the available native platforms prove runtime execution; cross builds alone do not. See the [tool command reference](tools/README.md) for the current gates.

### Actual source and CLI publication (separate authorization)

For future versions, select one explicit version and approved signed source commit; prepare and verify the candidate and its exact, non-empty SDK and CLI changelog sections before any tag is created. SDK tags go first as an atomic batch, followed by verified real source consumption, then the separate CLI trigger tag `cmd/fastcert/vX.Y.Z`. The release workflow verifies their common commit independently and uses the approved version's notes and verified archives. SDK Release title is `vX.Y.Z (SDK)` (not Latest); CLI title is `vX.Y.Z (CLI)` (Latest only for a stable version). Manual workflow dispatch does not publish.

The already published v0.2.0 followed the earlier dependency-ordered release process. Its tags legitimately point at different reviewed commits; the future shared-commit rules are not retroactive. Public tags are immutable: a failed upload can be retried with the same verified source and artifacts; a source correction after tag publication requires a new version. Do not retag, force push, or publish just because a candidate passes.
