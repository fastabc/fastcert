# FastCert changelog

[Release qualification](#release-qualification)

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

FastCert uses independently versioned Go modules. A Git tag for the root does not publish any of its nested modules. Building a CLI archive from a checkout with local replaces is not proof that `go install ...@version` works.

### Source module inventory

The checked-in [module layout](scripts/module-layout.json) records all 16 modules, their minimum Go versions, and their roles:

- Root `github.com/fastabc/fastcert`, independently consumable, Go 1.25.5, only FastKit as a Go module dependency.
- Primary source-release closure: root, `issuer/xacme`, `dns/prop`, `dns/libdns`, then `https`. These contain the embedded runtime and its optional ACME and selected DNS features.
- Optional compatibility issuer/DNS modules and six isolated cloud DNS modules have their own source release gates. The CLI needs its actual full source dependency closure before releasing its nested module tag.
- `store/sql/integration` and `test/pebble` are test modules, not release products.

Development sibling replacements are explicit and checked against this inventory. The published v0.2.0 source modules now pin their real dependencies without local replacements; only integration modules retain test wiring. Candidate rehearsals never replace published versions with fake pins in checked-in manifests.

### Local and CI qualification

```sh
# Use the installed Go 1.25.5 executable to repeat the root's minimum gate.
make check-module-layout test-root
make check-root-platforms

# Use Go 1.27.5+ for all independently versioned optional modules.
make test-submodules test-https-consumer test-source-consumers
make test-pebble
make dist VERSION=v0.0.0-dryrun && make dist-verify
```

- Root dependency checks cover the exact module graph and production/test import closure, not just a package count. HTTPS checks cover default, ACME-only, Cloudflare-only, TencentCloud-only and dual-DNS import graphs, including tests. The default does not link the root Manager, protocol issuer or DNS; HTTP-01/TLS-ALPN-only ACME does not link the DNS adapter or propagation checker. Tagged requirements can remain in the module metadata. Lightweight libdns and CLI lite exclude heavy cloud drivers; the full CLI includes all six. The CLI binary check uses its production main graph; tests may deliberately instantiate other drivers. The libdns aggregate definition is checked against its generated single source of truth.
- Each feature-tag suite runs vet/race exactly once per configuration. Ordinary nested modules are separate; the Pebble test module is included once by `make test-all`. `check-root-platforms` compiles production and test packages for Linux, macOS and Windows (amd64/arm64). Non-native targets are compile-only, not filesystem/network runtime qualification.
- `test-https-consumer` resolves the current source checkout with explicit local replacements. `test-source-consumers` separately creates five temporary Go module ZIPs from the candidate tracked and non-ignored untracked files; nested-module boundaries are respected and the LICENSE is copied when required. A content-derived `v0.2.0-testrelease.g...` is used only in the temporary archive manifests. The actual checked-in manifests never change. Separate root and HTTPS consumer modules use fresh module caches and a local file-only proxy, no replacements, known external checksums, and normal module hash verification. Real FastKit and external modules use their pinned versions and checksums; only the synthetic FastCert versions lack public checksum entries. Missing real checksums or cached dependencies fail closed. Cache prewarming is separate from the rehearsal; no external CA/DNS or production system is accessed.
- The root consumer generates an ephemeral self-signed certificate, exercises the public core API, and rejects malformed PEM. The HTTPS consumer builds and executes all five feature variants, checks configuration locally, and uses actual temporary loopback proxy/TLS requests and an ephemeral private CA. This proves candidate source packaging and independent consumption, not the availability of a real remote tag.
- GitHub CI is validation-only on master and pull requests. The Go 1.25.5 matrix entry runs native vet and race tests for the root and its matching submodules. A separate job checks root dependencies and compiles six platform targets. The CLI release workflow still supports a manual dry run; a dispatch never publishes, including when manually dispatched on a tag ref.

**Minimum-version check.** Point `GO` at the exact Go binary (1.25.5, 1.26.0 or 1.27.5) and run `make check-module-minimum`. It selects the modules declaring that minimum and runs readonly vet and race tests; it rejects a version matching no modules. The Pebble test executable is built with its own Go 1.26.0; its child CLI is built with the independent CLI minimum (1.27.5). A full newer-toolchain feature matrix is separate. The opt-in PostgreSQL/MySQL integration uses isolated test databases; a successful default test run alone does not certify these services.

### Actual source publication (separate authorization)

1. FastKit must already have its required real version and verified checksums. Run `make check-source-release SOURCE_MODULE=.` for the root manifest, and verify the actual root candidate under the minimum Go. Publish an approved immutable signed root revision/tag such as `v0.2.0` only after CI. The root source tag does not trigger CLI archive publication.
2. Once the actual root version is reachable, pin real dependencies in each source module and update its go.sum without local replacements. Check each manifest closure with `make check-source-release SOURCE_MODULE=issuer/xacme` (and similarly dns/prop and dns/libdns), then verify independent consumption before publishing their directory-prefixed tags, e.g. `issuer/xacme/v0.2.0`. Each module version is independently immutable.
3. Pin those published versions in `https`; run `make https-release-check` (static manifest closure; expected to refuse a checkout with sibling replaces), verify its actual reachable dependencies, then publish `https/v0.2.0`. After its tag is reachable, run `make https-release-consumer-check HTTPS_RELEASE=v0.2.0` with normal checksum policy. It uses a fresh module cache and no overrides. Update external hosts only after this proof.
4. Optional issuer/provider source releases follow their own dependency order. The CLI must use real reachable versions of all its dependencies. Run `make check-source-release SOURCE_MODULE=cmd/fastcert`. Only pushing an approved `cmd/fastcert/vX.Y.Z` tag triggers the CLI artifact publication workflow. It refuses unresolved local/source manifest replacements, proves a fresh-cache version-qualified `go install` of the tagged lite CLI, reruns the validation suites, builds full/lite 12 archives, and verifies checksums before upload. A GitHub Release containing these archives is distinct from the source root tag. The legacy root-tagged CLI release remains usable; new explicit installer selections use the actual nested CLI Release tag.

These gates never create or move real tags, upload archives, publish DNS records or update consumers automatically. Cross-module release and deployment require separate authorization.
