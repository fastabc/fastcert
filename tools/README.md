# FastCert development and release tools

Run these commands from the repository root. The Python 3.11+ standard-library
dispatcher is `tools/fastcert.py`; it needs Git and the applicable Go toolchains,
but no Python packages. Use the released FastRelease v0.2.1 for generic release gates,
available on `PATH` or through the Make variable `FASTRELEASE=/absolute/path/to/fastrelease`.
In [CI](../.github/workflows/ci.yml) and the [release workflow](../.github/workflows/release.yml),
the upstream installer Action is pinned to a full commit SHA. The separate
release version and runner archive SHA-256 pins verify the downloaded executable;
upgrade all three together. Do not copy the FastRelease installer into this
repository. FastCert's public binary installer is [get.sh](../get.sh), separate
from the FastRelease installer and development tooling.

## Inventory and local checks

```sh
make module-matrix
make fastrelease-plan
make fastrelease-check
make api-check                     # optional historical API diagnostic; BASE=none prints not evaluated
make check                         # module layout, gofmt, local Markdown links, Python syntax, tool tests
make tools-check                   # Python syntax + actionlint on .github/workflows/*
```

[release-policy.json](release-policy.json) is the single source of truth for
module roles (`sdk`, `cli`, `test`) and `fastrelease` constraints; module paths,
Go minimums and dependencies come from the Git-managed manifests. The inventory
contains 15 Go modules: root + 12 nested SDK modules + CLI (14 publishable), and
one integration-only module (test/pebble). Integration modules are never tagged as release
products. Unknown modules, mismatched module paths, invalid dependency edges
and unapproved replaces must be resolved before release.

Use the matching Go minimum (1.26.0 or 1.27.5), selected through `GO`,
with `GOTOOLCHAIN=local` and `GOWORK=off`. For minimum-Go Pebble tests,
ensure the independent Go 1.27.5 CLI toolchain is installed and accessible
via `PATH` or `FASTCERT_CLI_GO=/absolute/path/to/go`; the test does not
download a toolchain through the candidate proxy. Warm the normal dependency cache using
the pinned, trusted dependencies before running a disconnected candidate check.

```sh
python3 tools/fastcert.py check fmt
python3 -B tools/doc_links.py
python3 tools/fastcert.py check module-minimum # matching installed Go minimum
python3 tools/fastcert.py check root-deps
python3 tools/fastcert.py check feature-deps
python3 tools/fastcert.py check https-deps
python3 tools/fastcert.py check root-platforms
python3 tools/fastcert.py check test-all       # local vet/race and feature suites
python3 tools/fastcert.py check consumer --mode local --component https
```

The dependency gates verify exact packages/modules: root only FastKit, default
HTTPS accepts the borrowed Manager through a narrow ID-bound lookup and excludes the
FastCert root, ACME issuers and DNS packages. The independent consumer exercises real
shared Manager adoption, TLS handshakes, rotation, rollback and withdrawal. ACME-only excludes DNS, and optional DNS
combinations include only their selected drivers. CLI production import checks
distinguish Full/Lite from test-only imports; the DNS gate retains the explicit
exact x/net DNS allowlist (including publicsuffix only for DNS-enabled HTTPS, to reject bare ICANN suffixes). Go feature tests, root builds/tests for six OS/architecture
targets and isolated Pebble tests are separate checks. Cross-target compilation
does not demonstrate runtime support; SQL backend integrations need isolated
test services and explicit opt-in.

## Candidate vs. published source

A candidate run assembles a temporary checkout/file proxy at the exact proposed
version, covering all 14 publishable modules; the Pebble integration module is
available only inside the checkout. Candidate runs do not imply public tags
exist. External dependencies and previously published versions retain their
trusted checksums; synthetic checksums for the exact candidate module/version
are only used in temporary metadata and are never copied into the repository.

Use the actual proposed version instead of the non-executable placeholder below.

```sh
VERSION=vX.Y.Z
# Explicit metadata preparation; review the resulting go.mod/go.sum diff.
python3 tools/fastcert.py candidate prepare "$VERSION"
python3 tools/fastcert.py candidate tidy-check "$VERSION"
python3 tools/fastcert.py modules check --release --version "$VERSION"
# Preview canonical same-commit go.sum additions after committing/reviewing source.
make fastrelease-prepare-checksums VERSION="$VERSION"
# Optional focused check inside the isolated checkout/proxy/cache.
python3 tools/fastcert.py candidate run "$VERSION" -- make test-root
# Generic independent SDK qualification at its declared floor.
make fastrelease-qualify VERSION="$VERSION" RELEASE_CHECK=1 GO=/path/to/go1.26.0
# Day-to-day prospective rehearsal; never a formal version qualification.
make fastrelease-qualify GO=/path/to/go1.26.0
# FastCert-specific candidate suite, HTTPS consumer and Full/Lite CLI smoke.
python3 tools/fastcert.py check consumer --mode candidate --version "$VERSION" --component all
```

Prepare changes validated source metadata only. The read-only tidy check reports
drift. The Make targets `make tidy VERSION=...`, `make tidy-check VERSION=...`
map to these explicit operations. `make test-candidate VERSION=...` runs the
FastCert-specific native/feature/HTTPS consumer and CLI smoke gates, not the
generic independent SDK verification that moved to FastRelease. Together with
FastRelease qualification, this covers both kinds of qualification.
`make test-workspace VERSION=...` runs the test suite inside the disposable
candidate checkout without the independent HTTPS consumer/CLI smoke stage.
Use a Go toolchain supporting every module (at least 1.27.5) for full-suite
candidate and dist builds. Review and commit actual metadata; do not add local
replaces or manufacture published-module sums. For an explicit same-commit
release cohort, use `make fastrelease-prepare-checksums VERSION=...` to review
expected canonical VCS `go.sum` additions, commit approved additions, and rerun
until `ready: true` before strict checks. If source changes invalidate an earlier
proposal, first confirm the entire version is still untagged locally and remotely.
Remove only obsolete archive checksums for that unpublished cohort in the next
reviewed source commit. Keep trusted external and published checksums intact.
Compare the final commit tree with the proposal’s `proposed_tree`. After the source tags have actually been published,
the published SDK gate qualifies every tagged SDK at its exact Go floor via
FastRelease v0.2.1 qualification (acquiring and binding scoped external
checksum evidence per Go floor),
then checks the full HTTPS feature consumer matrix and root
dependency purity. The root uses its original committed independent fixture;
12 optional targets are explicitly build-only. The gate requires a clean
checkout of the exact root tag commit, not unrelated or historical source.

Prepare the installed SDK toolchain (no automatic toolchain downloads)
and the Go 1.27.5+ CLI/HTTPS test toolchain:

```sh
export FASTCERT_SDK_GO_1260=/absolute/path/to/go1.26.0
export GO=/absolute/path/to/go1.27.5
# Public Go modules only; use the reviewed public checksum/proxy configuration.
export GOENV=off GOPRIVATE= GONOSUMDB= GONOPROXY=none
export GOPROXY=https://proxy.golang.org,direct
python3 tools/fastcert.py check consumer --mode published --version "$VERSION" --component sdk
```

Use the official v0.2.1 executable on `PATH`, or set `FASTRELEASE` to its absolute path; the tool
version must match. The gate prefetches external dependencies and scoped checksum evidence
per Go floor, then checks the complete published target set, frozen
fixture/policy/commit, public proxy+SumDB, independent direct VCS provenance
and exact module checksums.
The standalone CLI component consumes the real exact tagged CLI via the same
native Full/Lite build and smoke helpers as dist; use only after its tag is
reachable. The release workflow's published dist build plus native smoke
already covers that CLI proof, so it does not repeat the independent install.

## Binary artifacts

```sh
# Before publication, resolve the prospective SDK via the isolated file proxy.
# Use an absolute output path outside the disposable checkout.
out="$(mktemp -d)/dist"
python3 tools/fastcert.py candidate run "$VERSION" -- make dist dist-verify VERSION="$VERSION" DIST_DIR="$out"
python3 tools/fastcert.py dist verify --version "$VERSION" --complete --output "$out"
python3 tools/fastcert.py dist smoke --version "$VERSION" --output "$out"
```

A direct `make dist` outside the candidate workspace requires resolvable SDK pins.
Its default output is `dist/`. Build supports explicit `--output`, repeated
`--platform GOOS/GOARCH`, and repeated `--variant full|lite`; the full release
matrix is six platforms (Linux, macOS, Windows × amd64, arm64) by two variants,
12 archives. Environment overrides include `DIST_DIR`, `PLATFORMS`, `VARIANTS`
and `GO`. The tool stages a complete artifact set before promotion, refuses an
unrecognized nonempty destination and verifies a one-to-one SHA256SUMS/archive
set. A partial local matrix is not a complete distribution. The default build uses
checkout source for local qualification and does not prove published-module
consumption. The real publication build uses `dist build --published` with a new shared
module cache, explicit exact-version module resolution and build metadata
validation to build the verified CLI source version. Smoke runs both
native binaries and checks their stamped version and 32/26 libdns provider
counts; it does not request certificates from an external CA or write real DNS.
Cross-platform builds are compile/archive verification until actually executed
on those platforms.

## Release an approved version

1. Update [CHANGELOG.md](../CHANGELOG.md) with one exact
   `## [vX.Y.Z] — YYYY-MM-DD` section and non-empty `### SDK` and `### CLI`
   subsections. Describe real API/HTTPS/renewal/storage/Go-dependency changes
   for SDK users, and command/configuration/upgrade/installation changes,
   Full/Lite and platform artifacts for CLI users. The renderer rejects
   missing, duplicate or empty sections and never publishes `Unreleased`.
2. Prepare and test the candidate as above, inspect the changes, then sign one
   final source commit C and wait for the successful CI of **that exact commit**.
   The same approved commit must be used for all 14 tags. There is no need to
   rewrite historical releases: v0.2.0 followed the prior staged topology and
   its tags remain immutable.

```sh
# FULL_SHA is the full, reviewed and signed commit SHA, not a moving branch.
make fastrelease-plan FASTRELEASE_VERSION="$VERSION"
make fastrelease-notes VERSION="$VERSION" FASTRELEASE_REF="$FULL_SHA" NOTES_COMPONENT=sdk
make fastrelease-notes VERSION="$VERSION" FASTRELEASE_REF="$FULL_SHA" NOTES_COMPONENT=cli
python3 tools/fastcert.py release metadata "$VERSION" --ref "$FULL_SHA"
python3 tools/fastcert.py release tag "$VERSION" --commit "$FULL_SHA" --ci-run "$CI_RUN" --dry-run
```

3. Only with explicit approval, use `release tag … --commit "$FULL_SHA" --ci-run "$CI_RUN" --apply`
   to create the signed annotated local tags. The dry run must confirm the
   approved SHA, clean checkout, notes, local/remote tag identities and release
   gates. Production GitHub apply requires the numeric successful CI run ID;
   local signed tag/commit validation uses the repository's trusted signing
   configuration. If the local allowed-signers policy is not configured for the
   approved signer, select an explicit trusted `--allowed-signers PATH` for the
   verification commands; never disable verification or change global settings.
   The real SDK push is one exact atomic batch (root `vX.Y.Z`
   + the 12 nested source tags), without automatic follow-tags. After the
   source versions are reachable, verify the
   actual tag identities and real consumers before the CLI push:

```sh
# The following examples are publication steps, not ordinary validation.
# First preview the independently approved SDK batch.
python3 tools/fastcert.py release push "$VERSION" --commit "$FULL_SHA" --component sdk --ci-run "$CI_RUN" --dry-run
# With explicit authorization, repeat that command with --apply instead.
python3 tools/fastcert.py release verify-tags "$VERSION" --commit "$FULL_SHA" --remote origin --component sdk
# Optional early verification; --apply below always reruns the full SDK and
# HTTPS publication gate and requires the SDK verification toolchain described above.
python3 tools/fastcert.py check consumer --mode published --version "$VERSION" --component sdk
# Only after verified SDK consumption, preview the separate CLI trigger push.
python3 tools/fastcert.py release push "$VERSION" --commit "$FULL_SHA" --component cli --ci-run "$CI_RUN" --dry-run
# With explicit authorization, repeat the CLI command with --apply instead.
```

4. Only the separate `cmd/fastcert/vX.Y.Z` tag triggers the publishing workflow.
   It verifies all 14 remote tags at C, checks every published SDK at its
   exact Go floor plus the HTTPS feature matrix,
   builds real tagged Full/Lite CLI artifacts, and verifies the archives and native CLI smoke. It renders both notes from C and
   seals the version, commit, notes and checksum manifest into the validated
   artifact bundle. The publish job rechecks it and compares the notes against
   C, not new branch HEAD files. Manual dispatch verifies dry-run archives only,
   even on a tag ref; it does not create a publication bundle or Release.
   SDK title: `vX.Y.Z` (not Latest); CLI title: `vX.Y.Z (CLI)` (Latest
   only for stable versions). The release pages link to each other, and their
   version-specific notes use pinned source links. For the workflow, use
   `dist bundle --published` with the exact commit, version and two rendered
   note files, followed by `dist verify-bundle --published` in the publish job.
   Dry-run archive builds do not use the published-source flag.
   Publication preflight reads existing Release metadata and verified asset
   digests. A new CLI Release stays a draft until all 12 archives plus
   SHA256SUMS are uploaded and verified. Retry uploads only missing assets,
   never overwrites existing payloads, and never re-promotes an existing public
   Release that may no longer be Latest. Conflicting metadata or digests stop
   the workflow.
5. Verify all remote tag identities with `release verify-tags … --remote origin --component all`
   and the published CLI Full/Lite source install with
   `check consumer --mode published --version "$VERSION" --component cli`.
   Inspect both release pages, the exact CLI artifact/checksum set and the installer.
   A source tag resolving does not by itself prove that archive upload finished.
   If an upload fails, retry the same verified bundle for C. A tag already
   pointing to a different commit, a conflicting Release, or unresolved checks
   is a stop condition, not permission to force-update or retag. Correct
   already-published source in a new version; later real sums or documentation
   go into a new commit.

The validation commands shown above do not create tags, push source, upload
release assets or perform production deployment. See also the
[SDK overview](../README.md), [HTTPS integration](../https/README.md),
[CLI guide](../cmd/fastcert/README.md) and
[release qualification](../CHANGELOG.md#release-qualification).

## Read-only release gates via `fastrelease`

[release-policy.json](release-policy.json) declares the committed Go SDK/CLI/test
roles, same-commit `sdk-first` ordering (`[13 SDK, cmd/fastcert]` with the
`cmd/fastcert/v*` trigger pattern), root fixture and explicit `build_only_targets`
used by `fastrelease` (`--policy-path tools/release-policy.json`) in CI and
release validation. CI installs the signed v0.2.1 tag's peeled Action commit
and verifies the reviewed Linux/amd64 release archive checksum. Local runs may
select the same verified release for their platform without a global install.
These gates never push, tag, or publish a release. Historical tags retain their
own frozen workflows and policy; do not run the migrated release procedure
against an old policy. For a read-only notes replay on a pre-migration tag,
use the v0.2.1 binary with `notes extract --ref <old-commit>`, the actual
`--version` / `--component`, `--github https://github.com/fastabc/fastcert`
and `--cli-dir cmd/fastcert`; never modify a published tag or its policy.

```sh
make fastrelease-check
make fastrelease-check RELEASE_CHECK=1 VERSION=vX.Y.Z
make fastrelease-plan
make fastrelease-status
make fastrelease-prepare-checksums VERSION=vX.Y.Z
make fastrelease-matrix
make fastrelease-docs DOC_VERSION=v0.4.0
make fastrelease-imports
make fastrelease-closure GO=/path/to/go1.26.0
make fastrelease-qualify GO=/path/to/go1.26.0
make fastrelease-qualify RELEASE_CHECK=1 VERSION=vX.Y.Z GO=/path/to/go1.26.0
make fastrelease-qualify PUBLISHED=1 VERSION=vX.Y.Z GO=/path/to/go1.26.0
make api-check BASE=vX.Y.Z API_VERSION=next-minor API_PREFETCH=1
```

For formal qualification use an explicit future, untagged `VERSION`; the tool rejects already-published tags. Published qualification uses the actual tag, never an arbitrary `--ref`. With neither
`RELEASE_CHECK=1` nor `PUBLISHED=1`, the new Make target intentionally reports
source rehearsal only. `qualify` freezes the source and policy once, produces
private evidence, and consumes the exact independently authenticated digest in
one operation. Each Go floor and fixture/build-only target still must pass;
low-level `prefetch`, `candidate`, and `verify` remain diagnostic commands.
Documentation/notes and Go import rules are checked against frozen Git source,
while the existing Python doc checker serves uncommitted development docs.
The three exact declared cross-module internal imports remain Go-legal and are
audited; stale or additional uses outside the reviewed module/package pairs fail.
Artifact structure requires the full/lite OS/arch matrix, exact contents and
checksum manifest; retain native published build-info and CLI smoke tests.
The root fixture at `tools/testdata/root_consumer_test.go` is shared with
FastRelease; its remaining 12 nested SDK targets are build-only in the generic
gate. This must not replace the FastCert-specific HTTPS feature-variant consumer
tests.

`make api-check` delegates concurrent offline multi-module API compatibility
checks to `fastrelease api-check` (`API_PREFETCH=1` warms external caches,
`API_SKIP_PIN_ONLY=1` opts into fast local pin-only skipping, `API_JOBS=N`
overrides concurrency, `FASTRELEASE_TARGET=<dir>` checks one SDK, and
`FASTRELEASE_APIDIFF=<path>` selects a preinstalled pinned `apidiff`).
This command is an opt-in diagnostic only; it is not invoked by CI or release.

| Tool | FastCert-specific responsibility retained |
| --- | --- |
| `fastcert.py` | Standard-library dispatcher for local development and approved release operations |
| `inventory.py` | Working-tree manifest and Go floor checks, policy/role lookup, shared version grammar, static candidate pin validation |
| `candidate.py` | Disposable working-tree candidate, trusted checksums, future pin metadata preparation/tidy, native and CLI rehearsal |
| `checks.py` | Formatting (`fmt`), HTTPS/DNS/CLI feature matrices, independent HTTPS consumers, orchestration of exact-floor FastRelease v0.2.1 SDK qualification with bound evidence, Pebble tests |
| `doc_links.py` | Local Markdown file link and GitHub-style heading anchor validation across tracked/unignored docs |
| `dist.py` | Shared CLI dependency/build-info/provider gates, native smoke, standalone published CLI verification, archives and sealed SDK/CLI bundle |
| `release.py` | Signed immutable tag operations, tag cohort CI checks, dual notes, remote Release/asset conflict preflight |

The generic inventory/plan/status, API diff and SDK artifact qualification are
FastRelease commands. Do not remove the FastCert-specific gates or add another
role policy. GitHub Release publication itself stays in the protected workflow.

**Development release API policy:** FastCert development releases do not maintain historical API compatibility or compatibility shims.
`make api-check` defaults to `BASE=none` and explicitly prints “not evaluated”;
neither CI nor the release workflow invokes it as a gate. This does not relax
current SDK/CLI contracts, FastUI coordination, exact floor/feature tests,
dependency provenance, or release integrity.

The optional diagnostic for historical v0.2.0 uses the checked-in
[`tools/baselines/v0.2.0.json`](baselines/v0.2.0.json) for the historical side
only. Its staged tags and old fixture path were verified against the published
cohort; the candidate retains the current same-commit policy. Run
`make api-check BASE=v0.2.0 API_VERSION=v0.4.0 API_PREFETCH=1` on a frozen
candidate to investigate historical differences (including removals); it may
exit nonzero and is **not** a release prerequisite. Do not change immutable
historical tags or weaken candidate provenance to get a diagnostic pass.
