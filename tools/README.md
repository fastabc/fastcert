# FastCert development and release tools

Run these commands from the repository root. The Python 3.11+ standard-library
dispatcher is `tools/fastcert.py`; it needs Git and the applicable Go toolchains,
but no Python packages. The Makefile provides convenience targets. The public
binary installer remains [get.sh](../get.sh), separate from repository tooling.

## Inventory and local checks

```sh
python3 tools/fastcert.py modules list
python3 tools/fastcert.py modules matrix
python3 tools/fastcert.py modules topology
python3 tools/fastcert.py modules check
make test-tools
```

[modules.json](modules.json) specifies only module roles; module paths, Go
minimums and dependencies come from the Git-managed manifests. The inventory
contains 16 Go modules: root + 12 nested SDK modules + CLI (14 publishable), and
two integration-only modules. Integration modules are never tagged as release
products. Unknown modules, mismatched module paths, invalid dependency edges
and unapproved replaces must be resolved before release.

Use the matching Go minimum (1.25.5, 1.26.0 or 1.27.5), selected through `GO`,
with `GOTOOLCHAIN=local` and `GOWORK=off`. For minimum-Go Pebble tests,
ensure the independent Go 1.27.5 CLI toolchain is installed and accessible
via `PATH` or `FASTCERT_CLI_GO=/absolute/path/to/go`; the test does not
download a toolchain through the candidate proxy. Warm the normal dependency cache using
the pinned, trusted dependencies before running a disconnected candidate check.

```sh
python3 tools/fastcert.py check module-minimum # matching installed Go minimum
python3 tools/fastcert.py check root-deps
python3 tools/fastcert.py check feature-deps
python3 tools/fastcert.py check https-deps
python3 tools/fastcert.py check root-platforms
python3 tools/fastcert.py check test-all       # local vet/race and feature suites
python3 tools/fastcert.py check consumer --mode local --component https
```

The dependency gates verify exact packages/modules: root only FastKit, default
HTTPS excludes the Manager/ACME/DNS path, ACME-only excludes DNS, and optional DNS
combinations include only their selected drivers. CLI production import checks
distinguish Full/Lite from test-only imports; the DNS gate retains the explicit
Linux x/net allowlist. Go feature tests, root builds/tests for six OS/architecture
targets and isolated Pebble tests are separate checks. Cross-target compilation
does not demonstrate runtime support; SQL backend integrations need isolated
test services and explicit opt-in.

## Candidate vs. published source

A candidate run assembles a temporary checkout/file proxy at the exact proposed
version, covering all 14 publishable modules; the two integration modules are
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
# Optional focused check inside the isolated checkout/proxy/cache.
python3 tools/fastcert.py candidate run "$VERSION" -- make test-root
# Complete candidate validation and independent consumers.
python3 tools/fastcert.py check consumer --mode candidate --version "$VERSION" --component all
```

Prepare changes validated source metadata only. The read-only tidy check reports
drift. The Make targets `make tidy VERSION=...`, `make tidy-check VERSION=...`
map to these explicit operations; `make test-candidate VERSION=...` runs the
complete candidate consumer gate. `make test-workspace VERSION=...` runs
the test suite in a disposable candidate checkout without the independent
consumer stage. Review and commit actual metadata; do not add local replaces or manufacture
published-module sums. After the source tags have actually been published,
`check consumer --mode published --version "$VERSION" --component sdk` checks
real Go version resolution and independent SDK consumption (including HTTPS
feature variants) with fresh caches and normal checksum verification. The CLI
component checks version-qualified Full/Lite Go installation; use it only after
the CLI source tag is reachable.

## Binary artifacts

```sh
python3 tools/fastcert.py dist build --version "$VERSION"
python3 tools/fastcert.py dist verify --version "$VERSION" --complete
python3 tools/fastcert.py dist smoke --version "$VERSION" --output dist
```

Default output is `dist/`. Build supports explicit `--output`, repeated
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
python3 tools/fastcert.py release plan "$VERSION"
python3 tools/fastcert.py release notes "$VERSION" --component sdk --ref "$FULL_SHA"
python3 tools/fastcert.py release notes "$VERSION" --component cli --ref "$FULL_SHA"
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
python3 tools/fastcert.py check consumer --mode published --version "$VERSION" --component sdk
# Only after verified SDK consumption, preview the separate CLI trigger push.
python3 tools/fastcert.py release push "$VERSION" --commit "$FULL_SHA" --component cli --ci-run "$CI_RUN" --dry-run
# With explicit authorization, repeat the CLI command with --apply instead.
```

4. Only the separate `cmd/fastcert/vX.Y.Z` tag triggers the publishing workflow.
   It verifies all 14 remote tags at C, checks real published modules/CLI
   installation, and verifies artifacts. It renders both notes from C and
   seals the version, commit, notes and checksum manifest into the validated
   artifact bundle. The publish job rechecks it and compares the notes against
   C, not new branch HEAD files. Manual dispatch verifies dry-run archives only,
   even on a tag ref; it does not create a publication bundle or Release.
   SDK title: `vX.Y.Z (SDK)` (not Latest); CLI title: `vX.Y.Z (CLI)` (Latest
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
