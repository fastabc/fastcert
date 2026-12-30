# FastCert CLI (`cmd/fastcert`)

English · [中文](README.zh.md)

`fastcert` is a standalone, `lego`-style ACME & TLS certificate CLI built on top of [`fastcert`](../../README.md), [`fastconf`](https://github.com/fastabc/fastconf) (`v1.11.0`), `issuer/acmex`, `dns/prop`, and all **32 built-in stateless `libdns` providers**.

---

## Installation & Build Variants

### Zero-Compile One-Line Install (`get.sh`)

Download the prebuilt binary for your OS/arch directly from [GitHub Releases](https://github.com/fastabc/fastcert/releases) with automatic `SHA256SUMS` verification (POSIX `sh`, works on Linux, macOS, and Git Bash):

```sh
# Full edition (default, all 32 libdns providers)
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh

# Lite edition (26 lightweight libdns providers, ~13 MiB)
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh -s -- --lite

# Pin a specific version and custom install directory
curl -fsSL https://raw.githubusercontent.com/fastabc/fastcert/master/get.sh | sh -s -- --version cmd/fastcert/v0.3.7 --dir /usr/local/bin
```

Supported flags / env vars in [`get.sh`](../../get.sh): `--full` / `--lite` (`FASTCERT_VARIANT`), `--version` (`FASTCERT_VERSION`), `--dir` (`FASTCERT_INSTALL_DIR`), `--base-url` (`FASTCERT_RELEASE_BASE_URL` for private mirrors).

### Download Prebuilt Binaries (GitHub Releases)

New CLI GitHub Releases use actual `cmd/fastcert/vX.Y.Z` tags and the title `vX.Y.Z (CLI)`. A stable CLI Release is Latest; SDK releases and prereleases are not. The installer accepts only `cmd/fastcert/vX.Y.Z` tags. A root source tag does not trigger binary publication. See the [release tooling guide](../../tools/README.md) and [release qualification](../../CHANGELOG.md#release-qualification); a local archive or candidate test alone does not prove a published CLI release.

Prebuilt archives for `linux`, `darwin`, and `windows` (`amd64` / `arm64`) are published on [GitHub Releases](https://github.com/fastabc/fastcert/releases) in two variants alongside `SHA256SUMS`:
- `fastcert_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) — all 32 built-in `libdns` providers
- `fastcert-lite_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) — 26 lightweight `libdns` providers (no heavy cloud SDKs)

### Build from Source

Run from the repository root with Go 1.27.5+, Python 3.11+ and Git. The candidate build uses a temporary module proxy and writes to the absolute output paths below. It works before the v0.4.0 tags are available.

```sh
out="$(mktemp -d)"
python3 tools/fastcert.py candidate run v0.4.0 -- go -C cmd/fastcert build -o "$out/fastcert" .
python3 tools/fastcert.py candidate run v0.4.0 -- go -C cmd/fastcert build -tags fastcert_lite -o "$out/fastcert-lite" .
"$out/fastcert" version
"$out/fastcert-lite" version
```

### Install a published source version

The published version is v0.3.7. Once the SDK and CLI v0.4.0 tags are both published, substitute `v0.4.0` below; until then, use the candidate build above.

```sh
go install github.com/fastabc/fastcert/cmd/fastcert@v0.3.7
# Or install Lite instead
# go install -tags fastcert_lite github.com/fastabc/fastcert/cmd/fastcert@v0.3.7
```

Release archives carry the stamped version. A plain Go source install may display `dev` in the CLI; `go version -m $(command -v fastcert)` reports its actual module version.

Verify your binary and provider count:

```sh
fastcert version
fastcert dns list
```

---

## Quick Start

Both subcommand-first (`fastcert run ...`) and `lego`-style (`fastcert ... run`) flag orders are supported.

### 1. DNS-01 Wildcard Certificate (with `.env` `export` Template)

```sh
# Generate a ready-to-edit .env template for any provider
fastcert dns env cloudflare >> .env
# Edit .env and fill in CLOUDFLARE_DNS_API_TOKEN

# Obtain apex + wildcard certificate (automatically loads .env and process env)
fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns cloudflare
```

Or pass credentials inline via process environment (same ergonomics as `lego`):

```sh
CLOUDFLARE_DNS_API_TOKEN=your_token \
  fastcert --email ops@example.com --dns cloudflare --dns.zone example.com -d example.com -d '*.example.com' run
```

Omit `--dns.zone` for discovery (first example), or supply it to override discovery (second example). Run `fastcert preflight` with the same configuration to inspect each resolved zone and challenge owner; if discovery fails, specify the actual authoritative zone.

### 2. Standalone HTTP-01 & TLS-ALPN-01

```sh
# Standalone HTTP-01 on :80 (or custom port via --http=:8080 / --http --http.port :8080)
fastcert run -m ops@example.com -d example.com --http

# Standalone TLS-ALPN-01 on :443 (or --tls=:4433 / --tls --tls.port :4433)
fastcert run -m ops@example.com -d example.com --tls
```

### 3. Public IP Certificate (RFC 8738)

```sh
# IP literals are accepted via --ip (or auto-classified if passed to -d)
fastcert run -m ops@example.com --ip 203.0.113.10 --http --profile shortlived
```

### 4. Offline Self-Signed Development Certificate

```sh
fastcert run --ca selfsigned -d localhost -d '*.local.test' --ip 127.0.0.1
```

### 5. Interactive Manual DNS-01

```sh
fastcert run -m ops@example.com -d example.com -d '*.example.com' --dns manual
```

### 6. Renewal & Shell Integration (`eval`)

```sh
# Renew enabled, auto-renewable certificates using a 30-day lead (cron / systemd timer friendly)
fastcert renew --days 30

# Renew one specific certificate or force immediate renewal
fastcert renew example.com --force

# Export certificate file paths & metadata into shell variables safely
eval "$(fastcert env example.com)"
echo "$FASTCERT_FULLCHAIN  $FASTCERT_KEY  $FASTCERT_NOT_AFTER"
```

`fastcert run` saves records with automatic renewal enabled. The embedded scheduler and the HTTP `renew-due` endpoint require both `enabled` and `auto_renew`. The CLI command `fastcert renew` without a target uses the same automatic policy. An explicitly named certificate uses manual policy, even if its automatic renewal is disabled; a disabled certificate is never renewed. If `days` is not supplied, renewal uses the record’s stored lead; a value supplied by file, `.env`, environment or `--days` overrides it for that invocation. If another issuance is active for the same certificate, wait for it to finish before retrying.

---

## Configuration Layering, `.env` & Secret Redaction (`fastconf`)

`fastcert` uses `fastconf v1.11.0` to assemble configuration from 4 layers (lowest to highest priority):

1. **Optional config file** (`--config` / `-c`, `FASTCERT_CONFIG`, or auto-discovered `<path>/fastcert.{yaml,yml,toml,json}` / `./fastcert.{yaml,yml,toml,json}`).
2. **`.env` files** (auto-discovered `<path>/.env` and `./.env`, plus repeatable `--env-file` or `FASTCERT_ENV_FILE`; disable auto-discovery with `--no-dotenv`).
   - Natively supports shell `export KEY=VALUE` syntax, single/double quotes, and `#` comments.
   - Never calls `os.Setenv`.
   - Explicit config or env-file paths, including `FASTCERT_CONFIG` and `FASTCERT_ENV_FILE`, must point to existing regular files. Missing auto-discovered files are allowed.
3. **Process environment variables** (`FASTCERT_*` with `__` nesting, plus provider-specific DNS env vars).
   - Process env always overrides `.env` (even when explicitly set to `""`).
4. **Explicit CLI flags** (`cliflag`).
   - Only flags actually passed on the command line override lower layers; untouched flag defaults never clobber `.env` or config files.

For `run` and `renew`, only explicitly supplied `network_stack`, `dns.propagation_mode`, `dns.timeout`, `dns.interval`, `dns.delay`, and `dns.resolvers` update the Manager’s persisted settings. Omitted values retain stored settings (built-in defaults for fresh state). Specify `0s` to restore a timing default or `resolvers: []` to restore system resolver selection. The `config dump` command shows the CLI schema and its merged input layers, not the Manager’s persisted settings.

### Variable Interpolation in Config Files

You can keep secrets out of `fastcert.yaml` and interpolate values from process env or `.env`:

```yaml
# fastcert.yaml
path: .fastcert
layout: lego
ca: letsencrypt
email: ops@example.com
dns:
  provider: cloudflare
  zone: "${CERT_DNS_ZONE:example.com}"
dns_creds:
  cloudflare:
    api_token: "${CLOUDFLARE_DNS_API_TOKEN:?missing cloudflare token}"
```

### Generate Config Templates & Inspect Provenance

```sh
# Generate starter templates from the typed CLI config schema
fastcert config template --format env         # KEY=value format
fastcert config template --format export      # export KEY=value format
fastcert config template --format yaml        # commented YAML
fastcert config template --format jsonschema  # Draft 2020-12 JSON Schema

# Dump effective config (all secrets automatically masked as ***REDACTED***)
fastcert config dump
fastcert config dump --format json

# Trace exactly which layer supplied a setting (secrets remain redacted)
fastcert config explain email
fastcert config explain dns_creds.cloudflare.api_token
```

---

## Output Layouts & State Storage

Internal ACME accounts, crash-safe order checkpoints, archived bundle versions (default 20 per certificate), run history, and saved DNS credentials live in `<path>/state` (a `0700` `fastkit/objstore/file` Snapshot+WAL store with exclusive directory locking). Each exported PEM file is replaced atomically. Use `versioned` when readers must switch the entire bundle together. FastCert verifies `DeployReceipt` after `DeployHook`; failed writes keep the candidate certificate for zero-cost retry. For full `objstore` and `publisher` layout and recovery contracts, see [docs/cookbook/storage.md](../../docs/cookbook/storage.md).

Since v0.3.5, `inspect --json` returns history under `operations`. After an interrupted rollback, compare deployed files with the recorded operation and current generation. Use `fastcert reset <id>` only after reconciling the external result and deciding to abandon the operation. Reset does not undo file writes.

With the matching SDK, `list --json` and `inspect --json` include nonempty [certificate labels](../../docs/cookbook/management.md#certificate-labels). Manage these public routing values through the SDK or Web API. The CLI preserves existing labels and has no label flag.

### Output Layouts (`--layout`)

| Layout | Default | Output Files under `--out` (defaults to `--path`) |
| :--- | :---: | :--- |
| **`lego`** | **Yes** | `<out>/certificates/<domain>.{crt,key,issuer.crt,json}` (wildcard `*.a.com` → `_.a.com`, private certificates directory `0700` on Unix, key `0600`; issuer file only for chains; names ending in `.issuer` require another layout) |
| **`flat`** | No | `<out>/<domain>/{fullchain.pem,privkey.pem,revision}` via `publisher.FlatPublisher` (staged rollback) |
| **`versioned`** | No | `<out>/<id>/versions/<gen>-<sha>-key/{cert.pem,chain.pem,fullchain.pem,privkey.pem}` + atomic `current` symlink via `publisher.VersionedPublisher` |

Lego export uses its existing JSON metadata to bind a basename to the certificate ID and adopted generation. Choose a separate output or versioned layout if ownership cannot be established; older generations cannot overwrite newer ones. `env` and `--export-env` report adopted paths and emit `unset` for absent optional files.

You can re-export any adopted certificate into another layout at any time:

```sh
fastcert export example.com --layout versioned --out /etc/ssl/fastcert
```

### Optional At-Rest State Encryption

Encrypt `<path>/state` with AES-256-GCM (`fastkit/objstore/encrypted`) using a single 32-byte key (`cryptox.StaticKeyRing`, raw/hex/base64, non-zero) or a file-backed key ring (`cryptox.OpenFileKeyRing`) for online key rotation:

```sh
export FASTCERT_MASTER_KEY="$(openssl rand -hex 32)"
fastcert run --state-key-env FASTCERT_MASTER_KEY --ca selfsigned -d internal.local
# Or load a key from an owner-only (0400/0600) regular file:
fastcert list --state-key-file /etc/fastcert/state.key
# Or use a managed multi-key directory (supports rotation & optional --state-key-scope):
fastcert list --state-keyring-dir /etc/fastcert/keyring --state-key-scope prod-edge
```

---

## Built-in DNS-01 Providers (32 `libdns` + `manual`)

For each field of every provider, `fastcert` recognizes:
1. Primary `EnvFallback` (listed below)
2. Canonical `FASTCERT_<PROVIDER>_<FIELD_KEY>` (e.g., `FASTCERT_CLOUDFLARE_API_TOKEN`)
3. Widely used `lego` / vendor aliases (e.g., `CF_DNS_API_TOKEN`, `ALIYUN_ACCESS_KEY_ID`, `DNSPOD_SECRET_ID`, `GOOGLE_APPLICATION_CREDENTIALS`)
4. Inline CLI overrides via `--dns.cred key=value` (highest priority) or saved profiles via `--dns.cred-id <id>`

Run `fastcert dns info <provider>` to inspect every field and recognized alias, or `fastcert dns env <provider>` to print its `.env` export template.

### 26 Built-in Lightweight Providers (`dns/libdns/all`)

| Provider | Aliases | Primary Required Env Vars |
| :--- | :--- | :--- |
| `acmedns` | `acme_dns` | `ACME_DNS_USERNAME`, `ACME_DNS_PASSWORD`, `ACME_DNS_SUBDOMAIN`, `ACME_DNS_API_BASE` |
| `alidns` | `alicloud`, `aliyun` | `ALICLOUD_ACCESS_KEY`, `ALICLOUD_SECRET_KEY` |
| `cloudflare` | `cf` | `CLOUDFLARE_DNS_API_TOKEN` |
| `cloudns` | — | `CLOUDNS_AUTH_PASSWORD` (+ `CLOUDNS_AUTH_ID` / `CLOUDNS_SUB_AUTH_ID` / `CLOUDNS_SUB_AUTH_USER`) |
| `duckdns` | `duck_dns` | `DUCKDNS_TOKEN` |
| `dynv6` | — | `DYNV6_HTTP_TOKEN` |
| `easydns` | — | `EASYDNS_TOKEN`, `EASYDNS_KEY` |
| `edgeone` | `tencent_edgeone`, `edge_one` | `EDGEONE_SECRET_ID`, `EDGEONE_SECRET_KEY` |
| `gandi` | — | `GANDI_BEARER_TOKEN` |
| `godaddy` | `go_daddy` | `GODADDY_API_TOKEN` |
| `he` | `hurricane`, `hurricane_electric` | `HURRICANE_API_KEY` |
| `hetzner` | — | `HETZNER_API_KEY` |
| `huaweicloud` | `huawei`, `huawei_cloud` | `HUAWEICLOUD_ACCESS_KEY_ID`, `HUAWEICLOUD_SECRET_ACCESS_KEY` |
| `ionos` | — | `IONOS_API_KEY` |
| `namecheap` | — | `NAMECHEAP_API_KEY`, `NAMECHEAP_API_USER` |
| `namesilo` | — | `NAMESILO_API_KEY` |
| `netcup` | — | `NETCUP_CUSTOMER_NUMBER`, `NETCUP_API_KEY`, `NETCUP_API_PASSWORD` |
| `porkbun` | — | `PORKBUN_API_KEY`, `PORKBUN_SECRET_API_KEY` |
| `powerdns` | `pdns` | `PDNS_API_URL`, `PDNS_API_KEY` |
| `rfc2136` | `bind`, `tsig` | `RFC2136_TSIG_KEY`, `RFC2136_TSIG_SECRET`, `RFC2136_NAMESERVER` |
| `spaceship` | — | `SPACESHIP_API_KEY`, `SPACESHIP_API_SECRET` |
| `tencentcloud` | `tencent_cloud`, `dnspod` | `TENCENTCLOUD_SECRET_ID`, `TENCENTCLOUD_SECRET_KEY` |
| `unifi` | — | `UNIFI_API_KEY`, `UNIFI_SITE_ID`, `UNIFI_BASE_URL` |
| `vercel` | — | `VERCEL_API_TOKEN` |
| `volcengine` | `volc`, `volc_engine`, `bytedance` | `VOLC_ACCESSKEY`, `VOLC_SECRETKEY` |
| `westcn` | `west_cn`, `west` | `WESTCN_USERNAME`, `WESTCN_API_PASSWORD` |

### 6 Built-in Cloud Providers (omitted with `-tags fastcert_lite`)

| Provider | Aliases | Primary Env Vars |
| :--- | :--- | :--- |
| `azure` | `azure_dns`, `azuredns` | `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP` (+ `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`) |
| `googleclouddns` | `google_cloud_dns`, `gcloud` | `GCE_PROJECT` (`GOOGLE_CLOUD_PROJECT`), `GCE_SERVICE_ACCOUNT` (`GOOGLE_APPLICATION_CREDENTIALS` JSON or file path) |
| `linode` | `akamai_linode` | `LINODE_TOKEN` (`LINODE_API_TOKEN`) |
| `netlify` | — | `NETLIFY_TOKEN` (`NETLIFY_PAT`) |
| `oraclecloud` | `oci`, `oci_dns`, `oracle_cloud` | `OCI_CONFIG_FILE`, `OCI_COMPARTMENT_OCID`, `OCI_TENANCY_OCID`, `OCI_USER_OCID`, `OCI_PUBKEY_FINGERPRINT`, `OCI_PRIVKEY_FILE`, `OCI_REGION` |
| `route53` | `aws_route53` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `AWS_PROFILE`, `AWS_HOSTED_ZONE_ID` (supports IAM role / shared config) |

For Google Cloud DNS, the CLI accepts protected local files as operator input and resolves them to JSON. `dns cred set` persists the JSON content, never a host-local path; use an encrypted state store for stored secrets. A stored credential is not interpreted as a file path.

See [dns/README.md](../../dns/README.md) for binary size benchmarks and library-side provider options.

---

## Command Reference

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `run` | `obtain`, `issue` | Configure and issue a certificate, then export files to disk |
| `renew [id...]` | — | Renew specified certificates by manual policy, or all enabled and auto-renewable certificates by automatic policy |
| `list` | `ls` | List managed certificates, status, generation, and remaining days |
| `inspect [id]` | `show` | Show certificate metadata, export paths, and recent operation history |
| `preflight [id]` | `check`, `doctor` | Run non-mutating readiness checks (clock, SANs, EAB, DNS credentials) |
| `dns list` | `dns ls` | List all compiled `libdns` providers and required env vars |
| `dns info <name>` | `dns show` | Show fields, aliases, and all recognized env vars for a provider |
| `dns env <name>` | `dns export` | Print an `export`-formatted `.env` template for a provider |
| `dns cred set <id>` | `save` | Persist named DNS credentials in the local state store (`--dns <provider>`) |
| `dns cred list` | `ls` | List stored DNS credential profiles (secret values redacted) |
| `dns cred rm <id>` | `delete`, `del` | Delete a stored DNS credential profile |
| `config dump` | `show` | Dump effective merged config (`--format yaml\|json\|toml`, `--unredacted`) |
| `config explain <path>` | — | Show which config/env/flag layer wrote a dotted path (redacted) |
| `config template` | `init`, `schema` | Generate config template (`--format env\|export\|yaml\|jsonschema`) |
| `env [id]` | — | Print POSIX-escaped `export FASTCERT_*=...` variables for `eval` |
| `export [id]` | — | Re-export an adopted certificate from state to `--out` in `--layout` (non-locking read-only state access) |
| `versions [id]` | — | List archived adopted bundle generations for a certificate (newest first, read-only) |
| `rollback <id> <gen>` | — | Validate and monotonically promote an archived generation as `CurrentGeneration + 1` and re-export |
| `reset <id>` | — | Clear an `order_unconfirmed` or failed operation marker |
| `version` | `-v`, `--version` | Show CLI version and built-in `libdns` provider count |

### Key Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--path` | `.fastcert` | State & default output root directory |
| `--out` | same as `--path` | Certificate export directory |
| `--layout` | `lego` | Export layout: `lego`, `flat`, `versioned` |
| `--config`, `-c` | auto-discovered | YAML / TOML / JSON / INI config file |
| `--env-file` | auto-discovered | Extra `.env` file(s) supporting `export KEY=VALUE` (repeatable) |
| `--no-dotenv` | `false` | Disable automatic `<path>/.env` and `./.env` loading |
| `--ca` | `letsencrypt` | `letsencrypt` (`le`), `staging`, `zerossl`, `google` (`gts`), `buypass`, `selfsigned`, `custom` |
| `--server` | — | Custom ACME directory URL (overrides `--ca`) |
| `--email`, `-m` | — | ACME account contact email |
| `--id` | auto-derived | Explicit certificate ID |
| `--domains`, `-d` | — | Domain SAN (repeatable or comma-separated; IP literals auto-routed to `--ip`) |
| `--ip` | — | Public IP SAN (repeatable or comma-separated) |
| `--key-type`, `-k` | `ec256` | `ec256` (`P256`), `ec384` (`P384`), `rsa2048` (`RSA2048`) |
| `--profile` | `auto` | ACME issuance profile: `auto`, `shortlived`, `tlsserver` |
| `--days` | `30` for new records | Renewal lead window in days; omitted on `renew` uses stored policy |
| `--dns` | — | DNS-01 provider name, alias, or `manual` |
| `--dns.cred` | — | Inline `key=value` DNS credential override (repeatable) |
| `--dns.cred-id` | — | Saved DNS credential profile ID in the local state store |
| `--dns.zone` / `--dns.cname-target` | — | Optional authoritative-zone discovery override or explicit delegated `_acme-challenge` CNAME target |
| `--dns.propagation-mode` | `authoritative_only` | `authoritative_only`, `authoritative_and_recursive`, `delay_only` |
| `--dns.resolvers` | system | Custom recursive DNS resolvers (`host` or `host:port`) |
| `--dns.timeout` / `--dns.interval` / `--dns.delay` | `120s` / `2s` / `15s` | DNS-01 propagation timing controls; nonnegative whole seconds, `0s` restores the server default |
| `--http` / `--http.port` | `false` / `:80` | Standalone HTTP-01 server (shorthand `--http=:8080` supported) |
| `--tls` / `--tls.port` | `false` / `:443` | Standalone TLS-ALPN-01 server (shorthand `--tls=:4433` supported) |
| `--eab.kid` / `--eab.hmac` | — | ACME External Account Binding credentials (e.g., ZeroSSL / GTS) |
| `--ca-root` / `--allow-loopback-ca` | — | Custom ACME HTTPS root PEM & loopback CA allowance (Pebble / private ACME) |
| `--state-key-env` / `--state-key-file` | — | Non-zero 32-byte key (raw/hex/base64; 0400/0600 file) for AES-256-GCM encrypted state store |
| `--state-keyring-dir` / `--state-key-scope` | — / `fastcert/cli` | Multi-key `cryptox.FileKeyRing` directory for state encryption rotation and AEAD scope binding |
| `--force` / `--export-env` / `--json` / `--quiet` (`-q`) | `false` | Force issuance, shell `export` output, JSON output, quiet stderr |
