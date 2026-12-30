# Embeddable HTTPS runtime

[简体中文](README.zh.md) · [FastCert core](../README.md) · [Cookbook](../docs/cookbook/README.md)

`github.com/fastabc/fastcert/https` is an optional Go 1.26+ module for an **explicit finite allowlist of canonical HTTPS origins**. It owns transport setup, validation and certificate lifetime; the application owns the HTTP server, configured public-origin policy, request Origin/CSRF checks, authentication, forwarded-header trust, business readiness, and HTTP shutdown. It does not provide a reverse proxy, management API, or dynamic multi-tenant certificate service.

| Configuration | Termination | Certificate source |
| --- | --- | --- |
| `proxy` (default) | Trusted external proxy | None in the application; only loopback plaintext HTTP |
| `files` | Application | Shared SAN pair or explicitly mapped certificate groups, continuously verified and atomically reloaded |
| `external` | Application | Host-provided source, including a shared FastCert Manager |
| `acme` | Application | Optional built-in issuance/renewal; independent persisted certificate per DNS name and one CA account |

Ordinary builds use FastKit’s `github.com/fastabc/fastkit/tlsstore` without a CA client, DNS adapter or provider driver. ACME-only builds without a supported DNS tag exclude both the DNS adapter and propagation checker. Build with `-tags fastcert_acme` for ACME or `-tags fastcert_acme,dns_cloudflare,dns_tencentcloud` when both supported DNS drivers are needed. Tagged dependency requirements can still appear in the module graph; import/binary dependency isolation is the actual boundary. The FastCert root stays independent of this module.

## Embed it

Install the independently tagged HTTPS module with `go get github.com/fastabc/fastcert/https@v0.4.0` in your application. To run the [standalone public-API example](examples/server/main.go), use the matching v0.4.0 checkout and Go 1.26.0+ with the SDK tags available. Before tags are available, see the [isolated candidate workflow](../tools/README.md#candidate-vs-published-source).

```sh
GOWORK=off go -C https run ./examples/server -config examples/server/proxy.json -check
GOWORK=off go -C https run ./examples/server -config examples/server/proxy.json
# Diagnostic two-origin HTTP backend at 127.0.0.1:8089 only.
```

A production host uses its own configuration and handler. Construct an immutable set with `origins, err := https.NewOrigins([]string{"https://console.example.com", "https://ops.example.com"})`. Use 1–64 explicit HTTPS authorities in configured order (normalized against canonical form; duplicates after normalization are rejected), with no wildcard, path, trailing slash, query or fragment. Certificate SANs do not enlarge this list. `Values()` and `Hosts()` provide defensive copies for introspection; use `MatchAuthority(rawHost)` to resolve the actual configured origin and host, and `MatchOrigin(value)` to match a declared origin. For unsafe requests the host must compare the exact request Origin to the *same* canonical origin resolved from Host, not simply membership in the list. Then:

1. `Validate(cfg, listen, origins)` for offline input validation. Bind an explicit IP:port. DNS names use A-label form. Native TLS requires an unambiguous SNI identity set; an IP literal can serve as the only native TLS name (ordinary IP clients omit SNI).
2. For `external`, supply your own source as shown below. For the other modes, call `Open(ctx, cfg, origins)` to start the certificate lifecycle. A nil source represents proxy mode; in ACME mode the non-nil source may initially be unready. Only Open can initiate issuance or renewal.
3. `ConfigureServer(server, cfg, origins, source)` before serving, with the server's `Addr` set to the validated binding. Use its returned listener function; do not replace its TLS configuration. Native TLS requires TLS 1.2+, supports HTTP/1.1 and HTTP/2, disables session tickets, and enforces configured SNI (IP clients may omit SNI).
4. Incorporate `source == nil || source.ReadyFor(host)` into per-name business readiness and `Ready()` for an aggregate all-names check. `Doctor(cfg, origins)` checks local certificate/adopted state without contacting a CA or DNS provider; cold ACME is valid configuration, but missing adopted certificates are not ready.
5. Drain the host HTTP server and close the non-nil source; do not forget its background reload/renewal lifecycle.

Unknown HTTP Host is rejected (421); native TLS also rejects unknown SNI and a request Host selecting a different configured name from its TLS connection (421). No default certificate fallback is used. Native modes deny handshakes when the selected verified path is invalid and refuse new app work on existing pooled connections for that unready name. Another independent verified name remains available. `WithLivenessProbe("/livez")` optionally permits a static 204 for exactly GET/HEAD on that path over an existing TLS connection, without running the app. Already-admitted requests/streams are not retroactively interrupted. In proxy mode the actual listener must be loopback. The host still owns request-origin policy, CSRF, authentication and trusted proxy behavior; the allowlist is not independent session or tenant isolation.

## Shared Manager

For a host that already owns a `*fastcert.Manager`, use `ModeExternal` and skip `Open`. Pass the same origins to both calls.

```go
cfg := https.Config{Mode: https.ModeExternal}
bindings := map[string]string{"console.example.com": "control-cert", "ops.example.com": "ops-cert"}
src, err := https.NewManagerSource(mgr, origins, bindings)
if err != nil {
    return err
}
defer src.Close()
serve, err := https.ConfigureServer(server, cfg, origins, src)
if err != nil {
    return err
}
return serve(listener)
```

Keep the source open through HTTP draining. The host owns the Manager, its challenge handlers, issuance, renewal and shutdown. `Close` invalidates only this view. `Validate` and `Doctor` check configuration offline. External mode rejects PEM, CA, reload and ACME settings. Use `ReadyFor(host)` or `Ready()` to check live availability.

`Origins.AllowsHost` checks an exact hostname without a port. Bind each hostname to its authorized certificate record ID using trusted host configuration. The source checks SNI first, then calls `Manager.LookupCertificateForID` against that exact adopted record. If the record is missing, disabled, expired, or does not cover the hostname, that host is unavailable even if another record has a matching exact or wildcard SAN. A matching exact or single-label wildcard SAN can serve a listed DNS name. The Manager enforces the presented chain validity window. The host controls which certificates may cover a given name and their trust policy. Labels do not select TLS slots. Neither fallback nor the default certificate is used. Renewal and rollback take effect on the next handshake after adoption.

## Configuration

These are `https.Config` JSON objects. The host passes its listener and immutable configured origin set separately. Mixed-mode and unavailable ACME settings are rejected, not silently degraded.

**Files**

```json
{
  "mode": "files",
  "cert_file": "/var/lib/app/tls/current/fullchain.pem",
  "key_file": "/var/lib/app/tls/current/privkey.pem",
  "root_dir": "/var/lib/app/tls",
  "reload_interval": "10m"
}
```

The top-level pair is a shared SAN pair; it must verify for **every** configured host, and rotation adopts the verified generation as one shared bundle. The pair must be distinct, absolute, same-directory regular files. Point `root_dir` to a stable trusted non-symlink, non-root directory for atomic version switches; paths to the pair may traverse a `current` link inside it. Keep the directory tree operator-controlled and publish the complete new generation before switching the link. Unix key modes 0400/0600 or trusted-group 0440/0640 are accepted; do not grant other users key access. Opening the source reads the initial pair immediately. Background polling defaults to **10 minutes**; set `reload_interval` to override it (100ms–1h), or set `disable_reload: true` without an interval for a static pair. A validated rotation is used for new handshakes; existing TLS connections are not interrupted.

Verify SAN, serverAuth and the whole certificate path against system roots or a provided absolute `ca_file` (replacement trust roots, not client mTLS). Any explicit trust file must be regular, not a symlink, and its immediate parent and file must not be group/other writable. The client still needs corresponding CA trust. Missing/invalid initial files prevent serving; a rejected generation keeps the last validated chain only until its verified path expires. This mode is suitable for multiple replicas consuming centrally published certificates.

For independent certificates, replace the top-level `cert_file`, `key_file`, `root_dir` with `certificates`, a list of explicit hostname groups:

```json
{
  "mode": "files",
  "reload_interval": "10m",
  "certificates": [
    {"hosts":["console.example.com"],"cert_file":"/var/lib/app/console/current/fullchain.pem","key_file":"/var/lib/app/console/current/privkey.pem","root_dir":"/var/lib/app/console"},
    {"hosts":["ops.example.com"],"cert_file":"/var/lib/app/ops/current/fullchain.pem","key_file":"/var/lib/app/ops/current/privkey.pem","root_dir":"/var/lib/app/ops"}
  ]
}
```

Every configured hostname must occur in exactly one group; no unknown hosts, duplicates or missing groups. A group can itself share a SAN pair for all its listed hosts. Trust `ca_file` and `reload_interval` apply globally; all groups must verify initially or startup fails. During serving, one independent group's failed reload/expiry does not replace another's verified pair.

**ACME**

```json
{
  "mode": "acme",
  "acme": {
    "email": "ops@example.com",
    "accept_terms": true,
    "state_dir": "/var/lib/app/acme",
    "seal_key_file": "/etc/app/acme-seal.key",
    "challenge": "http-01",
    "http_listen": "0.0.0.0:8080"
  }
}
```

The default CA is Let's Encrypt production. `directory_url` and optional `directory_ca_file` set the ACME directory and its HTTPS trust separately from the issued chain's `ca_file`. Ordinary builds reject loopback CA directories; local test overrides are test-only. Never start this mode merely to test config syntax. Create the state directory owned by the effective Unix service user, mode 0700, and use an absolute owner-only (0400/0600) regular seal-key file containing a non-zero 32-byte raw, hex, or base64 key (loaded via `cryptox.ReadKey32File`). Keep the state and key together in secure backups. Do not share this single-writer file state across hosts. For replicated services prefer central issuance/edge termination or `files`.

| Challenge | Requirements |
| --- | --- |
| `http-01` (default) | For each configured name, public TCP 80 routes `/.well-known/acme-challenge/` to the dedicated listener (default `0.0.0.0:80`; use an unprivileged internal port with correct edge routing). No DNS API credentials. |
| `tls-alpn-01` | For each configured name, public TCP 443 routes the original TLS handshake and `acme-tls/1` to this HTTPS listener; no prior HTTP TLS termination. No DNS API credentials. |
| `dns-01` | Compile the needed driver, remove `http_listen`, configure `dns_provider`, an absolute owner-only `dns_credentials_file`, and optionally one explicit `dns_zone` encompassing all configured DNS names. When omitted, discovery runs per hostname during DNS challenge preparation (not static config validation). |

For DNS-01 the credential file is a strict JSON object with string fields. Canonical providers: `cloudflare` (`api_token`) and `tencentcloud` (`secret_id`, `secret_key`), enabled by corresponding `dns_*` tags. TXT record TTL is 600s. Restrict credentials to required zone operations, never place credentials into application config, and do not expose secret values, challenges or PEM keys in logs. A stale generation or a changed fingerprint under the same generation never replaces the last verified certificate; a legitimate rollback must use a new generation. The runtime keeps an independent adopted certificate and renewal record for each configured concrete canonical DNS name, with a shared issuer configuration and state lock; renewal uses the existing serialized manager rather than concurrent CA orders. An existing single-name record for the same hostname and issuer is retained. Removing an allowed name disables its managed record and renewal while preserving encrypted state and keys; re-adding the same name reuses the record. Foreign/ambiguous records or issuer mismatch reject state adoption. HTTP-01 matches the named allowlisted challenge Host; ALPN matches the named allowlisted SNI and challenge protocol. It does not do wildcard, IP ACME, on-demand issuing, shared-state HA or automatic fallback to plaintext.

## Verification and release qualification

From the FastCert root, the [tooling guide](../tools/README.md) describes default, ACME-only, Cloudflare-only, TencentCloud-only and dual-DNS verification, including independent application modules and temporary private-CA/loopback TLS scenarios. Local checkout verification uses explicit sibling-source wiring; candidate verification uses temporary source archives at the proposed version, a fresh consumer cache and no consumer replaces. Neither proves public module availability or requests real DNS/CA issuance.

An independently consumable HTTPS source module uses its directory-prefixed Go tag (`https/vX.Y.Z`); the root tag alone is insufficient. For future versions, all SDK modules are prepared from one approved source commit, with no local replaces or synthetic candidate checksums committed. After the SDK tags are published, verify the actual HTTPS version and its dependency closure with fresh caches and standard Go checksum policy across the five feature variants. Procedures, exact commands, published-source verification and the separate CLI trigger are covered by the [tooling guide](../tools/README.md) and [release qualification](../CHANGELOG.md#release-qualification). The published v0.2.0 tags remain unchanged.
