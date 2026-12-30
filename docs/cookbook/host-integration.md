# Host integration

English · [中文](host-integration.zh.md) · [Cookbook](README.md) · [FastCert](../../README.md)

FastCert is an embeddable certificate lifecycle library. It can issue and renew certificates without a separate Worker or scheduler. Select the smallest integration that fits the host: who terminates TLS, who owns issuance, and how certificates reach the serving process are three separate decisions.

All addresses and domain names below are examples. Replace them with operator-authorized values and verified routing. Do not use a public CA or real DNS credentials simply to test assembly or configuration.

## 1. Choose a recipe

| Integration | Automatic initial issuance | Automatic renewal | How the new certificate is loaded |
| --- | --- | --- | --- |
| `https` / `proxy` | No | No | Trusted external TLS terminator owns certificates; host listens on loopback HTTP |
| `https` / `files` or `tlsstore.ServingFileSource` | No | No | Read and verify existing PEM on startup; poll every 10 min by default |
| `https` / `external` | Host Manager | Host Manager | [Shared Manager](../../https/README.md#shared-manager) reads the current adopted snapshot |
| `https` / `acme` | Immediate asynchronous first scan | Scan every 5 min | Automatically adopt into verified in-memory slots per DNS name |
| Root `fastcert.Manager` | Missing certificate is due; first default scan after 1h, or explicitly trigger it | Scan every 1h by default | Adopt into the Manager's SNI snapshot; optional publishing for external hosts |

Choose `https` for an ordinary Go HTTPS service with a finite origin allowlist; directly embed `Manager` for wildcard/multi-SAN/IP orders, custom CA/DNS providers, management API, publication or shared distributed `objstore` coordination. Choose `files` (or `proxy` if the gateway terminates TLS) for replicas consuming centrally managed certificates.

The root module requires Go 1.26.0; all optional SDK modules require Go 1.26.0 or newer. Optional modules have their own release tags. To use a published version, select the actual reachable release of each required module; a root tag alone does not publish nested modules. See [release qualification](../../CHANGELOG.md#release-qualification).

## 2. Embed the HTTPS runtime

The example covers `proxy`, `files` and `acme`. For `external`, replace the `Open` call with `certHTTPS.NewManagerSource(mgr, origins, hostToCertID)`. The host chooses its explicit listener and public HTTPS origins separately from `https.Config`. Here is a serving function for an existing unstarted `http.Server` whose non-nil Handler already implements application authentication, authorization and CSRF protection.

```go
package host

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	certHTTPS "github.com/fastabc/fastcert/https"
)

func serveHTTPS(ctx context.Context, server *http.Server, cfg certHTTPS.Config, publicOrigins []string) error {
	if server == nil || server.Handler == nil {
		return errors.New("HTTP server and host handler required")
	}
	origins, err := certHTTPS.NewOrigins(publicOrigins)
	if err != nil {
		return err
	}
	if err := certHTTPS.Validate(cfg, server.Addr, origins); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	source, err := certHTTPS.Open(context.WithoutCancel(ctx), cfg, origins)
	if err != nil {
		return err
	}
	if source != nil {
		defer source.Close()
	}

	serve, err := certHTTPS.ConfigureServer(server, cfg, origins, source)
	if err != nil {
		return err
	}
	drained := make(chan error, 1)
	go func() {
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := server.Shutdown(drain)
		if err != nil {
			_ = server.Close()
		}
		drained <- err
	}()
	err = serve(listener)
	stop()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, <-drained)
}
```

The configured listener must be an explicit IP:port (set appropriate HTTP timeouts on the server). Configure 1–64 exact canonical HTTPS origins, e.g. `https://console.example.com` and `https://ops.example.com`. No wildcard Origin, path, trailing slash, query or fragment. Native TLS cannot mix IP literals with multiple SNI names. The code drains HTTP before closing the certificate source. The [runnable diagnostic example](../../https/examples/server/main.go) also shows signal handling and offline `-check`.

- `Validate` checks local configuration without starting listeners or contacting a CA/DNS service. `Doctor` checks local certificate/adopted state; a valid cold ACME configuration is not yet ready. Only `Open` starts the lifecycle; its returned source is nil in proxy mode.
- Native TLS uses TLS 1.2+, HTTP/1.1 and HTTP/2. The HTTPS runtime owns TLS configuration and session-ticket rejection; do not overwrite it. It rejects unknown SNI and unknown or mismatching HTTP Host; a certificate covering multiple names does not enlarge the allowlist.
- Include `source == nil || source.ReadyFor(host)` in per-name certificate readiness; `Ready()` reports readiness for all names. A cold or expired certificate is not served. A healthy independent name is not blocked by another name's renewal failure.
- The host must still enforce permissions and application readiness, verify unsafe request Origin against the **same** configured origin selected by Host, and trust forwarded headers only from known proxies. The origin list is not session or tenant isolation.

### 2.1. Proxy: TLS terminates at a trusted gateway

```json
{"mode":"proxy"}
```

Bind the HTTP host to an explicit loopback address, e.g. `127.0.0.1:8080`, not all interfaces. Configure the gateway to terminate TLS for the declared public origins and preserve their allowed Host. No ACME account, DNS driver or PEM source is needed in this application. Issuance and renewal belong entirely to the gateway.

### 2.2. Files: consume a published PEM generation

```json
{
  "mode":"files",
  "root_dir":"/var/lib/app/tls",
  "cert_file":"/var/lib/app/tls/current/fullchain.pem",
  "key_file":"/var/lib/app/tls/current/privkey.pem",
  "reload_interval":"10m"
}
```

The top-level pair is one shared SAN certificate covering every allowed host. For independent certificates use `certificates` (groups of `hosts`, `cert_file`, `key_file`, `root_dir`): every configured host is mapped exactly once. The `root_dir` is stable, trusted and not a symlink, while `current` may be a relative link to a complete generation inside that root. See [central issuance and read-only PEM consumers](renewal.md#2-central-issuer-and-read-only-pem-consumers) for publication and permissions.

### 2.3. ACME: the host issues and renews

Add the explicit build tags; normal HTTPS builds have no ACME client:

```sh
# HTTP-01 / TLS-ALPN-01
go build -tags fastcert_acme ./...
# DNS-01 with Cloudflare, or use dns_tencentcloud instead
go build -tags fastcert_acme,dns_cloudflare ./...
```

Prepare an absolute, non-symlink `state_dir` owned by the service's effective UID, mode 0700. Provision one persistent absolute seal-key file containing a non-zero 32-byte key (raw binary, 64-char hex, or base64, loaded via `cryptox.ReadKey32File`). Use a trusted directory and owner-only 0400 or 0600 permissions. On Unix, **only on first installation**, as the service user with the protected parent directory already created:

```sh
(umask 077; set -C; head -c 32 /dev/urandom > /etc/app/acme-seal.key)
```

The no-clobber shell option prevents overwriting an existing regular file. Never re-create the key during startup or rotation; back up the encrypted state and its seal key securely and separately from public files. The HTTPS ACME state ownership check currently requires Unix; on non-Unix builds it fails closed.

HTTP-01 configuration (listen port is independent of the public HTTPS port):

```json
{
  "mode":"acme",
  "acme":{
    "email":"ops@example.com",
    "accept_terms":true,
    "state_dir":"/var/lib/app/acme",
    "seal_key_file":"/etc/app/acme-seal.key",
    "challenge":"http-01",
    "http_listen":"127.0.0.1:8081"
  }
}
```

Select `http_listen` to match the ingress topology; the example assumes a local gateway forwarding public HTTP challenges. For direct validation on port 80, the listener must itself be public and reachable. Put only the dedicated validation route on the public HTTP ingress.

| ACME challenge | Required ingress/extra settings |
| --- | --- |
| HTTP-01 (default) | Public TCP 80 for every name, forwarding `/.well-known/acme-challenge/` unmodified, including Host, to the challenge listener. No DNS credentials; unsuitable for wildcard DNS certificates. |
| TLS-ALPN-01 | Set `challenge: "tls-alpn-01"` and omit `http_listen`. Public TCP 443 must carry the original TLS handshake with `acme-tls/1` to this server, not be terminated by an HTTP reverse proxy. No DNS credentials; no wildcard. |
| DNS-01 | Set `challenge: "dns-01"`, omit `http_listen`; specify `dns_provider` and `dns_credentials_file`, with optional `dns_zone` override. No public challenge listener. Without an override, the compiled driver discovers the zone for each hostname; with one, all configured names must belong to that zone. |

For DNS-01 use an owner-only JSON string-object credential file (absolute path), with fields `api_token` for Cloudflare or `secret_id` and `secret_key` for TencentCloud. Use the matching `dns_cloudflare` or `dns_tencentcloud` build tag. TXT TTL is 600 s; scope DNS credentials to the required zone operations. Do not put real credentials in example config or logs.

Default CA: Let's Encrypt production. For a different trusted CA, configure `directory_url` and, when required, `directory_ca_file` (HTTPS trust for the directory). The top-level `ca_file` instead controls trust of the issued serving chain; it is not client mTLS. Use separate state/keys when testing a different CA. Review CA terms before setting `accept_terms`; use offline validation and isolated test CA for integration verification.

`Open` manages one independent certificate record **per concrete DNS hostname**, sharing one issuer configuration, account and local single-writer state; this is not one multi-SAN order. The initial scan is asynchronous (bounded to 10 min), maintenance scans every 5 min, and the verified adoption watcher checks every 5 s. Enable reachable challenge ingress and start serving promptly, especially for TLS-ALPN-01. Renewal completes through durable adoption and replaces the serving slot without restarting the application. Removed allowed names stop issuance and renewal while encrypted state is retained.

Use direct Manager for wildcard, IP or multi-SAN ACME orders, custom DNS drivers, on-demand issuance, or distributed `objstore`-coordinated replicas. Do not share an HTTPS-mode ACME state directory across hosts. See the [HTTPS runtime reference](../../https/README.md) for precise mode fields, validation and release gates.

## 3. Embed Manager: custom issuance and renewal

A host that needs the underlying lifecycle can use `fastcert.Manager` directly. The default store is in-memory (`fastkit/objstore/memory`); it is not durable. Use protected persistent `fastkit/objstore/file` (or `objstore/etcd`) wrapped with `fastkit/objstore/encrypted` for production. The host owns record admission, assembly and challenge routing.

This assembly prepares one host-owned record with HTTP-01. It does **not** start the Manager or initiate a certificate request; `domain` and `email` must be host-authorized. Reuse a stable certificate ID for a given spec and do not overwrite API-managed records unconditionally at every restart.

```go
package host

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/acmex"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
)

func prepareManager(ctx context.Context, stateDir, domain, email string, key32 [32]byte) (_ *fastcert.Manager, closeStore func() error, err error) {
	kr, err := cryptox.NewStaticKeyRing("app-v1", map[string][32]byte{"app-v1": key32})
	if err != nil {
		return nil, nil, err
	}
	raw, err := file.Open(stateDir, file.Options{})
	if err != nil {
		_ = kr.Close()
		return nil, nil, err
	}
	enc, err := encrypted.Wrap(raw, encrypted.Policy{
		Scope:      "example.com/certs",
		ProtectAll: true,
		Keys:       kr,
	})
	if err != nil {
		_ = raw.Close()
		_ = kr.Close()
		return nil, nil, err
	}
	cleanup := func() error {
		return errors.Join(enc.Close(), kr.Close(), raw.Close())
	}
	defer func() {
		if err != nil {
			_ = cleanup()
		}
	}()
	mgr, err := fastcert.New(
		fastcert.WithStore(enc),
		fastcert.WithIssuer(acmex.NewIssuer()),
		fastcert.WithRenewInterval(15*time.Minute),
	)
	if err != nil {
		return nil, nil, err
	}
	_, err = mgr.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "app", Domains: []string{domain}, Email: email,
		CA: fastcert.CALetsEncrypt, ChallengeType: fastcert.ChallengeHTTP01,
		KeyType: fastcert.KeyTypeEC256, Enabled: true, AutoRenew: true,
	})
	if err != nil {
		return nil, nil, err
	}
	return mgr, cleanup, nil
}

// A DNS-only, single-host TLS configuration. Enforce the same authority on
// HTTP requests; do not enable default or on-demand fallback on this path.
func tlsForName(mgr *fastcert.Manager, authorizedDNSName string) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h == nil || !strings.EqualFold(h.ServerName, authorizedDNSName) {
				return nil, errors.New("unrecognized TLS name")
			}
			return mgr.LookupCertificate(h)
		},
	}
}
```

Lifecycle on a single issuing host:

1. Prepare secure storage and the issuer. Use the same secret key ring on restart; without `objstore/encrypted.Wrap`, storage is not encrypted. Mount `mgr.HTTP01Handler()` only at `fastcert.HTTP01Prefix` on the dedicated HTTP-01 route, and have public port 80 reach it before issuance. Bind native TLS using the host's authorized SNI/Host policy.
2. Call `mgr.Start(ctx)` and check its error. It refreshes persisted certificates, recovers expired operations and starts native sync/renew loops. The default renewal interval is 1 h; the example sets 15 min. `Start` does **not** immediately call `RenewDue`. `Start`'s context bounds initialization; explicit `Shutdown` owns the running lifecycle.
3. To bootstrap now, call `mgr.RenewDue(firstCtx)` once (with a host-managed, bounded context) after the challenge route is reachable. This scans enabled, auto-renewing, due records and returns a count and error. For a nonblocking startup, run this call in a tracked goroutine, observe its result and cancel/join it during shutdown. Otherwise the first normal scan handles certificates that have never been issued. A manual `mgr.Issue(ctx, id, fastcert.IssueOptions{})` is a separate synchronous operation.
4. `Manager` publishes adopted certificates automatically. For strict SNI use `LookupCertificate` inside the host's name policy, not `GetCertificate` with default/fallback behavior. Check name-specific readiness using a real matching lookup; enforce hostname, appropriate issued-chain trust and request authorization in the host (the HTTPS runtime supplies stricter serving-path trust checks). `WithTrustedRoots` configures network trust for ACME directory connections, not the application's TLS trust policy.
5. Drain HTTP/TLS; cancel host-owned first-scan work; call `mgr.Shutdown(drainCtx)` and wait for completion, then close the encrypted wrapper, key ring, and underlying store. A closed Manager is terminal; create a new one to restart. Do not close/erase secrets while an issuance cleanup is running.

For other challenge types:

- DNS-01: `Domains: []string{"example.com", "*.example.com"}` is a single multi-SAN order when configured with `ChallengeDNS01`. Register the selected DNS adapter and its provider definition (e.g. `libdns.RegisterAll(mgr)` after compiling the desired driver), attach `WithDNSPropagator(prop.New())`, and set `DNSProvider`, `DNSZone` and the correct credential ID/configuration. Never infer the DNS zone or use unscoped secrets. See [DNS providers](../../dns/README.md).
- TLS-ALPN-01: additionally enable `WithTLSALPNEnabled(true)`; the host must route **only** an exclusive `fastcert.ACMEProtocol` handshake into an isolated challenge TLS configuration using `mgr.ACMEChallenge`. Keep ordinary application TLS and allowed-SNI routing separate. Simply enabling the flag, or adding ALPN to an ordinary app TLS profile, is insufficient. The [HTTPS runtime](../../https/README.md) already handles this separation.
- Public IP certificates require an issuer/CA profile that supports the requested IP SAN and HTTP-01 or TLS-ALPN-01; wildcards require DNS-01. IP clients can omit SNI; use an explicit listener policy. For dynamic SNI, `ondemand.New(ondemand.Config{...})` requires an issuance callback and at least one valid admission guard (allowlist, trusted ask service or decider). Apply host ownership/tenant authorization to both existing and new certificates; an issuance guard is not HTTP authorization. Do not issue for arbitrary client-supplied names.

If exposing `httpapi.NewHandler` or FastUI's certificate plugin, mount it behind authenticated, resource-scoped host authorization and audit; do not expose an unauthenticated management API. Configure `AuthHook`, actor/audit and private-key export `StepUpHook` where required. The host owns the publication allowlist and credential boundaries.

Next: [renewal scheduling, PEM publication, replicas and troubleshooting](renewal.md).

### Host bootstrap, rollback, and HTTP API admission

- Call `Manager.InitializeSettings(ctx, seed)` once on startup instead of comparing a default CA returned by `GetSettings`. Each replica may call it. Exactly one inserts the settings row; later calls return the effective stored settings without replacing an operator's changes. Keep the returned settings private, as they may contain EAB credentials.
- On deployment, `DeployRequest.Generation` names the new candidate. On rollback only, `RollbackSource` identifies the verified historical certificate ID and generation. Bind that reference to the authorized publication target and retained manifest; do not derive it from a fingerprint, label, or the rollback flag. A distribution receipt does not prove a running listener adopted the certificate.
- `httpapi.Routes()` describes the handlers actually registered by `NewHandler`. A host can match explicit operation IDs to its own authorization and forwarding policy. The unconditional route action is a floor, not the whole policy: preserve certificate/target checks, EAB-specific authorization and private-key step-up inside the handler. Unknown operations should not be granted or forwarded automatically.
