# Automatic renewal and operations

English · [中文](renewal.zh.md) · [Cookbook](README.md) · [Host integration](host-integration.md)

For choosing an integration and assembling a Go host, see [Host integration](host-integration.md). This chapter covers renewal policy, external scheduling, centrally published PEM and distributed Managers.

## 1. Renewal policy and optional external scheduler

No external worker is required. `Enabled` and `AutoRenew` must both be true for `RenewDue` and background maintenance. Initially missing/expired certs, SAN drift and relevant signing configuration changes are due; the default lead is approximately the last third of validity, adjusted by deterministic automatic-renewal jitter. A positive `RenewBeforeSeconds` shorter than the lifetime overrides the lead; use the actual serving validity window. `WithRenewInterval` sets how often the scheduler checks eligibility, not certificate lifetime. `Manager.Renewal` reports the effective decision/next renewal time without issuing.

For an existing scheduler, `WithPeriodicRegistrar` is optional: it **replaces both** native loops with the two `PeriodicSpec` callbacks `fastcert.sync` and `fastcert.renew`. Schedule these callbacks at their declared `Interval` (sync 15 s, renew 1 h by default), propagate cancellation and report errors. Run the registered renewal callback, rather than scheduling an independent blind `Issue` or `RenewDue` on every replica. The renewal callback owns maintenance serialization and leadership; Manager shutdown invalidates old callbacks and waits for active work.

## 2. Central issuer and read-only PEM consumers

For a fleet without shared SQL, designate a single issuing process. It can use the root Manager or periodic CLI renewal (the CLI itself is invoked by a host timer). Export to a fixed operator-authorized target with `publisher.VersionedPublisher`, using the documented `baseDir/<id>/current/{fullchain.pem,privkey.pem}` layout. Export private keys only where the serving process needs them; the ledger and seal key stay with the issuer. Publishing a new generation after adoption and installing it on a remote server are separate operations; use authenticated transfer and publish the complete new remote generation before switching `current`. The publisher does not distribute files across hosts.

For a deployment-gated Manager, implement `WithDeployHook` using an approved destination and a durable, verified publication. Only return a `DeployReceipt` matching operation ID, generation and SHA-256 fingerprint when that candidate was actually installed; do not acknowledge on enqueue. A deploy failure preserves the candidate for recovery, rather than spending another CA order. An unresolved deployment requires explicit reconciliation/reset before changing its destination; the old historical reconciliation evidence is retained. See [storage and publishing](storage.md) for `Stage`/`Promote`/`Prune`, monotonic publication, permissions and uncertain commit handling.

For a consumer that does not need the HTTP runtime:

```go
package host

import (
	"context"
	"crypto/tls"

	"github.com/fastabc/fastcert/tlsstore"
)

func openPEM(ctx context.Context) (*tlsstore.ServingFileSource, *tls.Config, error) {
	src, err := tlsstore.OpenServingFileSource(ctx, tlsstore.ServingFileOptions{
		RootDir:     "/var/lib/app/tls",
		CertPath:    "/var/lib/app/tls/current/fullchain.pem",
		KeyPath:     "/var/lib/app/tls/current/privkey.pem",
		ServerNames: []string{"console.example.com", "ops.example.com"},
	})
	if err != nil {
		return nil, nil, err
	}
	return src, &tls.Config{
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		GetCertificate: src.GetCertificate,
	}, nil
}
```

Keep the source until the HTTP/TLS server is drained, use `Ready()` / `ReadyFor(host)` for readiness, and call `Stop()` on termination. It reads and verifies the initial pair, then polls file contents every 10 min by default. Set `ServingFileOptions.Interval` to override or `DisableReload` to keep the initial pair. In `https/files`, `reload_interval` accepts 100 ms–1 h; `disable_reload` must not be combined with it. The consumer does not issue or renew anything.

The certificate and key must be distinct regular absolute paths in one directory, within a trusted stable root. On Unix restrict the private key to 0400/0600, or 0440/0640 for a trusted service group; protect directories from untrusted writers and ensure readers can traverse them. The complete SAN/purpose/chain is verified against system roots or explicitly supplied trust roots. Invalid replacements leave the last verified generation until its serving path expires. New full handshakes use the adopted replacement; existing connections are not restarted. For third-party applications that load PEM only once, an application-specific reload mechanism is still required.

## 3. Shared SQL: coordinated Managers

If the service needs native certificate management across replicas, use one shared PostgreSQL or MySQL database (SQLite is appropriate for local storage) and a host-selected `database/sql` driver. Instantiate `sqlstore.New(db, sealer, sqlstore.WithDialect(sqlstore.DialectPostgres))` and `sqlstore.NewLeaser(db, sqlstore.WithLeaseDialect(sqlstore.DialectPostgres))` for PostgreSQL, checking both errors. Run their `Migrate(ctx)` methods during authorized schema provisioning before starting replicas. Configure every replica with the same ledger/lease tables, dialect/sealer key ring, issuer configuration and `WithStore(store)` / `WithLeaser(leaser)`. Keep clocks synchronized and use compatible versions.

The periodic renewal callback acquires and renews a fenced maintenance lease; losing it cancels maintenance. A database wait that consumes the lease validity window is treated as a lost lease, not successful renewal. Per-certificate transactions fence operations. Every replica syncs store changes (default 15 s) and refreshes its adopted in-memory snapshot; unchanged metadata requires no bundle decryption. A shared database/lease does **not** route ACME challenges or instantly synchronize all serving nodes. Use DNS-01 with one authorized provider configuration where practical, or deliberately route HTTP-01/TLS-ALPN-01 proofs to challenge-capable ingress using the shared state. Direct manual `Issue`/`RenewDue` calls are not maintenance-leader elections. Arrange any immediate first scan through a single designated coordinator, or let the registered fenced maintenance callback run; avoid launching one direct scan per replica.

## 4. Operational checklist and troubleshooting

- Verify host DNS, public challenge reachability or DNS-provider zone/credentials, service time, correct CA trust and protected state before enabling issuance. Use the offline checks first; cold startup readiness may be false until the first certificate is adopted.
- Observe the current persisted operation, not only a certificate's present serving status. `IssueAsync` returns acceptance immediately, not success; use the run ID/terminal status (or the management API stream followed by a read). Only adopted certificates are eligible for serving; a failed renewal need not replace a good previous generation.
- An ambiguous order/finalization/download/poll timeout is `unknown` (`order_unconfirmed` / `order_poll_timeout`). Reconcile the exact operation and its CA outcome before explicitly resetting with `ResetRun(ctx, certID, operationID)` to abandon it, if appropriate. Force cannot bypass this fence or CA retry backoff. Confirmed invalid orders remain retryable. Deployment failure may preserve a validated candidate for retry; inspect that candidate instead of automatically issuing again.
- For `ErrCommitPending`, reconcile through a normal store operation; it is not proof of rollback. Never downgrade or delete a pending ledger journal to retry. Keep encrypted backups and preserve the last-good serving generation.
- Monitor certificate expiry/serving-path validity, per-name readiness, renewal errors and durable publication; report only redacted diagnostics. Do not expose secret key files, credentials, challenge tokens or unredacted private operation drafts.

Related references: [HTTPS runtime](../../https/README.md) · [Storage & publishing](storage.md) · [DNS drivers](../../dns/README.md) · [CLI](../../cmd/fastcert/README.md).
