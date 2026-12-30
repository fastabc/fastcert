# Management API and FastUI

English · [中文](management.zh.md) · [Cookbook](README.md)

Mount [`httpapi`](../../httpapi) in your application's authorized HTTP router. Management UI is supplied separately by FastUI's `@fastabc/plugin-cert`. The host owns authentication, per-certificate authorization, step-up and auditing; FastCert is not an identity system.

Construct an `http.Handler` with `httpapi.NewHandler(httpapi.Config{...})` and mount it in the host's existing API. Authenticate and authorize the management routes: with no AuthHook, ordinary routes rely on the host's outer router and do not enforce authorization by themselves. For AuthHook-based hosts, enforce certificate scope on each resource (use `httpapi.AllActions()` to enumerate every action constant). Write access or step-up alone does not grant access to other certificates. Wire the Manager's audit hook (`WithAuditHook`) — `httpapi` routes all management audit events through `Manager.EmitAudit` — and `StepUpHook` for sensitive actions (return `httpapi.ErrStepUpTOTPRequired` when TOTP verification is required). Cookie/CSRF, session identity and cross-tenant isolation remain the host's responsibility.

## Client contracts

All management API paths are relative to the actual mount.

v0.4.0 exposes capability flags in `features`; previous duplicate top-level `supports_*` fields are removed. The overview is a compact projection, not a full certificate record. Where an explicit AuthHook is configured, recent operation details and batch actions enforce resource-level authorization.

### Conditional writes

POST creates only (duplicate ID: 409). GET/list return `version`; single GET/POST/PUT return a quoted strong ETag. Certificate PUT/DELETE and settings PUT require `If-Match` (missing 428, malformed 400, stale 412, missing object 404). DNS credential POST creates only; PUT/DELETE require the exact `If-Match`. Provider identity is immutable.

### Certificate labels

Use `CertificateRecord.Labels` or send `"labels":{"tenant":"default","mesh_dist":"edge-wildcard"}` on certificate POST or PUT. Each certificate can have up to 16 case-sensitive entries. Keys start with an ASCII letter or digit and allow letters, digits and `._-` (1–63 characters). Values also allow `:/@+` (0–128 characters). `fastcert.ValidCertificateLabel` rejects reserved credential prefixes such as `key`, `secret`, `token`, `password` and `eab`, regardless of case. Values are public metadata. Never put credentials in them.

List and detail responses include nonempty labels. `GET /certificates?label=tenant:default` matches one exact pair. Encode a literal plus as `%2B`. An empty value requires the key to be present. Repeated or malformed filters return 400. FastUI uses one `key=value` per line and accepts the same syntax in list search. The host must enforce tenant scope on reads and authorize destination changes on writes. Anyone with certificate write access can change routing labels. A caller can omit the list filter. On a shared inventory the generic list grant covers the whole collection; reserve it for inventory-wide operators, or expose a host-scoped projection instead.

Omit labels (nil in Go) to keep them on update. A supplied object replaces the set, including `{}` to clear. PUT requires the current strong `If-Match`. Label changes advance the configuration version without changing issuance identity or redeploying the current bundle. Active operations and unconfirmed external deployments block rerouting. Reconcile the previous destination before resetting a failed deployment.

`DeployRequest.Labels` is a copy of the current labels, including when an archive is restored. `Trigger` is `issue` before the first adoption, `renew` for subsequent issuance and `rollback` only during `RollbackBundleVersion`. Only that last path sets `IsRollback`. Caller-provided run metadata cannot enable rollback. Always verify the deployment and return the exact receipt.

With shared management and edge certificates, choose the purpose, tenant and target from **trusted host policy keyed by certificate ID**, not writable labels, query parameters or the rollback flag. If distribution is required, reject missing publisher configuration before enabling that record and return an error when the publisher cannot acknowledge the exact candidate. Never manufacture a successful receipt. Authority acceptance and the nodes actually serving the new certificate are separate observations. Configure any required step-up and audit for rollback in the host.

### Issuance

`POST /certificates/{id}/issue` returns 202 and durable `operation_id`, not a completed certificate. Check `GET /certificates/{id}/operations/{operationId}` or its `/events` stream; disconnect is not success. A 409 involving an existing operation discloses its ID/state only with an independent certificate-scoped operation-history grant; the newly accepted 202 still returns its own operation receipt. Reset needs the exact eligible `operation_id`, cancellation the matching active `operation_id`. `Manager.Issue` is synchronous. `OperationBroker` replays up to 64 events per operation, evicting the oldest inactive operations first above 256; use persisted `ListOperations` for history.

The operation ledger at `GET /operations` uses separate `purpose` (e.g. `issue`, `renew`, `rollback`) and `trigger` (e.g. `api`, `cli`, `scheduler`) filters, plus `has_dns_cleanup` for pending DNS cleanup. There is no `kind` alias. Batch mutations require `certificates.write`, with the additional issue or delete grant for those actions (maximum 100 IDs).

### Read model

Coarse `operation_activity` (`idle`, `active`, `attention`, `unavailable`) is independent of the serving generation. Detailed `last_operation_state`, `last_operation_id` and `last_error` need an affirmative certificate-scoped `certificates.runs` AuthHook check. Independently authorized `/operations` identifies the exact current operation using `is_current_operation`, including outer-router authorization. `CertInfo` uses `issuer_display_name` / `subject_display_name`.

### Credentials and settings

For preflight with a named certificate ID, the server requires independent `certificates.read` on that certificate before reusing hidden configuration. Use a stateless preflight without an ID for a new specification. With no AuthHook, the host outer router remains responsible for authorization.

`default_eab` / `eab` reads expose only `kid` and `configured`. Omit on edit to retain; send `{"action":"replace","kid":"…","hmac_key":"…"}` or `{"action":"clear"}` with the respective `settings.eab.write` / `certificates.eab.write` permission and configured audit approval. Unknown CA or invalid durations are rejected; zero DNS timeout/poll/delay restore 120/2/15 s. Inheriting `custom` CA requires a certificate-specific `custom_directory_url`. HTTP create defaults omitted `auto_renew` to false; edits retain omitted values.

### Dynamic DNS forms

`GET /dns/providers` (`dns.read`) returns registered definitions, availability and safe field metadata. Only available definitions are selectable. The form uses field keys, labels, types, required/secret markers, aliases, defaults and hints; known schemas validate credential writes; factory-only drivers advertise `schema_known=false` for generic key/value forms. Never round-trip masked secrets or expose actual credentials in descriptors.

Provider definitions expose `requires_zone` and `auto_zone`. For automatic-capable DNS-01 providers, omit or clear `dns_zone` to discover the authoritative zone; an explicit value is the override. The non-mutating preflight `dns_zone` check includes `dns_zones` rows with `identifier`, `zone` and `effective_fqdn`, including one result per successfully resolved SAN. An error or partial result is not ready to issue. The client must not save these results as certificate configuration; issuance rechecks target routing, and FastCert records the exact zone and owner before calling a writer. Zone discovery is not proof that the credential may write DNS records.

### Publishing, bundle versions, and key access

Issuance and operation history omit private keys. `POST /certificates/{id}/export-key` requires host step-up approval (403 without a hook) and emits a single `certificate.export_key` audit event via `Manager`. The host can expose named targets via `GET /certificates/{id}/publish-targets` and `POST /certificates/{id}/publish` with `target_id`, `expected_generation`, `expected_fingerprint`, plus the separate `certificates.publish_key` permission and step-up for key inclusion. Do not accept raw server paths from a management UI; no configured targets means no publication option.

Archived bundle generations are exposed via `GET /certificates/{id}/versions` (`certificates.read`), `GET /certificates/{id}/versions/{generation}/bundle` (`certificates.read`, public PEM only — never private keys), and `POST /certificates/{id}/versions/{generation}/rollback` (`certificates.rollback`, requires `If-Match` matching the certificate's current version and promotes the archived generation monotonically as `CurrentGeneration + 1`). Closing the request cancels a rollback only before the deploy hook runs; afterwards the manager finishes deployment and adoption.

A publish receipt confirms file placement for the exact generation and fingerprint, not that a destination application has already reloaded the certificate. See [DNS driver configuration](../../dns/README.md) and [storage and publishing](storage.md).
