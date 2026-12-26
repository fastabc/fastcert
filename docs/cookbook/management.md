# Management API and FastUI

English · [中文](management.zh.md) · [Cookbook](README.md)

Mount [`webapi`](../../webapi) in your application's authorized HTTP router. Management UI is supplied separately by FastUI's `@fastabc/plugin-cert`. The host owns authentication, per-certificate authorization, step-up and auditing; FastCert is not an identity system.

Construct an `http.Handler` with `webapi.NewHandler(webapi.Config{...})` and mount it in the host's existing API. Authenticate and authorize the management routes: with no AuthHook, ordinary routes rely on the host's outer router and do not enforce authorization by themselves. For AuthHook-based hosts, enforce certificate scope on each resource (use `webapi.AllActions()` to enumerate every action constant). Write access or step-up alone does not grant access to other certificates. Wire the Manager's audit hook (`WithAuditHook`) — `webapi` routes all management audit events through `Manager.EmitAudit` — and `StepUpHook` for sensitive actions (return `webapi.ErrStepUpTOTPRequired` when TOTP verification is required). Cookie/CSRF, session identity and cross-tenant isolation remain the host's responsibility.

## Client contracts

All management API paths are relative to the actual mount.

### Conditional writes

POST creates only (duplicate ID: 409). GET/list return `version`; single GET/POST/PUT return a quoted strong ETag. Certificate PUT/DELETE and settings PUT require `If-Match` (missing 428, malformed 400, stale 412, missing object 404). DNS credential POST creates only; PUT/DELETE require the exact `If-Match`. Provider identity is immutable.

### Issuance

`POST /certificates/{id}/issue` returns 202 and durable `operation_id`, not a completed certificate. Check `GET /certificates/{id}/runs/{runId}` or its `/events` stream; disconnect is not success. A 409 involving an existing operation discloses its ID/state only with an independent certificate-scoped run grant; the newly accepted 202 still returns its own operation receipt. Reset needs the exact eligible `operation_id`, cancellation the matching active `operation_id`. `Manager.Issue` is synchronous. `RunBroker` replays up to 64 events per run, evicting the oldest inactive runs first above 256; use persisted `ListRuns` for history.

### Read model

Coarse `operation_activity` (`idle`, `active`, `attention`, `unavailable`) is independent of the serving generation. Detailed `last_run_state`, `last_run_id` and `last_error` need an affirmative certificate-scoped `certificates.runs` AuthHook check. Independently authorized `/runs` identifies the exact current operation using `is_current_operation`, including outer-router authorization. `CertInfo` uses `issuer_display_name` / `subject_display_name`.

### Credentials and settings

For preflight with a named certificate ID, the server requires independent `certificates.read` on that certificate before reusing hidden configuration. Use a stateless preflight without an ID for a new specification. With no AuthHook, the host outer router remains responsible for authorization.

`default_eab` / `eab` reads expose only `kid` and `configured`. Omit on edit to retain; send `{"action":"replace","kid":"…","hmac_key":"…"}` or `{"action":"clear"}` with the respective `settings.eab.write` / `certificates.eab.write` permission and configured audit approval. Unknown CA or invalid durations are rejected; zero DNS timeout/poll/delay restore 120/2/15 s. Inheriting `custom` CA requires a certificate-specific `custom_directory_url`. HTTP create defaults omitted `auto_renew` to false; edits retain omitted values.

### Dynamic DNS forms

`GET /dns/providers` (`dns.read`) returns registered definitions, availability and safe field metadata. Only available definitions are selectable. The form uses field keys, labels, types, required/secret markers, aliases, defaults and hints; known schemas validate credential writes; factory-only drivers advertise `schema_known=false` for generic key/value forms. Never round-trip masked secrets or expose actual credentials in descriptors.

### Publishing, bundle versions, and key access

Issue/run history omit private keys. `POST /certificates/{id}/export-key` requires host step-up approval (403 without a hook) and emits a single `certificate.export_key` audit event via `Manager`. The host can expose named targets via `GET /certificates/{id}/publish-targets` and `POST /certificates/{id}/publish` with `target_id`, `expected_generation`, `expected_fingerprint`, plus the separate `certificates.publish_key` permission and step-up for key inclusion. Do not accept raw server paths from a management UI; no configured targets means no publication option.

Archived bundle generations are exposed via `GET /certificates/{id}/versions` (`certificates.read`), `GET /certificates/{id}/versions/{generation}/bundle` (`certificates.read`, public PEM only — never private keys), and `POST /certificates/{id}/versions/{generation}/rollback` (`certificates.rollback`, requires `If-Match` matching the certificate's current version and promotes the archived generation monotonically as `CurrentGeneration + 1`).

A publish receipt confirms file placement for the exact generation and fingerprint, not that a destination application has already reloaded the certificate. See [DNS driver configuration](../../dns/README.md) and [storage and publishing](storage.md).
