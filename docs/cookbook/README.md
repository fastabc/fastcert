# FastCert cookbook

English · [中文](README.zh.md) · [FastCert](../../README.md)

Practical deployment recipes organized by responsibility.

| Guide | When to read |
| --- | --- |
| [Host integration](host-integration.md) | Choose proxy/files/ACME, share a Manager or embed it directly; configure HTTPS, challenges, trust and application lifecycle. |
| [Automatic renewal and operations](renewal.md) | Cold-start scheduling, optional external scheduler, automatic PEM reload, central issuer, shared SQL and recovery. |
| [Management API](management.md) | Embed certificate management safely, permission checks, conditional writes, run history and publication. |
| [Storage & publishing](storage.md) | Ledger storage, sealing, versioned/flat publication, permissions and consistency guarantees. |

Additional references: [HTTPS runtime](../../https/README.md) · [DNS providers](../../dns/README.md) · [CLI](../../cmd/fastcert/README.md).

No external Worker is required for native automatic renewal. For application replicas that do not own issuance, prefer a trusted TLS gateway or a read-only PEM consumer.
