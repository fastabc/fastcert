package fastcert

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"
)

// Issuer opens protocol-specific ACME sessions using the guarded HTTP client supplied by Manager.
type Issuer interface {
	Open(ctx context.Context, in AccountInput, httpClient *http.Client) (Session, error)
}

// Session executes ACME v2 operations under Manager's transactional checkpointing.
type Session interface {
	EnsureAccount(ctx context.Context) (accountID string, err error)
	NewOrder(ctx context.Context, req OrderRequest) (Order, error)
	GetOrder(ctx context.Context, orderURL string) (Order, error)
	GetAuthorization(ctx context.Context, authURL string) (Authorization, error)
	AcceptChallenge(ctx context.Context, challengeURL string) error
	FinalizeOrder(ctx context.Context, finalizeURL string, csrDER []byte) (Order, error)
	DownloadCertificate(ctx context.Context, certURL string) ([]byte, error)
}

// DNSTarget identifies a DNS-01 TXT challenge record.
type DNSTarget struct {
	Identifier    string
	Domain        string
	FQDN          string
	EffectiveFQDN string
	Token         string
	KeyAuth       string
	Value         string
	Zone          string
	TTL           int
}

// DNSProvider publishes and removes DNS-01 TXT challenge records.
type DNSProvider interface {
	Present(ctx context.Context, target DNSTarget) error
	CleanUp(ctx context.Context, target DNSTarget) error
}

// DNSStatefulProvider marks providers whose CleanUp relies on in-memory state from Present.
type DNSStatefulProvider interface {
	StatefulOnly() bool
}

// DNSDefaultZoneProvider optionally supplies a fixed zone already configured
// by the host. It returns a canonical lowercase zone without the trailing dot,
// or an empty string when unset. DefaultZone must not perform I/O.
// A certificate-specific zone always takes precedence.
type DNSDefaultZoneProvider interface {
	DefaultZone() string
}

// DNSCleanupProvider explicitly declares recoverable record semantics.
// PrepareTarget resolves and validates the zone before Present, without
// mutating DNS. It may discover a zone when target.Zone is empty and adjust
// TTL, but must preserve the challenge identity and record owner. An explicit
// zone must never be replaced or trigger discovery, including during cleanup.
// ExactCleanup promises deletion by exact
// name and value is safe and idempotent with a freshly constructed provider.
// Providers without this capability require manual cleanup on interruption.
type DNSCleanupProvider interface {
	PrepareTarget(context.Context, DNSTarget) (DNSTarget, error)
	ExactCleanup() bool
}

// DNSPropagationProvider supplies provider-specific propagation timeout and polling defaults.
type DNSPropagationProvider interface {
	PropagationWindow() (timeout, interval time.Duration)
}

// DNSProviderFactory creates a DNSProvider instance from resolved credential fields.
type DNSProviderFactory func(creds map[string]string) (DNSProvider, error)

// DNSCredentialField describes a single secret or config input for a DNS provider.
type DNSCredentialField struct {
	Key         string   `json:"key"`
	Aliases     []string `json:"aliases,omitempty"`
	Type        string   `json:"type,omitempty"`
	Default     string   `json:"default,omitempty"`
	Description string   `json:"description,omitempty"`
	Label       string   `json:"label"`
	Secret      bool     `json:"secret"`
	Required    bool     `json:"required"`
	EnvFallback string   `json:"env_fallback,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
}

// DNSProviderDescriptor carries metadata for dynamic UI forms and validation.
type DNSProviderDescriptor struct {
	Name         string               `json:"name"`
	DisplayName  string               `json:"display_name,omitempty"`
	Aliases      []string             `json:"aliases,omitempty"`
	Fields       []DNSCredentialField `json:"fields,omitempty"`
	Stateful     bool                 `json:"stateful,omitempty"`
	RequiresZone bool                 `json:"requires_zone,omitempty"` // the driver needs a concrete zone
	AutoZone     bool                 `json:"auto_zone,omitempty"`     // an empty zone can be discovered
	SchemaKnown  bool                 `json:"schema_known"`
	Available    bool                 `json:"available"`
}

// DNSPropagator waits for DNS-01 TXT records to propagate before CA validation.
type DNSPropagator interface {
	Wait(ctx context.Context, target DNSTarget, opts DNSPropagationOptions) error
}

// ChallengeHook lets hosts open/close temporary listeners or firewall rules around challenges.
type ChallengeHook interface {
	BeforeChallenge(ctx context.Context, challengeType, identifier string) error
	AfterChallenge(ctx context.Context, challengeType, identifier string) error
}

// DomainProof verifies host-level ownership of requested certificate identifiers.
type DomainProof interface {
	Check(ctx context.Context, domains []string, ips []string) ([]DomainProofCheckItem, error)
}

// DomainProofCheckItem reports ownership status for one normalized domain or IP.
type DomainProofCheckItem struct {
	Identifier string `json:"identifier"`
	Verified   bool   `json:"verified"`
	Reason     string `json:"reason,omitempty"`
}

// DeployHookFunc deploys a candidate certificate bundle and returns an exact DeployReceipt.
type DeployHookFunc func(ctx context.Context, req DeployRequest) (DeployReceipt, error)

// AuditEvent describes a security-relevant certificate or key operation.
type AuditEvent struct {
	Action     string            `json:"action"`
	CertID     string            `json:"cert_id,omitempty"`
	Outcome    string            `json:"outcome"`
	Actor      string            `json:"actor,omitempty"`
	Detail     string            `json:"detail,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	OccurredAt time.Time         `json:"occurred_at"`
}

// AuditHook records security audit events. Returning an error fails closed on sensitive actions.
type AuditHook func(ctx context.Context, ev AuditEvent) error

// PeriodicSpec describes a recurring maintenance task for external PeriodicRegistrar implementations.
type PeriodicSpec struct {
	Name     string
	Interval time.Duration
	Run      func(ctx context.Context) error
}

// PeriodicRegistrar optionally lets hosts schedule recurring maintenance.
// Issuance stays owned by the Manager.
type PeriodicRegistrar interface {
	RegisterPeriodic(spec PeriodicSpec) error
}

// TLSProvider exposes runtime TLS handshake and HTTP-01 challenge hooks.
type TLSProvider interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	ACMEChallenge(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	HTTP01Handler() http.Handler
}
