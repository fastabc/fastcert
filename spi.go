package fastcert

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"
)

// Record represents a persisted ledger entry returned by Store.Get / Store.List.
type Record struct {
	Collection string
	ID         string
	Data       []byte
	UpdatedAt  time.Time
	Revision   uint64
}

// RecordMeta carries lightweight metadata for zero-decryption change detection.
type RecordMeta struct {
	Collection string
	ID         string
	UpdatedAt  time.Time
	Revision   uint64
}

// Store defines the persistence contract used by fastcert.Manager and its subpackages.
type Store interface {
	Get(ctx context.Context, collection, id string) (Record, error)
	Put(ctx context.Context, collection, id string, data []byte) error
	Delete(ctx context.Context, collection, id string) error
	List(ctx context.Context, collection string) ([]Record, error)
	ListMeta(ctx context.Context, collection string) ([]RecordMeta, error)
	WithTx(ctx context.Context, fn func(tx Tx) error) error
}

// Tx extends Store with transactional row/bucket fencing.
type Tx interface {
	Store
	Fence(ctx context.Context, key string) error
}

// Sealer encrypts and authenticates ledger records at rest using explicit AAD.
// Implementations remain pluggable so hosts can preserve custom envelope/AAD formats.
type Sealer interface {
	Seal(plaintext, aad []byte) (string, error)
	Open(envelope string, aad []byte) ([]byte, error)
	ActiveKeyID() string
}

// Lease represents an active non-fencing distributed leadership lease.
type Lease interface {
	Owner() string
	ExpiresAt() time.Time
	Renew(ctx context.Context, ttl time.Duration) error
	Release(ctx context.Context) error
}

// Leaser coordinates background renewal/recovery leadership across replicas.
type Leaser interface {
	Acquire(ctx context.Context, name string, ttl time.Duration) (Lease, bool, error)
}

// NoopLeaser grants immediate local leadership for single-instance deployments.
type NoopLeaser struct{}

func (NoopLeaser) Acquire(_ context.Context, _ string, ttl time.Duration) (Lease, bool, error) {
	return noopLease{exp: time.Now().UTC().Add(ttl)}, true, nil
}

type noopLease struct{ exp time.Time }

func (l noopLease) Owner() string                                  { return "local" }
func (l noopLease) ExpiresAt() time.Time                           { return l.exp }
func (l noopLease) Renew(_ context.Context, _ time.Duration) error { return nil }
func (l noopLease) Release(_ context.Context) error                { return nil }

// Issuer opens protocol-specific ACME sessions using the guarded HTTP client supplied by Manager.
type Issuer interface {
	Open(ctx context.Context, in AccountInput, httpClient *http.Client) (Session, error)
}

// NetworkStackIssuer optionally locks the outbound IP family policy at the host level.
type NetworkStackIssuer interface {
	NetworkStackPolicy() (NetworkStack, bool)
}

// DNSClientConfigurer optionally lets an Issuer synchronize resolver settings prior to DNS calls.
type DNSClientConfigurer interface {
	ConfigureDNSClient(stack NetworkStack, recursiveNameservers []string)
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

// DNSCleanupProvider explicitly declares recoverable record semantics.
// PrepareTarget resolves the actual zone and record identity before Present,
// without mutating the DNS service. ExactCleanup promises deletion by exact
// name and value is safe and idempotent with a freshly constructed provider.
// Providers without this capability require manual cleanup on interruption.
type DNSCleanupProvider interface {
	PrepareTarget(DNSTarget) (DNSTarget, error)
	ExactCleanup() bool
}

// DNSPropagationProvider supplies provider-specific propagation timeout and polling defaults.
type DNSPropagationProvider interface {
	PropagationWindow() (timeout, interval time.Duration)
}

// DNSConnectivityTester performs a non-mutating provider API credential check.
type DNSConnectivityTester interface {
	TestConnectivity(ctx context.Context, zone string) error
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
	Name        string               `json:"name"`
	DisplayName string               `json:"display_name,omitempty"`
	Aliases     []string             `json:"aliases,omitempty"`
	Fields      []DNSCredentialField `json:"fields,omitempty"`
	Stateful    bool                 `json:"stateful,omitempty"`
	SchemaKnown bool                 `json:"schema_known"`
	Available   bool                 `json:"available"`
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

// PeriodicSpec describes a recurring maintenance task for external TaskDispatcher bridges.
type PeriodicSpec struct {
	Name     string
	Interval time.Duration
	Run      func(ctx context.Context) error
}

// TaskDispatcher optionally lets hosts route background work onto an external queue/scheduler.
type TaskDispatcher interface {
	RegisterPeriodic(spec PeriodicSpec) error
	Dispatch(ctx context.Context, name string, fn func(ctx context.Context) error) error
}

// TLSProvider exposes runtime TLS handshake and HTTP-01 challenge hooks.
type TLSProvider interface {
	GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	ACMEChallenge(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	HTTP01Handler() http.Handler
}
