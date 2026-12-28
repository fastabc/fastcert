package fastcert

import (
	"errors"
	"strings"
	"time"

	"github.com/fastabc/fastkit/netx/ssrf"
)

// Sentinel errors returned by fastcert core operations and SPIs.
var (
	ErrNotFound             = errors.New("fastcert: not found")
	ErrConflict             = errors.New("fastcert: conflict")
	ErrPreconditionFailed   = errors.New("fastcert: configuration version mismatch")
	ErrCandidateNeedsReview = errors.New("fastcert: previous candidate requires explicit reset before new issuance")
	ErrRenewalNotDue        = errors.New("fastcert: renewal is not due")
	ErrManagerClosed        = errors.New("fastcert: manager is closed")
	ErrValidation           = errors.New("fastcert: validation failed")
	ErrUnauthorized         = errors.New("fastcert: unauthorized")
	ErrForbidden            = errors.New("fastcert: forbidden")
	ErrSystemClockInvalid   = errors.New("fastcert: system clock appears invalid (before 2024)")
	ErrChallengeUnavailable = errors.New("fastcert: challenge method unavailable")
	ErrInvalidOrder         = errors.New("fastcert: ACME order is invalid")
	ErrDNSUnavailable       = errors.New("fastcert: DNS-01 provider unavailable")
	ErrOrderUnconfirmed     = errors.New("fastcert: previous ACME order creation outcome is unconfirmed")
	ErrCommitPending        = errors.New("fastcert: store commit pending recovery")
)

// Supported certificate authorities and default directory URLs.
const (
	CALetsEncrypt            = "letsencrypt"
	CALetsEncryptStaging     = "letsencrypt_staging"
	CASelfSigned             = "selfsigned"
	CACustom                 = "custom"
	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Supported ACME challenge types.
const (
	ChallengeHTTP01    = "http-01"
	ChallengeDNS01     = "dns-01"
	ChallengeTLSALPN01 = "tls-alpn-01"
)

// Supported leaf key algorithms.
const (
	KeyTypeEC256   = "ec256"
	KeyTypeEC384   = "ec384"
	KeyTypeRSA2048 = "rsa2048"
)

// Supported ACME issuance profile selectors.
const (
	ProfileAuto       = "auto"
	ProfileShortlived = "shortlived"
	ProfileTLSServer  = "tlsserver"
)

// Operation lifecycle states.
const (
	StatePending      = "pending"
	StateAccepted     = "accepted"
	StateIssuing      = "issuing"
	StateCandidate    = "candidate"
	StateDeploying    = "deploying"
	StateAdopted      = "adopted"
	StateIssueFailed  = "issue_failed"
	StateDeployFailed = "deploy_failed"
	StateUnknown      = "unknown"
	StateSuperseded   = "superseded"
)

// Certificate activity states reported by Manager.LatestActivities.
const (
	ActivityIdle        = "idle"
	ActivityActive      = "active"
	ActivityAttention   = "attention"
	ActivityUnavailable = "unavailable"
)

// DNS propagation check statuses reported in DNSCheck.Status.
const (
	DNSCheckStatusMatch          = "match"
	DNSCheckStatusNegative       = "negative"
	DNSCheckStatusMismatch       = "mismatch"
	DNSCheckStatusTransportError = "transport_error"
)

// Storage collection names (objstore Key.Kind) shared by core and backends.
const (
	CollCerts          = "certs"
	CollBundles        = "bundles"
	CollBundleVersions = "bundle_versions"
	CollAccounts       = "accounts"
	CollOperations     = "operations"
	CollHTTP01         = "http01"
	CollTLSALPN01      = "tlsalpn01"
	CollFences         = "fences"
	CollSettings       = "settings"
	CollDNSCreds       = "dns_credentials"
)

// DefaultMaxBundleVersions is the default number of adopted certificate bundle
// versions retained per certificate in CollBundleVersions.
const DefaultMaxBundleVersions = 20

// NetworkStack selects outbound IPv4/IPv6 preference for CA and DNS lookups.
type NetworkStack string

const (
	NetworkStackAuto       NetworkStack = "auto"
	NetworkStackIPv4Prefer NetworkStack = "ipv4_prefer"
	NetworkStackIPv4Only   NetworkStack = "ipv4_only"
	NetworkStackIPv6Only   NetworkStack = "ipv6_only"
)

// NormalizeNetworkStack parses raw into a canonical NetworkStack value.
func NormalizeNetworkStack(raw string) (NetworkStack, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(NetworkStackAuto):
		return NetworkStackAuto, true
	case string(NetworkStackIPv4Prefer):
		return NetworkStackIPv4Prefer, true
	case string(NetworkStackIPv4Only):
		return NetworkStackIPv4Only, true
	case string(NetworkStackIPv6Only):
		return NetworkStackIPv6Only, true
	default:
		return "", false
	}
}

// ToSSRFStack converts NetworkStack into fastkit/netx/ssrf.NetworkStack.
func ToSSRFStack(s NetworkStack) ssrf.NetworkStack {
	switch s {
	case NetworkStackIPv4Prefer:
		return ssrf.StackIPv4Prefer
	case NetworkStackIPv4Only:
		return ssrf.StackIPv4Only
	case NetworkStackIPv6Only:
		return ssrf.StackIPv6Only
	default:
		return ssrf.StackAuto
	}
}

// DNSPropagationMode controls how DNS-01 TXT readiness is checked.
type DNSPropagationMode string

const (
	DNSPropagationAuthoritativeOnly         DNSPropagationMode = "authoritative_only"
	DNSPropagationAuthoritativeAndRecursive DNSPropagationMode = "authoritative_and_recursive"
	DNSPropagationDelayOnly                 DNSPropagationMode = "delay_only"
)

// NormalizeDNSPropagationMode parses raw into a canonical DNSPropagationMode.
func NormalizeDNSPropagationMode(raw string) (DNSPropagationMode, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(DNSPropagationAuthoritativeOnly):
		return DNSPropagationAuthoritativeOnly, true
	case string(DNSPropagationAuthoritativeAndRecursive):
		return DNSPropagationAuthoritativeAndRecursive, true
	case string(DNSPropagationDelayOnly):
		return DNSPropagationDelayOnly, true
	default:
		return "", false
	}
}

// DNSAddressFamily identifies the IP family used for a DNS check.
type DNSAddressFamily string

const (
	DNSFamilySystem DNSAddressFamily = "system"
	DNSFamilyIPv4   DNSAddressFamily = "ipv4"
	DNSFamilyIPv6   DNSAddressFamily = "ipv6"
)

// EABConfig holds ACME External Account Binding credentials.
type EABConfig struct {
	KID     string `json:"kid,omitempty"`
	HMACKey string `json:"hmac_key,omitempty"`
}

// DeployConfig describes an optional host-side file publication target.
// fastcert never executes shell commands; use DeployHook for host reloads.
type DeployConfig struct {
	FullchainFile string `json:"fullchain_file,omitempty"`
	CertFile      string `json:"cert_file,omitempty"`
	KeyFile       string `json:"key_file,omitempty"`
}

// CertificateRecord stores a managed certificate specification and adopted status.
type CertificateRecord struct {
	// Labels are public routing metadata. Nil retains existing labels on
	// update. An explicit empty map clears them. Never store credentials here.
	Labels map[string]string `json:"labels,omitempty"`

	ID                 string       `json:"id"`
	ConfigVersion      string       `json:"config_version,omitempty"`   // opaque config version, independent of run state
	IssuanceVersion    string       `json:"issuance_version,omitempty"` // changes only with certificate issuance inputs
	AdoptedSpec        string       `json:"adopted_spec,omitempty"`     // nonsecret identity of adopted signing configuration
	Name               string       `json:"name,omitempty"`
	Domains            []string     `json:"domains,omitempty"`
	IPs                []string     `json:"ips,omitempty"`
	CA                 string       `json:"ca,omitempty"`
	CustomDirectoryURL string       `json:"custom_directory_url,omitempty"`
	Email              string       `json:"email,omitempty"`
	ChallengeType      string       `json:"challenge_type,omitempty"`
	KeyType            string       `json:"key_type,omitempty"`
	Profile            string       `json:"profile,omitempty"`
	DNSProvider        string       `json:"dns_provider,omitempty"`
	DNSCredentialID    string       `json:"dns_credential_id,omitempty"`
	DNSZone            string       `json:"dns_zone,omitempty"`
	DNSCNAMETarget     string       `json:"dns_cname_target,omitempty"`
	AutoRenew          bool         `json:"auto_renew"`
	RenewBeforeSeconds int64        `json:"renew_before_seconds,omitempty"`
	Deploy             DeployConfig `json:"deploy,omitempty"`
	EAB                EABConfig    `json:"eab,omitempty"`
	Enabled            bool         `json:"enabled"`
	CurrentGeneration  uint64       `json:"current_generation"`
	CurrentInfo        CertInfo     `json:"current_info,omitempty"`
	Status             string       `json:"status,omitempty"`
	LastError          string       `json:"last_error,omitempty"`
	LastOperationID    string       `json:"last_operation_id,omitempty"`
	CreatedAt          time.Time    `json:"created_at,omitempty"`
	UpdatedAt          time.Time    `json:"updated_at,omitempty"`
}

// CertInfo summarizes parsed X.509 certificate metadata.
type CertInfo struct {
	DNSNames           []string  `json:"dns_names,omitempty"`
	IPs                []string  `json:"ips,omitempty"`
	SANs               []string  `json:"sans,omitempty"`
	IsIPCert           bool      `json:"is_ip_cert"`
	IsSelfSigned       bool      `json:"is_self_signed"`
	IssuerDisplayName  string    `json:"issuer_display_name,omitempty"`
	SubjectDisplayName string    `json:"subject_display_name,omitempty"`
	KeyType            string    `json:"key_type,omitempty"`
	NotBefore          time.Time `json:"not_before,omitempty"`
	NotAfter           time.Time `json:"not_after,omitempty"`
	ExpiresInSeconds   int64     `json:"expires_in_seconds"`
	Present            bool      `json:"present"`
	Valid              bool      `json:"valid"`
	Serial             string    `json:"serial,omitempty"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint,omitempty"`
}

// CertificateBundle holds a complete certificate chain, private key, and parsed metadata.
type CertificateBundle struct {
	Generation   uint64   `json:"generation"`
	CertURL      string   `json:"cert_url,omitempty"`
	LeafPEM      []byte   `json:"leaf_pem,omitempty"`
	ChainPEM     []byte   `json:"chain_pem,omitempty"`
	FullchainPEM []byte   `json:"fullchain_pem,omitempty"`
	KeyPEM       []byte   `json:"key_pem,omitempty"`
	Info         CertInfo `json:"info,omitempty"`
}

// BundleVersionRef identifies an immutable archived version in this Manager.
// It is not an authorization decision: the host must bind it to a trusted target.
type BundleVersionRef struct {
	CertID     string `json:"cert_id"`
	Generation uint64 `json:"generation"`
}

// DeployRequest is passed to a host DeployHookFunc prior to adopting a candidate bundle.
type DeployRequest struct {
	// Trigger describes deployment, independent of caller-supplied run metadata.
	Trigger    string `json:"trigger,omitempty"` // issue, renew or rollback
	IsRollback bool   `json:"is_rollback,omitempty"`
	// RollbackSource is the verified archived version, not the newly assigned
	// candidate Generation. Nil on ordinary issue or renew.
	RollbackSource *BundleVersionRef `json:"rollback_source,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"` // independent snapshot for the hook

	CertID      string            `json:"cert_id"`
	OperationID string            `json:"operation_id"`
	Generation  uint64            `json:"generation"`
	Bundle      CertificateBundle `json:"bundle"`
	Deploy      DeployConfig      `json:"deploy"`
}

// DeployReceipt must match the DeployRequest exactly before fastcert adopts the candidate.
type DeployReceipt struct {
	OperationID       string `json:"operation_id"`
	Generation        uint64 `json:"generation"`
	SHA256Fingerprint string `json:"sha256_fingerprint"`
}

// OrderCheckpoint captures crash-safe ACME order state.
// Ordering=true with an empty Location indicates an unconfirmed NewOrder outcome.
// Finalizing remains true once a CSR may have been submitted, until the CA
// explicitly invalidates the order or a validated candidate owns the material.
type OrderCheckpoint struct {
	Ordering       bool     `json:"ordering,omitempty"`
	Finalizing     bool     `json:"finalizing,omitempty"`
	Location       string   `json:"location,omitempty"`
	FinalizeURL    string   `json:"finalize_url,omitempty"`
	CertificateURL string   `json:"certificate_url,omitempty"`
	Authorizations []string `json:"authorizations,omitempty"`
	KeyPEM         []byte   `json:"key_pem,omitempty"`
	CSRDER         []byte   `json:"csr_der,omitempty"`
	Profile        string   `json:"profile,omitempty"`
}

func (o OrderCheckpoint) unconfirmed() bool {
	return (o.Ordering && o.Location == "") || o.Finalizing
}

// releaseMaterial relinquishes the transient order draft but preserves the
// protocol evidence used for diagnosis and uncertainty handling.
func (o *OrderCheckpoint) releaseMaterial() {
	o.KeyPEM = nil
	o.CSRDER = nil
}

// PendingDNSRecord tracks a presented DNS-01 TXT record for crash recovery cleanup.
type PendingDNSRecord struct {
	Provider          string            `json:"provider"`
	CredentialID      string            `json:"credential_id,omitempty"`
	Identifier        string            `json:"identifier"`
	FQDN              string            `json:"fqdn"`
	EffectiveFQDN     string            `json:"effective_fqdn"`
	Value             string            `json:"value"`
	Zone              string            `json:"zone,omitempty"`
	StatefulOnly      bool              `json:"stateful_only,omitempty"`
	CleanupStatus     string            `json:"cleanup_status,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	Domain            string            `json:"domain,omitempty"`
	CredentialVersion string            `json:"credential_version,omitempty"`
	CleanupMode       string            `json:"cleanup_mode,omitempty"`
	CleanupAttempts   int               `json:"cleanup_attempts,omitempty"`
	CleanupNextAt     time.Time         `json:"cleanup_next_at,omitempty"`
	CleanupClaim      string            `json:"cleanup_claim,omitempty"`
	CleanupClaimUntil time.Time         `json:"cleanup_claim_until,omitempty"`
	CleanupError      string            `json:"cleanup_error,omitempty"`
}

// Operation tracks one certificate issuance, renewal, or deployment run.
type Operation struct {
	OperationID         string             `json:"operation_id"`
	CertID              string             `json:"cert_id"`
	Owner               string             `json:"owner,omitempty"`
	Dispatch            uint64             `json:"dispatch"`
	Deadline            time.Time          `json:"deadline,omitempty"`
	Trigger             string             `json:"trigger,omitempty"`
	Purpose             string             `json:"purpose,omitempty"`
	CA                  string             `json:"ca,omitempty"`
	ChallengeType       string             `json:"challenge_type,omitempty"`
	State               string             `json:"state"`
	Stage               string             `json:"stage,omitempty"`
	SAN                 string             `json:"san,omitempty"`
	ErrorCode           string             `json:"error_code,omitempty"`
	ErrorDetail         string             `json:"error_detail,omitempty"`
	RetryAt             time.Time          `json:"retry_at,omitempty"`
	Order               OrderCheckpoint    `json:"order,omitempty"`
	DNSRecords          []PendingDNSRecord `json:"dns_records,omitempty"`
	Candidate           *CertificateBundle `json:"candidate,omitempty"`
	CandidateSpec       string             `json:"candidate_spec,omitempty"`
	CandidateReleasedBy string             `json:"candidate_released_by,omitempty"`
	ReconcileRequired   bool               `json:"reconcile_required,omitempty"`
	Generation          uint64             `json:"generation,omitempty"`
	StartedAt           time.Time          `json:"started_at,omitempty"`
	UpdatedAt           time.Time          `json:"updated_at,omitempty"`
	FinishedAt          time.Time          `json:"finished_at,omitempty"`
}

// releaseMaterial relinquishes private issuance material, not the historical
// result, order evidence, DNS cleanup or external reconciliation responsibility.
func (op *Operation) releaseMaterial(releasedBy string) {
	op.Order.releaseMaterial()
	op.Candidate = nil
	op.CandidateSpec = ""
	op.CandidateReleasedBy = releasedBy
}

// A lost deployment receipt without a retryable candidate (e.g. rollback)
// cannot be reconciled by a different issuance at the same generation.
func (op Operation) requiresDeployReset() bool {
	return op.State != StateSuperseded && op.ReconcileRequired && op.Candidate == nil
}

func (op Operation) hasUnresolvedOrder() bool {
	return op.State == StateUnknown ||
		(op.State != StateSuperseded && op.Order.unconfirmed())
}

// AccountInput carries ACME account identity parameters passed to Issuer.Open.
type AccountInput struct {
	DirectoryURL string
	Email        string
	AccountID    string
	Key          any // crypto.Signer
	EABKID       string
	EABHMAC      string
}

// OrderRequest carries all SAN identifiers and optional issuance profile for one order.
type OrderRequest struct {
	Domains []string
	IPs     []string
	Profile string
}

// Order represents a normalized ACME order response.
type Order struct {
	Problem        *CAProblem
	Location       string
	Status         string
	Authorizations []string
	FinalizeURL    string
	CertificateURL string
	RetryAfter     time.Duration
}

// Authorization represents a normalized ACME authorization response.
type Authorization struct {
	URL        string
	Identifier string
	Type       string // "dns" | "ip"
	Wildcard   bool
	Status     string
	Challenges []Challenge
}

// Challenge represents a normalized ACME challenge entry.
type Challenge struct {
	Problem          *CAProblem
	Type             string
	URL              string
	Token            string
	KeyAuthorization string
	Status           string
}

// DNSCheck reports a single nameserver observation during DNS-01 propagation checking.
type DNSCheck struct {
	Zone          string           `json:"zone,omitempty"`
	Nameserver    string           `json:"nameserver"`
	Source        string           `json:"source"` // "authoritative" | "recursive"
	AddressFamily DNSAddressFamily `json:"address_family,omitempty"`
	Status        string           `json:"status"` // "match" | "negative" | "mismatch" | "transport_error"
	CheckedAt     time.Time        `json:"checked_at"`
}

// DNSPropagationOptions configures DNS-01 TXT readiness checks.
type DNSPropagationOptions struct {
	NetworkStack         NetworkStack
	PropagationMode      DNSPropagationMode
	RecursiveNameservers []string
	Timeout              time.Duration
	PollingInterval      time.Duration
	PropagationDelay     time.Duration
	Report               func(DNSCheck)
	Progress             func(round int, summary string, checks []DNSCheck)
}

// OperationEvent is emitted on the in-process OperationBroker for SSE streaming.
type OperationEvent struct {
	Event       string     `json:"event"`
	CertID      string     `json:"cert_id"`
	OperationID string     `json:"operation_id"`
	Stage       string     `json:"stage,omitempty"`
	State       string     `json:"state,omitempty"`
	Message     string     `json:"message,omitempty"`
	Checks      []DNSCheck `json:"checks,omitempty"`
	Timestamp   time.Time  `json:"timestamp"`
}

// IssueOptions customizes one Manager.Issue call.
type IssueOptions struct {
	Automatic   bool          // recheck automatic renewal eligibility in the acceptance transaction
	RenewBefore time.Duration // optional renewal lead override for automatic acceptance
	Force       bool
	Trigger     string
	Purpose     string
}
