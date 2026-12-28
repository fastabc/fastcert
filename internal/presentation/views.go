// Package presentation defines allowlisted, read-only operator projections shared by HTTP and CLI.
// Storage records and credentials are deliberately not serializable through these views.
package presentation

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
)

// DisplayURL reports only the directory origin, never URL user info, paths,
// query, or fragment. This display value is not a configuration input.
func DisplayURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "[redacted]"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

var diagnosticURL = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

// Diagnostic applies the core diagnostic filter plus origin-only URL display.
func Diagnostic(raw string) string {
	return fastcert.SanitizeDiagnosticDetail(diagnosticURL.ReplaceAllStringFunc(raw, DisplayURL))
}

// ErrorDetail never exposes raw errors from an arbitrary issuer or host adapter.
func ErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, fastcert.ErrCandidateNeedsReview):
		return "candidate requires review; reset the exact latest failed operation before requesting a new order"
	case errors.Is(err, fastcert.ErrRenewalNotDue):
		return "renewal is not due"
	case errors.Is(err, fastcert.ErrCommitPending):
		return "commit outcome requires reconciliation before retrying"
	case errors.Is(err, fastcert.ErrManagerClosed):
		return "manager is closed"
	}
	if s := Diagnostic(fastcert.FailureDetail(err)); s != "" {
		return s
	}
	return "operation failed; inspect the safe operation status"
}

// EABStatus describes credential presence without returning material.
type EABStatus struct {
	KID        string `json:"kid,omitempty"`
	Configured bool   `json:"configured"`
}

func publicEAB(e fastcert.EABConfig) EABStatus {
	return EABStatus{e.KID, strings.TrimSpace(e.HMACKey) != ""}
}

type Certificate struct {
	Labels             map[string]string `json:"labels,omitempty"`
	ID                 string            `json:"id"`
	Name               string            `json:"name,omitempty"`
	Domains            []string          `json:"domains,omitempty"`
	IPs                []string          `json:"ips,omitempty"`
	CA                 string            `json:"ca,omitempty"`
	CustomDirectoryURL string            `json:"custom_directory_url,omitempty"`
	Email              string            `json:"email,omitempty"`
	ChallengeType      string            `json:"challenge_type,omitempty"`
	KeyType            string            `json:"key_type,omitempty"`
	Profile            string            `json:"profile,omitempty"`
	DNSProvider        string            `json:"dns_provider,omitempty"`
	DNSCredentialID    string            `json:"dns_credential_id,omitempty"`
	DNSZone            string            `json:"dns_zone,omitempty"`
	DNSCNAMETarget     string            `json:"dns_cname_target,omitempty"`
	AutoRenew          bool              `json:"auto_renew"`
	RenewBeforeSeconds int64             `json:"renew_before_seconds,omitempty"`
	Enabled            bool              `json:"enabled"`
	EAB                EABStatus         `json:"eab"`
	Version            string            `json:"version"`
	RenewAt            *time.Time        `json:"renew_at,omitempty"`
	CurrentGeneration  uint64            `json:"current_generation"`
	CurrentInfo        fastcert.CertInfo `json:"current_info,omitempty"`
	Status             string            `json:"status,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
	LastOperationID    string            `json:"last_operation_id,omitempty"`
	LastOperationState string            `json:"last_operation_state,omitempty"`
	OperationActivity  string            `json:"operation_activity,omitempty"`
	CreatedAt          time.Time         `json:"created_at,omitempty"`
	UpdatedAt          time.Time         `json:"updated_at,omitempty"`
}

func CertificateRecord(r fastcert.CertificateRecord) Certificate {
	return Certificate{
		Labels:             r.Labels,
		ID:                 r.ID,
		Name:               r.Name,
		Domains:            r.Domains,
		IPs:                r.IPs,
		CA:                 r.CA,
		CustomDirectoryURL: DisplayURL(r.CustomDirectoryURL),
		Email:              r.Email,
		ChallengeType:      r.ChallengeType,
		KeyType:            r.KeyType,
		Profile:            r.Profile,
		DNSProvider:        r.DNSProvider,
		DNSCredentialID:    r.DNSCredentialID,
		DNSZone:            r.DNSZone,
		DNSCNAMETarget:     r.DNSCNAMETarget,
		AutoRenew:          r.AutoRenew,
		RenewBeforeSeconds: r.RenewBeforeSeconds,
		Enabled:            r.Enabled,
		EAB:                publicEAB(r.EAB),
		Version:            r.ConfigVersion,
		CurrentGeneration:  r.CurrentGeneration,
		CurrentInfo:        r.CurrentInfo,
		Status:             r.Status,
		LastError:          Diagnostic(r.LastError),
		LastOperationID:    r.LastOperationID,
		CreatedAt:          r.CreatedAt,
		UpdatedAt:          r.UpdatedAt,
	}
}

type Settings struct {
	DefaultCA                 string                      `json:"default_ca,omitempty"`
	DefaultEmail              string                      `json:"default_email,omitempty"`
	NetworkStack              fastcert.NetworkStack       `json:"network_stack,omitempty"`
	PropagationMode           fastcert.DNSPropagationMode `json:"propagation_mode,omitempty"`
	PropagationTimeoutSeconds int                         `json:"propagation_timeout_seconds,omitempty"`
	PollingIntervalSeconds    int                         `json:"polling_interval_seconds,omitempty"`
	PropagationDelaySeconds   int                         `json:"propagation_delay_seconds,omitempty"`
	RecursiveNameservers      []string                    `json:"recursive_nameservers,omitempty"`
	History                   fastcert.HistoryConfig      `json:"history,omitempty"`
	Version                   string                      `json:"version"`
	DefaultEAB                EABStatus                   `json:"default_eab"`
	SupportedChallenges       []string                    `json:"supported_challenges"`
}

func SettingsRecord(r fastcert.Settings, challenges []string) Settings {
	return Settings{
		DefaultCA:                 r.DefaultCA,
		DefaultEmail:              r.DefaultEmail,
		NetworkStack:              r.NetworkStack,
		PropagationMode:           r.PropagationMode,
		PropagationTimeoutSeconds: r.PropagationTimeoutSeconds,
		PollingIntervalSeconds:    r.PollingIntervalSeconds,
		PropagationDelaySeconds:   r.PropagationDelaySeconds,
		RecursiveNameservers:      r.RecursiveNameservers,
		History:                   r.History,
		Version:                   r.ConfigVersion, DefaultEAB: publicEAB(r.DefaultEAB), SupportedChallenges: challenges,
	}
}

// DNSCleanup reports outstanding work independently of the issuance outcome.
// No record identifiers, TXT contents, opaque provider errors or claims escape.
type DNSCleanup struct {
	Pending        int        `json:"pending"`
	ManualRequired int        `json:"manual_required"`
	Exact          int        `json:"exact"`
	ProcessOnly    int        `json:"process_only"`
	MaxAttempts    int        `json:"max_attempts"`
	NextRetryAt    *time.Time `json:"next_retry_at,omitempty"`
}

func cleanupSummary(records []fastcert.PendingDNSRecord) *DNSCleanup {
	var out DNSCleanup
	for _, row := range records {
		if row.CleanupStatus != "pending" && row.CleanupStatus != "cleanup_pending" {
			continue
		}
		out.Pending++
		out.MaxAttempts = max(out.MaxAttempts, row.CleanupAttempts)
		switch row.CleanupMode {
		case "manual":
			if row.CleanupStatus == "cleanup_pending" {
				out.ManualRequired++
			}
		case "exact":
			out.Exact++
			if !row.CleanupNextAt.IsZero() && (out.NextRetryAt == nil || row.CleanupNextAt.Before(*out.NextRetryAt)) {
				t := row.CleanupNextAt.UTC()
				out.NextRetryAt = &t
			}
		case "process":
			out.ProcessOnly++
		}
	}
	if out.Pending == 0 {
		return nil
	}
	return &out
}

type Operation struct {
	DNSCleanup        *DNSCleanup `json:"dns_cleanup,omitempty"`
	ReconcileRequired bool        `json:"reconcile_required,omitempty"`
	OperationID       string      `json:"operation_id"`
	CertID            string      `json:"cert_id"`
	Dispatch          uint64      `json:"dispatch"`
	Deadline          time.Time   `json:"deadline,omitempty"`
	Trigger           string      `json:"trigger,omitempty"`
	Purpose           string      `json:"purpose,omitempty"`
	CA                string      `json:"ca,omitempty"`
	ChallengeType     string      `json:"challenge_type,omitempty"`
	State             string      `json:"state"`
	Stage             string      `json:"stage,omitempty"`
	SAN               string      `json:"san,omitempty"`
	ErrorCode         string      `json:"error_code,omitempty"`
	ErrorDetail       string      `json:"error_detail,omitempty"`
	RetryAt           time.Time   `json:"retry_at,omitempty"`
	Generation        uint64      `json:"generation,omitempty"`
	StartedAt         time.Time   `json:"started_at,omitempty"`
	UpdatedAt         time.Time   `json:"updated_at,omitempty"`
	FinishedAt        time.Time   `json:"finished_at,omitempty"`
}

func OperationRecord(r fastcert.Operation) Operation {
	return Operation{
		DNSCleanup: cleanupSummary(r.DNSRecords), ReconcileRequired: r.ReconcileRequired,
		OperationID:   r.OperationID,
		CertID:        r.CertID,
		Dispatch:      r.Dispatch,
		Deadline:      r.Deadline,
		Trigger:       r.Trigger,
		Purpose:       r.Purpose,
		CA:            r.CA,
		ChallengeType: r.ChallengeType,
		State:         r.State,
		Stage:         r.Stage,
		SAN:           r.SAN,
		ErrorCode:     r.ErrorCode,
		ErrorDetail:   Diagnostic(r.ErrorDetail),
		RetryAt:       r.RetryAt,
		Generation:    r.Generation,
		StartedAt:     r.StartedAt,
		UpdatedAt:     r.UpdatedAt,
		FinishedAt:    r.FinishedAt,
	}
}

// Bundle is the public certificate chain. It deliberately excludes KeyPEM and ACME URLs.
type Bundle struct {
	Generation   uint64            `json:"generation"`
	LeafPEM      []byte            `json:"leaf_pem,omitempty"`
	ChainPEM     []byte            `json:"chain_pem,omitempty"`
	FullchainPEM []byte            `json:"fullchain_pem,omitempty"`
	Info         fastcert.CertInfo `json:"info,omitempty"`
}

func PublicBundle(r fastcert.CertificateBundle) Bundle {
	return Bundle{r.Generation, r.LeafPEM, r.ChainPEM, r.FullchainPEM, r.Info}
}

// BundleVersion summarizes one archived adopted certificate generation without private material.
type BundleVersion struct {
	CertID      string            `json:"cert_id"`
	Generation  uint64            `json:"generation"`
	AdoptedAt   time.Time         `json:"adopted_at"`
	AdoptedSpec string            `json:"adopted_spec,omitempty"`
	Info        fastcert.CertInfo `json:"info"`
	Current     bool              `json:"current,omitempty"`
}

func BundleVersionRecord(v fastcert.BundleVersion) BundleVersion {
	return BundleVersion{
		CertID:      v.CertID,
		Generation:  v.Generation,
		AdoptedAt:   v.AdoptedAt,
		AdoptedSpec: v.AdoptedSpec,
		Info:        v.Info,
		Current:     v.Current,
	}
}
