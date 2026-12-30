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
	ETag               string            `json:"etag,omitempty"`
	RenewAt            *time.Time        `json:"renew_at,omitempty"`
	CurrentGeneration  uint64            `json:"current_generation"`
	CurrentInfo        fastcert.CertInfo `json:"current_info,omitempty"`
	Status             string            `json:"status,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
	LastOperationID    string            `json:"last_operation_id,omitempty"`
	LastOperationState string            `json:"last_operation_state,omitempty"`
	OperationActivity  string            `json:"operation_activity,omitempty"`
	CreatedAt          time.Time         `json:"created_at,omitzero"`
	UpdatedAt          time.Time         `json:"updated_at,omitzero"`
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
		ETag:               formatETag(r.ConfigVersion),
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
	DefaultKeyType            string                      `json:"default_key_type,omitempty"`
	DefaultAutoRenew          *bool                       `json:"default_auto_renew,omitempty"`
	DefaultRenewBeforeSeconds int64                       `json:"default_renew_before_seconds,omitempty"`
	NetworkStack              fastcert.NetworkStack       `json:"network_stack,omitempty"`
	PropagationMode           fastcert.DNSPropagationMode `json:"propagation_mode,omitempty"`
	PropagationTimeoutSeconds int                         `json:"propagation_timeout_seconds,omitempty"`
	PollingIntervalSeconds    int                         `json:"polling_interval_seconds,omitempty"`
	PropagationDelaySeconds   int                         `json:"propagation_delay_seconds,omitempty"`
	RecursiveNameservers      []string                    `json:"recursive_nameservers,omitempty"`
	History                   fastcert.HistoryConfig      `json:"history,omitempty"`
	Version                   string                      `json:"version"`
	ETag                      string                      `json:"etag,omitempty"`
	DefaultEAB                EABStatus                   `json:"default_eab"`
	SupportedChallenges       []string                    `json:"supported_challenges"`
}

func formatETag(version string) string {
	if version == "" {
		return ""
	}
	return `"` + version + `"`
}

func SettingsRecord(r fastcert.Settings, challenges []string) Settings {
	return Settings{
		DefaultCA:                 r.DefaultCA,
		DefaultEmail:              r.DefaultEmail,
		DefaultKeyType:            r.DefaultKeyType,
		DefaultAutoRenew:          r.DefaultAutoRenew,
		DefaultRenewBeforeSeconds: r.DefaultRenewBeforeSeconds,
		NetworkStack:              r.NetworkStack,
		PropagationMode:           r.PropagationMode,
		PropagationTimeoutSeconds: r.PropagationTimeoutSeconds,
		PollingIntervalSeconds:    r.PollingIntervalSeconds,
		PropagationDelaySeconds:   r.PropagationDelaySeconds,
		RecursiveNameservers:      r.RecursiveNameservers,
		History:                   r.History,
		Version:                   r.ConfigVersion,
		ETag:                      formatETag(r.ConfigVersion),
		DefaultEAB:                publicEAB(r.DefaultEAB),
		SupportedChallenges:       challenges,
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

// OperationStep represents one structured pipeline phase of an issuance operation.
type OperationStep struct {
	Stage  string `json:"stage"`
	Status string `json:"status"` // complete | current | error | pending
}

type Operation struct {
	DNSCleanup        *DNSCleanup     `json:"dns_cleanup,omitempty"`
	ReconcileRequired bool            `json:"reconcile_required,omitempty"`
	OperationID       string          `json:"operation_id"`
	CertID            string          `json:"cert_id"`
	CertName          string          `json:"cert_name,omitempty"`
	Dispatch          uint64          `json:"dispatch"`
	Deadline          time.Time       `json:"deadline,omitzero"`
	Trigger           string          `json:"trigger,omitempty"`
	Purpose           string          `json:"purpose,omitempty"`
	CA                string          `json:"ca,omitempty"`
	ChallengeType     string          `json:"challenge_type,omitempty"`
	State             string          `json:"state"`
	Stage             string          `json:"stage,omitempty"`
	SAN               string          `json:"san,omitempty"`
	ErrorCode         string          `json:"error_code,omitempty"`
	ErrorDetail       string          `json:"error_detail,omitempty"`
	RetryAt           time.Time       `json:"retry_at,omitzero"`
	Generation        uint64          `json:"generation,omitempty"`
	DurationMS        int64           `json:"duration_ms,omitempty"`
	Steps             []OperationStep `json:"steps,omitempty"`
	StartedAt         time.Time       `json:"started_at,omitzero"`
	UpdatedAt         time.Time       `json:"updated_at,omitzero"`
	FinishedAt        time.Time       `json:"finished_at,omitzero"`
}

func operationDurationMS(r fastcert.Operation) int64 {
	if r.StartedAt.IsZero() {
		return 0
	}
	end := r.FinishedAt
	if end.IsZero() {
		end = r.UpdatedAt
	}
	if end.IsZero() || !end.After(r.StartedAt) {
		return 0
	}
	return end.Sub(r.StartedAt).Milliseconds()
}

func operationSteps(r fastcert.Operation) []OperationStep {
	if r.State == "" {
		return nil
	}
	stages := []string{"account", "new_order", "authorization", "validation", "finalize", "deployment"}
	if r.ChallengeType == fastcert.ChallengeDNS01 {
		stages = []string{"account", "new_order", "authorization", "propagation", "validation", "finalize", "deployment"}
	} else if r.CA == fastcert.CASelfSigned {
		stages = []string{"finalize", "deployment"}
	}
	activeIdx := -1
	normStage := normalizeOpStage(r.Stage, r.State)
	for i, s := range stages {
		if s == normStage {
			activeIdx = i
			break
		}
	}
	failed := r.State == fastcert.StateIssueFailed || r.State == fastcert.StateDeployFailed || r.State == fastcert.StateUnknown
	done := r.State == fastcert.StateAdopted
	if done {
		activeIdx = len(stages)
	} else if activeIdx < 0 {
		if r.State == fastcert.StateDeployFailed || r.State == fastcert.StateDeploying || r.State == fastcert.StateCandidate {
			activeIdx = len(stages) - 1
		} else {
			activeIdx = 0
		}
	}
	steps := make([]OperationStep, len(stages))
	for i, stage := range stages {
		status := "pending"
		switch {
		case done || i < activeIdx:
			status = "complete"
		case i == activeIdx:
			if failed {
				status = "error"
			} else if r.State == fastcert.StateSuperseded {
				status = "pending"
			} else {
				status = "current"
			}
		}
		steps[i] = OperationStep{Stage: stage, Status: status}
	}
	return steps
}

func normalizeOpStage(stage, state string) string {
	switch stage {
	case "account", "new_order", "authorization", "propagation", "validation", "finalize", "deployment":
		return stage
	case "dns_present", "http_present", "tls_present":
		return "authorization"
	case "download":
		return "finalize"
	case "deploying", "adopted":
		return "deployment"
	}
	switch state {
	case fastcert.StateCandidate, fastcert.StateDeploying, fastcert.StateDeployFailed, fastcert.StateAdopted:
		return "deployment"
	}
	return ""
}

func OperationRecord(r fastcert.Operation) Operation {
	return OperationRecordWithName(r, "")
}

func OperationRecordWithName(r fastcert.Operation, certName string) Operation {
	return Operation{
		DNSCleanup:        cleanupSummary(r.DNSRecords),
		ReconcileRequired: r.ReconcileRequired,
		OperationID:       r.OperationID,
		CertID:            r.CertID,
		CertName:          certName,
		Dispatch:          r.Dispatch,
		Deadline:          r.Deadline,
		Trigger:           r.Trigger,
		Purpose:           r.Purpose,
		CA:                r.CA,
		ChallengeType:     r.ChallengeType,
		State:             r.State,
		Stage:             r.Stage,
		SAN:               r.SAN,
		ErrorCode:         r.ErrorCode,
		ErrorDetail:       Diagnostic(r.ErrorDetail),
		RetryAt:           r.RetryAt,
		Generation:        r.Generation,
		DurationMS:        operationDurationMS(r),
		Steps:             operationSteps(r),
		StartedAt:         r.StartedAt,
		UpdatedAt:         r.UpdatedAt,
		FinishedAt:        r.FinishedAt,
	}
}

// ACMEAccount is a secret-free summary of a stored ACME account registration.
type ACMEAccount struct {
	ID           string `json:"id"`
	CA           string `json:"ca"`
	DirectoryURL string `json:"directory_url"`
	Email        string `json:"email,omitempty"`
	EABKID       string `json:"eab_kid,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	Status       string `json:"status"`
	KeyType      string `json:"key_type,omitempty"`
	Thumbprint   string `json:"thumbprint,omitempty"`
}

func ACMEAccountRecord(a fastcert.ACMEAccountSummary) ACMEAccount {
	return ACMEAccount{
		ID:           a.ID,
		CA:           a.CA,
		DirectoryURL: DisplayURL(a.DirectoryURL),
		Email:        a.Email,
		EABKID:       a.EABKID,
		AccountID:    DisplayURL(a.AccountID),
		Status:       a.Status,
		KeyType:      a.KeyType,
		Thumbprint:   a.Thumbprint,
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
