package webapi

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
)

// Omitting EAB retains the stored credential, including during unrelated edits.
// Replacement and clearing require explicit intent; read responses are never write inputs.
type eabEdit struct {
	Action  string `json:"action"`
	KID     string `json:"kid,omitempty"`
	HMACKey string `json:"hmac_key,omitempty"`
}

func (e *eabEdit) replacement() (*fastcert.EABConfig, error) {
	if e == nil {
		return nil, nil
	}
	switch e.Action {
	case "keep":
		if e.KID == "" && e.HMACKey == "" {
			return nil, nil
		}
	case "clear":
		if e.KID == "" && e.HMACKey == "" {
			return &fastcert.EABConfig{}, nil
		}
	case "replace":
		if strings.TrimSpace(e.KID) != "" && strings.Trim(strings.TrimSpace(e.HMACKey), "*•●…") != "" {
			return &fastcert.EABConfig{KID: e.KID, HMACKey: e.HMACKey}, nil
		}
	}
	return nil, fmt.Errorf("%w: invalid EAB action or credentials", fastcert.ErrValidation)
}

// Authority to edit normal metadata must not imply authority to replace a secret.
// Never log either the KID or the credential; failure of a configured audit hook is fail-closed.
func (a *api) allowEAB(w http.ResponseWriter, r *http.Request, certID, action string, edit *eabEdit) bool {
	if edit == nil || edit.Action == "keep" {
		return true
	}
	if !a.authorize(w, r, action, false) {
		return false
	}
	if a.cfg.AuditHook != nil {
		err := a.cfg.AuditHook(r.Context(), fastcert.AuditEvent{Action: action, CertID: certID, Actor: a.actor(r), Outcome: "requested", OccurredAt: time.Now().UTC(), Metadata: map[string]string{"change": edit.Action}})
		if err != nil {
			writeError(w, fastcert.ErrForbidden)
			return false
		}
	}
	return true
}

type eabStatus struct {
	KID        string `json:"kid,omitempty"`
	Configured bool   `json:"configured"`
}

func publicEAB(e fastcert.EABConfig) eabStatus { return eabStatus{e.KID, e.HMACKey != ""} }

type certificateSpec struct {
	ID                 string                `json:"id"`
	Name               string                `json:"name,omitempty"`
	Domains            []string              `json:"domains,omitempty"`
	IPs                []string              `json:"ips,omitempty"`
	CA                 string                `json:"ca,omitempty"`
	CustomDirectoryURL string                `json:"custom_directory_url,omitempty"`
	Email              string                `json:"email,omitempty"`
	ChallengeType      string                `json:"challenge_type,omitempty"`
	KeyType            string                `json:"key_type,omitempty"`
	Profile            string                `json:"profile,omitempty"`
	DNSProvider        string                `json:"dns_provider,omitempty"`
	DNSCredentialID    string                `json:"dns_credential_id,omitempty"`
	DNSZone            string                `json:"dns_zone,omitempty"`
	DNSCNAMETarget     string                `json:"dns_cname_target,omitempty"`
	AutoRenew          bool                  `json:"auto_renew"`
	RenewBeforeSeconds int64                 `json:"renew_before_seconds,omitempty"`
	Deploy             fastcert.DeployConfig `json:"deploy,omitempty"`
	Enabled            bool                  `json:"enabled"`
}
type certificateInput struct {
	certificateSpec
	EAB *eabEdit `json:"eab,omitempty"`
}

func (d certificateSpec) model() fastcert.CertificateRecord {
	return fastcert.CertificateRecord{
		ID:                 d.ID,
		Name:               d.Name,
		Domains:            d.Domains,
		IPs:                d.IPs,
		CA:                 d.CA,
		CustomDirectoryURL: d.CustomDirectoryURL,
		Email:              d.Email,
		ChallengeType:      d.ChallengeType,
		KeyType:            d.KeyType,
		Profile:            d.Profile,
		DNSProvider:        d.DNSProvider,
		DNSCredentialID:    d.DNSCredentialID,
		DNSZone:            d.DNSZone,
		DNSCNAMETarget:     d.DNSCNAMETarget,
		AutoRenew:          d.AutoRenew,
		RenewBeforeSeconds: d.RenewBeforeSeconds,
		Deploy:             d.Deploy,
		Enabled:            d.Enabled,
	}
}

type certificateView struct {
	certificateSpec
	EAB               eabStatus         `json:"eab"`
	CurrentGeneration uint64            `json:"current_generation"`
	CurrentInfo       fastcert.CertInfo `json:"current_info,omitempty"`
	Status            string            `json:"status,omitempty"`
	LastError         string            `json:"last_error,omitempty"`
	LastRunID         string            `json:"last_run_id,omitempty"`
	CreatedAt         time.Time         `json:"created_at,omitempty"`
	UpdatedAt         time.Time         `json:"updated_at,omitempty"`
}

func publicCertificateRecord(r fastcert.CertificateRecord) certificateView {
	return certificateView{certificateSpec: certificateSpec{
		ID:                 r.ID,
		Name:               r.Name,
		Domains:            r.Domains,
		IPs:                r.IPs,
		CA:                 r.CA,
		CustomDirectoryURL: r.CustomDirectoryURL,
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
		Deploy:             r.Deploy,
		Enabled:            r.Enabled,
	}, EAB: publicEAB(r.EAB),
		CurrentGeneration: r.CurrentGeneration,
		CurrentInfo:       r.CurrentInfo,
		Status:            r.Status,
		LastError:         r.LastError,
		LastRunID:         r.LastRunID,
		CreatedAt:         r.CreatedAt,
		UpdatedAt:         r.UpdatedAt,
	}
}

type settingsSpec struct {
	DefaultCA                 string                      `json:"default_ca,omitempty"`
	DefaultEmail              string                      `json:"default_email,omitempty"`
	NetworkStack              fastcert.NetworkStack       `json:"network_stack,omitempty"`
	PropagationMode           fastcert.DNSPropagationMode `json:"propagation_mode,omitempty"`
	PropagationTimeoutSeconds int                         `json:"propagation_timeout_seconds,omitempty"`
	PollingIntervalSeconds    int                         `json:"polling_interval_seconds,omitempty"`
	PropagationDelaySeconds   int                         `json:"propagation_delay_seconds,omitempty"`
	RecursiveNameservers      []string                    `json:"recursive_nameservers,omitempty"`
	History                   fastcert.HistoryConfig      `json:"history,omitempty"`
}
type settingsInput struct {
	settingsSpec
	DefaultEAB *eabEdit `json:"default_eab,omitempty"`
}

func (d settingsSpec) model() fastcert.Settings {
	return fastcert.Settings{
		DefaultCA:                 d.DefaultCA,
		DefaultEmail:              d.DefaultEmail,
		NetworkStack:              d.NetworkStack,
		PropagationMode:           d.PropagationMode,
		PropagationTimeoutSeconds: d.PropagationTimeoutSeconds,
		PollingIntervalSeconds:    d.PollingIntervalSeconds,
		PropagationDelaySeconds:   d.PropagationDelaySeconds,
		RecursiveNameservers:      d.RecursiveNameservers,
		History:                   d.History,
	}
}

type settingsView struct {
	settingsSpec
	DefaultEAB          eabStatus `json:"default_eab"`
	SupportedChallenges []string  `json:"supported_challenges"`
}

func publicSettings(r fastcert.Settings, challenges []string) settingsView {
	return settingsView{settingsSpec: settingsSpec{
		DefaultCA:                 r.DefaultCA,
		DefaultEmail:              r.DefaultEmail,
		NetworkStack:              r.NetworkStack,
		PropagationMode:           r.PropagationMode,
		PropagationTimeoutSeconds: r.PropagationTimeoutSeconds,
		PollingIntervalSeconds:    r.PollingIntervalSeconds,
		PropagationDelaySeconds:   r.PropagationDelaySeconds,
		RecursiveNameservers:      r.RecursiveNameservers,
		History:                   r.History,
	}, DefaultEAB: publicEAB(r.DefaultEAB), SupportedChallenges: challenges,
	}
}

type operationView struct {
	OperationID   string    `json:"operation_id"`
	CertID        string    `json:"cert_id"`
	Dispatch      uint64    `json:"dispatch"`
	Deadline      time.Time `json:"deadline,omitempty"`
	Trigger       string    `json:"trigger,omitempty"`
	Purpose       string    `json:"purpose,omitempty"`
	CA            string    `json:"ca,omitempty"`
	ChallengeType string    `json:"challenge_type,omitempty"`
	State         string    `json:"state"`
	Stage         string    `json:"stage,omitempty"`
	SAN           string    `json:"san,omitempty"`
	ErrorCode     string    `json:"error_code,omitempty"`
	ErrorDetail   string    `json:"error_detail,omitempty"`
	RetryAt       time.Time `json:"retry_at,omitempty"`
	Generation    uint64    `json:"generation,omitempty"`
	StartedAt     time.Time `json:"started_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	FinishedAt    time.Time `json:"finished_at,omitempty"`
}

func publicOperation(r fastcert.Operation) operationView {
	return operationView{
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
		ErrorDetail:   r.ErrorDetail,
		RetryAt:       r.RetryAt,
		Generation:    r.Generation,
		StartedAt:     r.StartedAt,
		UpdatedAt:     r.UpdatedAt,
		FinishedAt:    r.FinishedAt,
	}
}
