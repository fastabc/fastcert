package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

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
	if err := a.cfg.Manager.EmitAudit(r.Context(), fastcert.AuditEvent{
		Action:   action,
		CertID:   certID,
		Actor:    a.actor(r),
		Outcome:  "requested",
		Metadata: map[string]string{"change": edit.Action},
	}); err != nil {
		writeError(w, fastcert.ErrForbidden)
		return false
	}
	return true
}

// Replace the entire map on PUT, including {} to clear. The standard decoder
// merges into existing maps and silently converts null string values to "".
type certificateLabels map[string]string

func (labels *certificateLabels) UnmarshalJSON(data []byte) error {
	var raw map[string]*string
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return fastcert.ErrValidation
	}
	*labels = make(certificateLabels, len(raw))
	for key, value := range raw {
		if value == nil {
			return fastcert.ErrValidation
		}
		(*labels)[key] = *value
	}
	return nil
}

type certificateSpec struct {
	Labels certificateLabels `json:"labels,omitempty"`

	ID                 string   `json:"id"`
	Name               string   `json:"name,omitempty"`
	Domains            []string `json:"domains,omitempty"`
	IPs                []string `json:"ips,omitempty"`
	CA                 string   `json:"ca,omitempty"`
	CustomDirectoryURL string   `json:"custom_directory_url,omitempty"`
	Email              string   `json:"email,omitempty"`
	ChallengeType      string   `json:"challenge_type,omitempty"`
	KeyType            string   `json:"key_type,omitempty"`
	Profile            string   `json:"profile,omitempty"`
	DNSProvider        string   `json:"dns_provider,omitempty"`
	DNSCredentialID    string   `json:"dns_credential_id,omitempty"`
	DNSZone            string   `json:"dns_zone,omitempty"`
	DNSCNAMETarget     string   `json:"dns_cname_target,omitempty"`
	AutoRenew          bool     `json:"auto_renew"`
	RenewBeforeSeconds int64    `json:"renew_before_seconds,omitempty"`
	Enabled            bool     `json:"enabled"`
}
type certificateInput struct {
	certificateSpec
	EAB *eabEdit `json:"eab,omitempty"`
}

func (d certificateSpec) model() fastcert.CertificateRecord {
	return fastcert.CertificateRecord{
		ID:                 d.ID,
		Labels:             d.Labels,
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
		Enabled:            d.Enabled,
	}
}

func certificateInputFrom(r fastcert.CertificateRecord) certificateInput {
	return certificateInput{certificateSpec: certificateSpec{
		ID:                 r.ID,
		Labels:             r.Labels,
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
		Enabled:            r.Enabled,
	}}
}

type settingsSpec struct {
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
}
type settingsInput struct {
	settingsSpec
	DefaultEAB *eabEdit `json:"default_eab,omitempty"`
}

func (d settingsSpec) model() fastcert.Settings {
	return fastcert.Settings{
		DefaultCA:                 d.DefaultCA,
		DefaultEmail:              d.DefaultEmail,
		DefaultKeyType:            d.DefaultKeyType,
		DefaultAutoRenew:          d.DefaultAutoRenew,
		DefaultRenewBeforeSeconds: d.DefaultRenewBeforeSeconds,
		NetworkStack:              d.NetworkStack,
		PropagationMode:           d.PropagationMode,
		PropagationTimeoutSeconds: d.PropagationTimeoutSeconds,
		PollingIntervalSeconds:    d.PollingIntervalSeconds,
		PropagationDelaySeconds:   d.PropagationDelaySeconds,
		RecursiveNameservers:      d.RecursiveNameservers,
		History:                   d.History,
	}
}

func settingsInputFrom(r fastcert.Settings) settingsInput {
	return settingsInput{settingsSpec: settingsSpec{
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
	}}
}
