package fastcert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/fastabc/fastcert/internal/ondemandhost"
)

// OnDemandTemplate provides certificate issuance defaults used by
// Manager.IssueOnDemand when creating a managed certificate for a new SNI host.
type OnDemandTemplate struct {
	CA                 string
	CustomDirectoryURL string
	Email              string
	ChallengeType      string
	KeyType            string
	Profile            string
	DNSProvider        string
	DNSCredentialID    string
	DNSZone            string
	DNSCNAMETarget     string
	AutoRenew          bool
	RenewBeforeSeconds int64
	Deploy             DeployConfig
	EAB                EABConfig
}

// OnDemandCertID returns the deterministic certificate ID used by
// Manager.IssueOnDemand for a single concrete DNS hostname or IP literal.
func OnDemandCertID(serverName string) (string, error) {
	host, _, ok := ondemandhost.Parse(serverName)
	if !ok {
		return "", fmt.Errorf("%w: invalid on-demand server name", ErrValidation)
	}
	return onDemandCertID(host), nil
}

func onDemandCertID(host string) string {
	sum := sha256.Sum256([]byte(host))
	return "ondemand-" + hex.EncodeToString(sum[:16])
}

// IssueOnDemand bridges ondemand.Controller.Config.Issue to Manager: it returns
// an already-serving exact certificate if present, otherwise idempotently
// creates a deterministic managed certificate from tmpl, issues it, and returns
// the newly adopted certificate via LookupCertificate (never falling back to
// defaultSlot).
func (m *Manager) IssueOnDemand(ctx context.Context, serverName string, tmpl OnDemandTemplate) (*tls.Certificate, error) {
	host, isIP, ok := ondemandhost.Parse(serverName)
	if !ok {
		return nil, fmt.Errorf("%w: invalid on-demand server name", ErrValidation)
	}
	hello := &tls.ClientHelloInfo{ServerName: host}
	if existing, err := m.LookupCertificate(hello); err == nil && existing != nil {
		return existing, nil
	}
	id := onDemandCertID(host)
	rec := CertificateRecord{
		ID:                 id,
		Name:               "On-Demand " + host,
		CA:                 tmpl.CA,
		CustomDirectoryURL: tmpl.CustomDirectoryURL,
		Email:              tmpl.Email,
		ChallengeType:      tmpl.ChallengeType,
		KeyType:            tmpl.KeyType,
		Profile:            tmpl.Profile,
		DNSProvider:        tmpl.DNSProvider,
		DNSCredentialID:    tmpl.DNSCredentialID,
		DNSZone:            tmpl.DNSZone,
		DNSCNAMETarget:     tmpl.DNSCNAMETarget,
		AutoRenew:          tmpl.AutoRenew,
		RenewBeforeSeconds: tmpl.RenewBeforeSeconds,
		Deploy:             tmpl.Deploy,
		Enabled:            true,
	}
	if isIP {
		rec.IPs = []string{host}
	} else {
		rec.Domains = []string{host}
	}
	if _, err := m.CreateCertificate(ctx, rec, &tmpl.EAB); err != nil && !errors.Is(err, ErrConflict) {
		return nil, err
	}
	if _, err := m.Issue(ctx, id, IssueOptions{Trigger: "ondemand", Purpose: "ondemand"}); err != nil {
		return nil, err
	}
	if cert, err := m.LookupCertificate(hello); err == nil && cert != nil {
		return cert, nil
	}
	if err := m.Refresh(ctx); err != nil {
		return nil, err
	}
	return m.LookupCertificate(hello)
}
