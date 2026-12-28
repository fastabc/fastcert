package fastcert

import (
	"context"
	"errors"
)

// ensureBootstrapSelfSigned idempotently creates a short-lived self-signed localhost
// certificate when WithBootstrapSelfSigned(true) is set and the store has no certificates.
func (m *Manager) ensureBootstrapSelfSigned(ctx context.Context) error {
	existing, err := m.ListCertificateRecords(ctx)
	if err != nil || len(existing) > 0 {
		return err
	}
	_, err = m.CreateCertificate(ctx, CertificateRecord{
		ID:        "bootstrap",
		Name:      "Bootstrap Self-Signed",
		Domains:   []string{"localhost"},
		IPs:       []string{"127.0.0.1"},
		CA:        CASelfSigned,
		KeyType:   KeyTypeEC256,
		AutoRenew: false,
		Enabled:   true,
	}, nil)
	if errors.Is(err, ErrConflict) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = m.Issue(ctx, "bootstrap", IssueOptions{
		Trigger: "bootstrap",
		Purpose: "bootstrap",
	})
	if errors.Is(err, ErrConflict) {
		return nil
	}
	return err
}
