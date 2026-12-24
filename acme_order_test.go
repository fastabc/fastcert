package fastcert_test

import (
	"context"
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
)

type preparableSession struct {
	mockSession
	preparationError error
	accounts         int
}

func (s *preparableSession) PrepareOrder(fastcert.OrderRequest) error { return s.preparationError }
func (s *preparableSession) EnsureAccount(context.Context) (string, error) {
	s.accounts++
	return "acct-fake", nil
}

func TestOrderPreparationFailsBeforeOrderingAndCanRetry(t *testing.T) {
	ctx := t.Context()
	s := &preparableSession{preparationError: &fastcert.DiagnosticError{Detail: "profile not supported", Err: fastcert.ErrValidation}}
	m, _ := fastcert.New(fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}))
	rec := fastcert.CertificateRecord{ID: "profile", Domains: []string{"app.example.test"}, CA: fastcert.CACustom, CustomDirectoryURL: "https://ca.example.test/dir", Enabled: true, Profile: "synthetic"}
	if _, err := m.Configure(ctx, rec); err != nil {
		t.Fatal(err)
	}
	op, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{})
	if !errors.Is(err, fastcert.ErrValidation) || op.Order.Ordering || op.State == fastcert.StateUnknown || s.accounts != 0 || s.newOrders.Load() != 0 {
		t.Fatalf("preflight sent an order or entered unknown: %s %v", op.State, err)
	}
	s.preparationError = nil
	s.newOrderErr = &fastcert.CAProblem{Status: 400, Kind: "rejectedIdentifier"}
	op, err = m.Issue(ctx, rec.ID, fastcert.IssueOptions{})
	if err == nil || op.Order.Ordering || op.State == fastcert.StateUnknown || s.newOrders.Load() != 1 || s.accounts != 1 {
		t.Fatalf("retry after local preparation failed: %s %v", op.State, err)
	}
}

func TestPreflightReportsIssuerReadinessWithoutOpeningSession(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name, ca string
		attached bool
		want     string
	}{
		{"acme-unconfigured", fastcert.CALetsEncrypt, false, "error"},
		{"acme-configured", fastcert.CALetsEncrypt, true, "ok"},
		{"self-signed", fastcert.CASelfSigned, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []fastcert.Option
			if tc.attached {
				opts = append(opts, fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { t.Fatal("preflight opened issuer"); return nil }}))
			}
			m, err := fastcert.New(opts...)
			if err != nil {
				t.Fatal(err)
			}
			checks, err := m.Preflight(ctx, fastcert.CertificateRecord{CA: tc.ca, Domains: []string{"local.example.test"}})
			if err != nil {
				t.Fatal(err)
			}
			var status string
			for _, item := range checks {
				if item.Check == "issuer" {
					status = item.Status
				}
			}
			if status != tc.want {
				t.Fatalf("issuer readiness=%q, want %q", status, tc.want)
			}
		})
	}
}
