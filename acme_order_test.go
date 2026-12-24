package fastcert_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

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

type pollSession struct {
	mockSession
	final   fastcert.Order
	polls   []fastcert.Order
	calls   []time.Time
	finalAt time.Time
	cancel  func()
}

func (s *pollSession) FinalizeOrder(context.Context, string, []byte) (fastcert.Order, error) {
	s.finalAt = time.Now()
	if s.cancel != nil {
		s.cancel()
	}
	return s.final, nil
}
func (s *pollSession) GetOrder(ctx context.Context, url string) (fastcert.Order, error) {
	// The known order URL need not be repeated by GetOrder or FinalizeOrder (e.g. lego).
	if url != "https://ca/order/1" {
		return fastcert.Order{}, errors.New("unexpected order URL")
	}
	if s.finalAt.IsZero() {
		return fastcert.Order{Status: "ready", FinalizeURL: "https://ca/fin/1"}, nil
	}
	s.calls = append(s.calls, time.Now())
	if len(s.polls) == 0 {
		return fastcert.Order{}, errors.New("unexpected query")
	}
	res := s.polls[0]
	s.polls = s.polls[1:]
	return res, nil
}
func TestIssuePollScheduling(t *testing.T) {
	const tick = time.Second
	done := fastcert.Order{Status: "valid", CertificateURL: "https://ca/cert/1"}
	for _, tc := range []struct {
		name      string
		first     fastcert.Order
		responses []fastcert.Order
		at        []time.Duration
		want      error
		cancel    bool
	}{
		{"processing twice", fastcert.Order{Status: "processing", RetryAfter: 30 * tick}, []fastcert.Order{{Status: "processing", RetryAfter: 40 * tick}, done}, []time.Duration{30 * tick, 70 * tick}, nil, false},
		{"adapter without hint", fastcert.Order{Status: "processing"}, []fastcert.Order{done}, []time.Duration{tick}, nil, false},
		{"short hint", fastcert.Order{Status: "processing", RetryAfter: 100 * time.Millisecond}, []fastcert.Order{done}, []time.Duration{tick}, nil, false},
		{"already final", done, nil, nil, nil, false},
		{"invalid after wait", fastcert.Order{Status: "processing", RetryAfter: 3 * tick}, []fastcert.Order{{Status: "invalid"}}, []time.Duration{3 * tick}, fastcert.ErrInvalidOrder, false},
		{"cancel before poll", fastcert.Order{Status: "processing", RetryAfter: 30 * tick}, nil, nil, context.Canceled, true},
		{"oversize hint", fastcert.Order{Status: "processing", RetryAfter: 5 * time.Minute}, nil, nil, context.DeadlineExceeded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := &pollSession{final: tc.first, polls: tc.responses}
				if tc.cancel {
					s.cancel = cancel
				}
				m, err := fastcert.New(fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}), fastcert.WithPollInterval(tick), fastcert.WithClock(func() time.Time { return time.Now().AddDate(30, 0, 0) }))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = m.Configure(ctx, fastcert.CertificateRecord{ID: "poll", CA: fastcert.CACustom, CustomDirectoryURL: "https://ca.example.test/dir", Domains: []string{"app.example.test"}, Enabled: true}); err != nil {
					t.Fatal(err)
				}
				op, err := m.Issue(ctx, "poll", fastcert.IssueOptions{})
				if tc.want != nil {
					if !errors.Is(err, tc.want) {
						t.Fatalf("want %v, got %v", tc.want, err)
					}
				} else if !s.downloaded {
					t.Fatalf("did not reach certificate download: %v", err)
				}
				if len(s.calls) != len(tc.at) {
					t.Fatalf("poll count %d, want %d", len(s.calls), len(tc.at))
				}
				for i, at := range s.calls {
					if got := at.Sub(s.finalAt); got != tc.at[i] {
						t.Fatalf("poll %d at %s want %s", i, got, tc.at[i])
					}
				}
				if tc.want == context.DeadlineExceeded {
					if op.Order.Location != "https://ca/order/1" || op.ErrorCode != "order_poll_timeout" {
						t.Fatalf("lost known order: state=%s code=%s", op.State, op.ErrorCode)
					}
					if _, err := m.Issue(ctx, "poll", fastcert.IssueOptions{Force: true}); err == nil || s.newOrders.Load() != 1 {
						t.Fatalf("force repeated known order: %v, count=%d", err, s.newOrders.Load())
					}
				}
			})
		})
	}
}
