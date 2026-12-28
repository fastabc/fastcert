package fastcert_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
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
	if _, err := m.UpsertCertificate(ctx, rec); err != nil {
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
	final      fastcert.Order
	finalError error
	pollError  error
	polls      []fastcert.Order
	calls      []time.Time
	finalAt    time.Time
	cancel     func()
}

func (s *pollSession) FinalizeOrder(context.Context, string, []byte) (fastcert.Order, error) {
	s.finalAt = time.Now()
	if s.cancel != nil {
		s.cancel()
	}
	return s.final, s.finalError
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
	if s.pollError != nil {
		return fastcert.Order{}, s.pollError
	}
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
				if _, err = m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "poll", CA: fastcert.CACustom, CustomDirectoryURL: "https://ca.example.test/dir", Domains: []string{"app.example.test"}, Enabled: true}); err != nil {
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
					if op.State != fastcert.StateUnknown || !op.Order.Finalizing || op.Order.Location != "https://ca/order/1" || op.ErrorCode != "order_poll_timeout" {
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

// These cases simulate only this Manager's session; no CA or DNS service is involved.
func TestFinalizeUnconfirmedRequiresReset(t *testing.T) {
	const orderURL = "https://ca/order/1"
	transportErr := errors.New("simulated connection lost")
	for _, tc := range []struct {
		name              string
		first             fastcert.Order
		finalErr, pollErr error
		cancel, expire    bool
	}{
		{name: "lost finalize response", finalErr: transportErr},
		{name: "finalize downloaded unsuccessfully with known certificate locator", first: fastcert.Order{Status: "valid", CertificateURL: "https://ca/cert/1"}, finalErr: transportErr},
		{name: "cancel during finalize", first: fastcert.Order{Status: "processing"}, cancel: true},
		{name: "lost poll response", first: fastcert.Order{Status: "processing"}, pollErr: transportErr},
		{name: "invalid certificate locator", first: fastcert.Order{Status: "valid"}},
		{name: "lost download response", first: fastcert.Order{Status: "valid", CertificateURL: "https://ca/cert/1"}},
		{name: "lease expired during finalize", first: fastcert.Order{Status: "valid", CertificateURL: "https://ca/cert/1"}, expire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := &pollSession{final: tc.first, finalError: tc.finalErr, pollError: tc.pollErr}
				var clockShift time.Duration
				if tc.cancel {
					s.cancel = cancel
				} else if tc.expire {
					s.cancel = func() { clockShift += time.Hour }
				}
				store := memory.New()
				m, err := fastcert.New(fastcert.WithStore(store), fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}), fastcert.WithPollInterval(time.Second), fastcert.WithClock(func() time.Time { return time.Now().AddDate(30, 0, 0).Add(clockShift) }))
				if err != nil {
					t.Fatal(err)
				}
				rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "final", CA: fastcert.CACustom, CustomDirectoryURL: "https://ca.example.test/dir", Domains: []string{"final.example.test"}, Enabled: true, AutoRenew: true})
				if err != nil {
					t.Fatal(err)
				}
				op, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{})
				if !errors.Is(err, fastcert.ErrOrderUnconfirmed) || op.State != fastcert.StateUnknown || op.ErrorCode != "order_unconfirmed" || op.Order.Location != orderURL || !op.Order.Finalizing {
					t.Fatalf("finalization uncertainty lost: state=%s code=%s cause=%v", op.State, op.ErrorCode, err)
				}
				if !tc.expire && tc.first.CertificateURL != "" && op.Order.CertificateURL != tc.first.CertificateURL {
					t.Fatal("known certificate locator lost")
				}
				if tc.cancel && !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation cause lost: %v", err)
				}
				if (tc.finalErr != nil || tc.pollErr != nil) && !errors.Is(err, transportErr) {
					t.Fatalf("transport cause lost: %v", err)
				}
				if op.Order.KeyPEM != nil || op.Order.CSRDER != nil {
					t.Fatal("private draft exposed to caller")
				}
				row, err := store.Get(t.Context(), objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: op.OperationID})
				if err != nil || !bytes.Contains(row.Data, []byte(`"key_pem"`)) || !bytes.Contains(row.Data, []byte(`"csr_der"`)) {
					t.Fatal("private reconciliation draft lost", err)
				}
				latest, err := m.GetCertificateRecord(t.Context(), rec.ID)
				if err != nil || latest.Status != fastcert.StateUnknown {
					t.Fatal("certificate does not reflect unknown run", err)
				}
				decision, err := m.Renewal(t.Context(), latest, fastcert.RenewalOptions{Automatic: true, Force: true})
				if err != nil || decision.Due {
					t.Fatal("automatic renewal allowed despite unknown order", err)
				}
				if _, err := m.Issue(t.Context(), rec.ID, fastcert.IssueOptions{Force: true}); !errors.Is(err, fastcert.ErrOrderUnconfirmed) || s.newOrders.Load() != 1 {
					t.Fatalf("unexpected reorder: calls=%d cause=%v", s.newOrders.Load(), err)
				}
				if err := m.ResetOperation(t.Context(), rec.ID, op.OperationID); err != nil {
					t.Fatal(err)
				}
				row, err = store.Get(t.Context(), objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: op.OperationID})
				if err != nil || bytes.Contains(row.Data, []byte(`"key_pem"`)) || bytes.Contains(row.Data, []byte(`"csr_der"`)) {
					t.Fatal("explicit reset did not relinquish private draft", err)
				}
				old, err := m.GetOperation(t.Context(), op.OperationID)
				if err != nil || old.State != fastcert.StateSuperseded || old.Order.Location != orderURL {
					t.Fatal("reset erased reconciliation history", err)
				}
			})
		})
	}
}

func TestFinalizeConfirmedInvalidMayRetry(t *testing.T) {
	for _, poll := range []bool{false, true} {
		t.Run(map[bool]string{false: "finalize", true: "poll"}[poll], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				s := &pollSession{final: fastcert.Order{Status: "invalid"}}
				if poll {
					s.final = fastcert.Order{Status: "processing"}
					s.polls = []fastcert.Order{{Status: "invalid"}, {Status: "invalid"}}
				}
				store := memory.New()
				m, err := fastcert.New(fastcert.WithStore(store), fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}), fastcert.WithPollInterval(time.Second), fastcert.WithClock(func() time.Time { return time.Now().AddDate(30, 0, 0) }))
				if err != nil {
					t.Fatal(err)
				}
				rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "invalid", Domains: []string{"invalid.example.test"}, Enabled: true})
				if err != nil {
					t.Fatal(err)
				}
				for n := int32(1); n <= 2; n++ {
					s.finalAt = time.Time{}
					op, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{Force: true})
					if !errors.Is(err, fastcert.ErrInvalidOrder) || errors.Is(err, fastcert.ErrOrderUnconfirmed) || op.State != fastcert.StateIssueFailed || op.Order.Finalizing || op.Order.Location != "https://ca/order/1" || s.newOrders.Load() != n {
						t.Fatalf("confirmed invalid order was not handled safely: state=%s calls=%d cause=%v", op.State, s.newOrders.Load(), err)
					}
					row, err := store.Get(ctx, objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: op.OperationID})
					if err != nil || bytes.Contains(row.Data, []byte(`"key_pem"`)) || bytes.Contains(row.Data, []byte(`"csr_der"`)) {
						t.Fatal("confirmed invalid order retained private draft", err)
					}
				}
			})
		})
	}
}

type incompleteOrderSession struct {
	mockSession
	initial, polled fastcert.Order
	final           *fastcert.Order
	finalizeURL     string
}

func (s *incompleteOrderSession) NewOrder(context.Context, fastcert.OrderRequest) (fastcert.Order, error) {
	s.newOrders.Add(1)
	return s.initial, nil
}
func (s *incompleteOrderSession) GetOrder(context.Context, string) (fastcert.Order, error) {
	return s.polled, nil
}
func (s *incompleteOrderSession) FinalizeOrder(_ context.Context, url string, _ []byte) (fastcert.Order, error) {
	s.finalized = true
	s.finalizeURL = url
	if s.final != nil {
		return *s.final, nil
	}
	return fastcert.Order{Status: "invalid"}, nil
}

func TestUnconfirmedNewOrderWithoutLocation(t *testing.T) {
	for _, status := range []string{"pending", "ready"} {
		t.Run(status, func(t *testing.T) {
			ctx := t.Context()
			s := &incompleteOrderSession{initial: fastcert.Order{Status: status, FinalizeURL: "https://ca.example.test/final/1"}, polled: fastcert.Order{Status: "ready"}}
			m, err := fastcert.New(fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}))
			if err != nil {
				t.Fatal(err)
			}
			rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "missing", Domains: []string{"app.example.test"}, Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			op, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{})
			if !errors.Is(err, fastcert.ErrOrderUnconfirmed) || op.State != fastcert.StateUnknown || !op.Order.Ordering || s.finalized {
				t.Fatalf("incomplete new order treated as known: state=%s finalized=%v cause=%v", op.State, s.finalized, err)
			}
			if _, err = m.Issue(ctx, rec.ID, fastcert.IssueOptions{Force: true}); !errors.Is(err, fastcert.ErrOrderUnconfirmed) || s.newOrders.Load() != 1 {
				t.Fatal("blind reorder was not blocked", err)
			}
		})
	}
}

func TestReadyOrderPreservesFinalizeLocator(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		const finalizeURL = "https://ca.example.test/final/1"
		s := &incompleteOrderSession{initial: fastcert.Order{Status: "pending", Location: "https://ca.example.test/order/1", FinalizeURL: finalizeURL}, polled: fastcert.Order{Status: "ready"}}
		m, err := fastcert.New(fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}), fastcert.WithClock(func() time.Time { return time.Now().AddDate(30, 0, 0) }))
		if err != nil {
			t.Fatal(err)
		}
		rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "pending", Domains: []string{"app.example.test"}, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		op, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{})
		if !errors.Is(err, fastcert.ErrInvalidOrder) || s.finalizeURL != finalizeURL || op.Order.FinalizeURL != finalizeURL {
			t.Fatalf("lost known finalize locator: state=%s called=%q", op.State, s.finalizeURL)
		}
	})
}

func TestMismatchedOrderLocatorRequiresReconciliation(t *testing.T) {
	const orderURL = "https://ca.example.test/order/1"
	const foreignURL = "https://ca.example.test/order/2"
	ready := fastcert.Order{Location: orderURL, Status: "ready", FinalizeURL: "https://ca.example.test/finalize/1"}
	foreignReady := fastcert.Order{Location: foreignURL, Status: "ready", FinalizeURL: "https://ca.example.test/finalize/2"}
	foreignInvalid := fastcert.Order{Location: foreignURL, Status: "invalid", CertificateURL: "https://ca.example.test/certificate/2"}
	for _, tc := range []struct {
		name, initial string
		polled        fastcert.Order
		final         *fastcert.Order
		wantFinalized bool
	}{
		{"authorization poll", "pending", foreignReady, nil, false},
		{"finalize response", "ready", fastcert.Order{}, &foreignInvalid, true},
		{"finalization poll", "ready", foreignInvalid, &fastcert.Order{Status: "processing"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				initial := ready
				initial.Status = tc.initial
				s := &incompleteOrderSession{initial: initial, polled: tc.polled, final: tc.final}
				m, err := fastcert.New(fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return s }}), fastcert.WithClock(func() time.Time { return time.Now().AddDate(30, 0, 0) }))
				if err != nil {
					t.Fatal(err)
				}
				rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "mismatch", Domains: []string{"app.example.test"}, Enabled: true})
				if err != nil {
					t.Fatal(err)
				}
				op, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{})
				if !errors.Is(err, fastcert.ErrOrderUnconfirmed) || op.State != fastcert.StateUnknown || op.Order.Location != orderURL || s.finalized != tc.wantFinalized || op.Order.CertificateURL != "" {
					t.Fatalf("unrelated order changed original outcome: state=%s finalized=%v cause=%v", op.State, s.finalized, err)
				}
				if _, err = m.Issue(ctx, rec.ID, fastcert.IssueOptions{Force: true}); !errors.Is(err, fastcert.ErrOrderUnconfirmed) || s.newOrders.Load() != 1 {
					t.Fatal("mismatched response allowed new order", err)
				}
			})
		})
	}
}

type countingChallengeHook struct {
	before, after int
}

func (h *countingChallengeHook) BeforeChallenge(context.Context, string, string) error {
	h.before++
	return nil
}
func (h *countingChallengeHook) AfterChallenge(context.Context, string, string) error {
	h.after++
	return nil
}

type challengeSetupSession struct {
	mockSession
	challengeType string
	token         string
}

func (s *challengeSetupSession) NewOrder(context.Context, fastcert.OrderRequest) (fastcert.Order, error) {
	return fastcert.Order{Location: "https://ca/order/1", Status: "pending", Authorizations: []string{"https://ca/auth/1"}, FinalizeURL: "https://ca/fin/1"}, nil
}
func (s *challengeSetupSession) GetAuthorization(context.Context, string) (fastcert.Authorization, error) {
	return fastcert.Authorization{
		URL:        "https://ca/auth/1",
		Identifier: "hook.example.test",
		Type:       "dns",
		Status:     "pending",
		Challenges: []fastcert.Challenge{{Type: s.challengeType, URL: "https://ca/ch/1", Token: s.token, KeyAuthorization: s.token + ".thumb"}},
	}, nil
}

func TestChallengeHookAfterAlwaysCalledOnSetupFailure(t *testing.T) {
	ctx := t.Context()
	// Invalid short token triggers setHTTP01Token failure AFTER BeforeChallenge succeeds.
	hook := &countingChallengeHook{}
	sess := &challengeSetupSession{challengeType: fastcert.ChallengeHTTP01, token: "short"}
	m, err := fastcert.New(
		fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session { return sess }}),
		fastcert.WithChallengeHook(hook),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "hook-http", Domains: []string{"hook.example.test"}, CA: fastcert.CACustom,
		CustomDirectoryURL: "https://ca.example.test/dir", ChallengeType: fastcert.ChallengeHTTP01, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, "hook-http", fastcert.IssueOptions{}); err == nil {
		t.Fatal("expected HTTP-01 setup failure")
	}
	if hook.before != 1 || hook.after != 1 {
		t.Fatalf("expected balanced Before/AfterChallenge on HTTP-01 failure, got before=%d after=%d", hook.before, hook.after)
	}

	// Store failure on CollTLSALPN01 triggers failure AFTER BeforeChallenge succeeds.
	hookTLS := &countingChallengeHook{}
	badStore := &failTLSALPNStore{Store: memory.New()}
	mTLS, err := fastcert.New(
		fastcert.WithStore(badStore),
		fastcert.WithIssuer(&mockIssuer{openFn: func() fastcert.Session {
			return &challengeSetupSession{challengeType: fastcert.ChallengeTLSALPN01, token: "validtoken12345678901234"}
		}}),
		fastcert.WithChallengeHook(hookTLS),
		fastcert.WithTLSALPNEnabled(true),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mTLS.UpsertCertificate(ctx, fastcert.CertificateRecord{
		ID: "hook-tls", Domains: []string{"hook.example.test"}, CA: fastcert.CACustom,
		CustomDirectoryURL: "https://ca.example.test/dir", ChallengeType: fastcert.ChallengeTLSALPN01, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := mTLS.Issue(ctx, "hook-tls", fastcert.IssueOptions{}); err == nil {
		t.Fatal("expected TLS-ALPN-01 setup failure")
	}
	if hookTLS.before != 1 || hookTLS.after != 1 {
		t.Fatalf("expected balanced Before/AfterChallenge on TLS-ALPN-01 failure, got before=%d after=%d", hookTLS.before, hookTLS.after)
	}
}

type failTLSALPNStore struct{ objstore.Store }

func (s *failTLSALPNStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	for _, ch := range changes {
		if ch.Object.Key.Kind == fastcert.CollTLSALPN01 && !ch.Delete && !ch.CheckOnly {
			return 0, errors.New("synthetic tlsalpn store failure")
		}
	}
	return s.Store.Apply(ctx, changes)
}
