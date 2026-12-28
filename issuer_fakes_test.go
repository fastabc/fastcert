package fastcert_test

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
)

type mockIssuer struct {
	openFn func() fastcert.Session
}

func (m *mockIssuer) Open(_ context.Context, _ fastcert.AccountInput, _ *http.Client) (fastcert.Session, error) {
	return m.openFn(), nil
}

type mockSession struct {
	newOrderErr           error
	newOrders             atomic.Int32
	alreadyValid          bool
	finalized, downloaded bool
}

func (s *mockSession) EnsureAccount(context.Context) (string, error) { return "acct-1", nil }

func (s *mockSession) NewOrder(context.Context, fastcert.OrderRequest) (fastcert.Order, error) {
	s.newOrders.Add(1)
	if s.newOrderErr != nil {
		return fastcert.Order{}, s.newOrderErr
	}
	if s.alreadyValid {
		return fastcert.Order{Location: "https://ca/order/1", Status: "valid"}, nil
	}
	return fastcert.Order{Location: "https://ca/order/1", Status: "ready", FinalizeURL: "https://ca/fin/1"}, nil
}

func (s *mockSession) GetOrder(context.Context, string) (fastcert.Order, error) {
	if s.alreadyValid {
		return fastcert.Order{Location: "https://ca/order/1", Status: "valid"}, nil
	}
	return fastcert.Order{Location: "https://ca/order/1", Status: "ready"}, nil
}

func (s *mockSession) GetAuthorization(context.Context, string) (fastcert.Authorization, error) {
	return fastcert.Authorization{Status: "valid"}, nil
}

func (s *mockSession) AcceptChallenge(context.Context, string) error { return nil }

func (s *mockSession) FinalizeOrder(context.Context, string, []byte) (fastcert.Order, error) {
	s.finalized = true
	return fastcert.Order{Status: "valid", CertificateURL: "https://ca/cert/1"}, nil
}

func (s *mockSession) DownloadCertificate(context.Context, string) ([]byte, error) {
	s.downloaded = true
	return nil, errors.New("download failed")
}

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

type failTLSALPNStore struct{ objstore.Store }

func (s *failTLSALPNStore) Apply(ctx context.Context, changes []objstore.Change) (int64, error) {
	for _, ch := range changes {
		if ch.Object.Key.Kind == fastcert.CollTLSALPN01 && !ch.Delete && !ch.CheckOnly {
			return 0, errors.New("synthetic tlsalpn store failure")
		}
	}
	return s.Store.Apply(ctx, changes)
}
