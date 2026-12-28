package lego

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
)

type profileTransport func(*http.Request) (*http.Response, error)

func (f profileTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAutomaticProfileAndPreflightAgree(t *testing.T) {
	const base = "https://ca.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: profileTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/dir" {
			return nil, errors.New("profile preflight attempted external request")
		}
		body := `{"newNonce":"https://ca.example.test/nonce","newAccount":"https://ca.example.test/account","newOrder":"https://ca.example.test/order","meta":{"profiles":{"shortlived":"Short lived","tlsserver":"TLS server"}}}`
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	opened, err := NewIssuer().Open(t.Context(), fastcert.AccountInput{Key: key, DirectoryURL: base + "/dir"}, client)
	if err != nil {
		t.Fatal(err)
	}
	s := opened.(*session)
	for _, tc := range []struct {
		req  fastcert.OrderRequest
		want string
	}{
		{fastcert.OrderRequest{Profile: fastcert.ProfileAuto, Domains: []string{"app.example.test"}}, fastcert.ProfileTLSServer},
		{fastcert.OrderRequest{IPs: []string{"192.0.2.1"}}, fastcert.ProfileShortlived},
	} {
		got, err := s.orderProfile(tc.req)
		if got != tc.want || err != nil || s.PrepareOrder(tc.req) != nil {
			t.Fatalf("profile=%q err=%v, want %q", got, err, tc.want)
		}
	}
	bad := fastcert.OrderRequest{Domains: []string{"app.example.test"}, Profile: "unsupported"}
	if err := s.PrepareOrder(bad); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("unsupported profile accepted: %v", err)
	}
	if _, err := s.NewOrder(t.Context(), bad); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("NewOrder didn't reject unsupported profile: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected only directory discovery, got %d calls", calls)
	}
}
