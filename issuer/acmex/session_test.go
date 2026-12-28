package acmex

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"golang.org/x/crypto/acme"
)

func TestOrderPrepareAndRetryAfter(t *testing.T) {
	s := &session{}
	if err := s.PrepareOrder(fastcert.OrderRequest{Profile: "unsupported"}); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("unexpected profile check: %v", err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"45", 45 * time.Second}, {now.Add(time.Minute).Format(http.TimeFormat), time.Minute}, {"-1", 0}, {"", 0}, {"9999999999999999999999999999", 0}, {now.Add(-time.Hour).Format(http.TimeFormat), 0},
	} {
		got := translateProblemAt(&acme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited", Header: http.Header{"Retry-After": {tc.value}}}, now)
		if got.RetryAfter != tc.want || got.Kind != "rateLimited" {
			t.Fatalf("retry after %q: %+v", tc.value, got)
		}
	}
}

type tripFunc func(*http.Request) (*http.Response, error)

func (f tripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCertificateDownloadUsesExactSessionCache(t *testing.T) {
	const url = "https://ca.example.test"
	const networkChain = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var requests []string
	client := &acme.Client{Key: key, KID: url + "/acct", DirectoryURL: url + "/dir", HTTPClient: &http.Client{Transport: tripFunc(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.URL.Path)
		h := http.Header{"Replay-Nonce": {"nonce"}}
		status, body := http.StatusOK, ""
		switch r.URL.Path {
		case "/dir":
			body = `{"newNonce":"https://ca.example.test/nonce","newAccount":"https://ca.example.test/account","newOrder":"https://ca.example.test/order"}`
		case "/cert/other":
			body = networkChain
		case "/cert/missing":
			status = http.StatusNotFound
			body = `{"type":"urn:ietf:params:acme:error:malformed","detail":"fixture"}`
		case "/nonce":
		default:
			t.Fatalf("unexpected request to %s", r.URL.Path)
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}}
	s := &session{client: client, certs: map[string][]byte{url + "/cert/cached": []byte("cached")}}
	first, err := s.DownloadCertificate(t.Context(), url+"/cert/cached")
	if err != nil {
		t.Fatal(err)
	}
	first[0] = 'X'
	second, err := s.DownloadCertificate(t.Context(), url+"/cert/cached")
	if err != nil || string(second) != "cached" || len(requests) != 0 {
		t.Fatalf("cache hit mutated/shared or fetched: err=%v calls=%d", err, len(requests))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = s.DownloadCertificate(ctx, url+"/cert/cached"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled hit: %v", err)
	}
	if _, err = s.DownloadCertificate(t.Context(), "inline://not-present"); err == nil || len(requests) != 0 {
		t.Fatalf("inline miss made a request: %v %d", err, len(requests))
	}
	got, err := s.DownloadCertificate(t.Context(), url+"/cert/other")
	if err != nil || string(got) != networkChain || requests[len(requests)-1] != "/cert/other" {
		t.Fatalf("different URL didn't fetch expected chain: %v calls %v", err, requests)
	}
	_, err = s.DownloadCertificate(t.Context(), url+"/cert/missing")
	var p *fastcert.CAProblem
	if !errors.As(err, &p) || p.Status != http.StatusNotFound || requests[len(requests)-1] != "/cert/missing" {
		t.Fatalf("missing URL didn't return CA error: %v calls %v", err, requests)
	}
}

// x/crypto can report observed terminal invalidity through a typed OrderError.
// Retain the trusted exact-order fact; do not reinterpret unrelated responses.
func TestFinalizeObservedOrderState(t *testing.T) {
	const base = "https://ca.example.test"
	for _, tc := range []struct {
		name, location                    string
		wantInvalid, validDownloadFailure bool
	}{
		{"matching locator", base + "/order/1", true, false},
		{"omitted locator", "", true, false},
		{"different locator", base + "/order/2", false, false},
		{"certificate download failure", base + "/order/1", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			client := &acme.Client{Key: key, KID: base + "/acct", DirectoryURL: base + "/dir", HTTPClient: &http.Client{
				Transport: tripFunc(func(r *http.Request) (*http.Response, error) {
					h := http.Header{"Replay-Nonce": {"nonce"}}
					body := ""
					switch r.URL.Path {
					case "/dir":
						body = `{"newNonce":"https://ca.example.test/nonce","newAccount":"https://ca.example.test/account","newOrder":"https://ca.example.test/new-order"}`
					case "/nonce":
					case "/finalize":
						body = `{"status":"processing","finalize":"https://ca.example.test/finalize"}`
					case "/order/1":
						if tc.location != "" {
							h.Set("Location", tc.location)
						}
						if tc.validDownloadFailure {
							body = `{"status":"valid","certificate":"https://ca.example.test/cert/1"}`
						} else {
							body = `{"status":"invalid","error":{"type":"urn:ietf:params:acme:error:badCSR","detail":"synthetic rejected CSR","status":400}}`
						}
					case "/cert/1":
						return &http.Response{StatusCode: http.StatusBadRequest, Header: h, Body: io.NopCloser(strings.NewReader(`{"type":"urn:ietf:params:acme:error:malformed","detail":"synthetic retrieval failure"}`)), Request: r}, nil
					default:
						return nil, errors.New("unexpected fixture request")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				}),
			}}
			s := &session{client: client, orderByFinal: map[string]string{base + "/finalize": base + "/order/1"}}
			order, err := s.FinalizeOrder(t.Context(), base+"/finalize", []byte("synthetic"))
			if tc.wantInvalid {
				if err != nil || order.Status != "invalid" || order.Location != base+"/order/1" || order.Problem == nil || order.Problem.Kind != "badCSR" {
					t.Fatalf("terminal order outcome lost: %q / %v", order.Status, err)
				}
			} else if tc.validDownloadFailure {
				if err == nil || order.Status != "valid" || order.CertificateURL != base+"/cert/1" || order.Location != base+"/order/1" {
					t.Fatal("retrieval failure lost certificate locator")
				}
			} else if err == nil || order.Status == "invalid" {
				t.Fatal("foreign order state treated as this order")
			}
		})
	}
}

func TestAutomaticProfileAndPreflightAgree(t *testing.T) {
	s := &session{dir: acme.Directory{Profiles: map[acme.ProfileName]string{
		acme.ProfileName(fastcert.ProfileTLSServer):  "TLS server",
		acme.ProfileName(fastcert.ProfileShortlived): "short-lived",
	}}}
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
	if _, err := s.NewOrder(t.Context(), fastcert.OrderRequest{Profile: "unsupported"}); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("NewOrder did not preflight unsupported profile: %v", err)
	}
}

type canceledResponseBody struct {
	cancel context.CancelFunc
}

func (b canceledResponseBody) Read([]byte) (int, error) { b.cancel(); return 0, context.Canceled }
func (b canceledResponseBody) Close() error             { return nil }

func TestCertificateDownloadPreservesBodyCancellation(t *testing.T) {
	const base = "https://ca.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := &acme.Client{Key: key, KID: base + "/acct", DirectoryURL: base + "/dir", HTTPClient: &http.Client{Transport: tripFunc(func(r *http.Request) (*http.Response, error) {
		h := http.Header{"Replay-Nonce": {"nonce"}}
		var body io.ReadCloser = io.NopCloser(strings.NewReader(""))
		switch r.URL.Path {
		case "/dir":
			body = io.NopCloser(strings.NewReader(`{"newNonce":"https://ca.example.test/nonce","newAccount":"https://ca.example.test/account","newOrder":"https://ca.example.test/order"}`))
		case "/nonce":
		case "/cert":
			body = canceledResponseBody{cancel}
		default:
			return nil, errors.New("unexpected fixture request")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: body, Request: r}, nil
	})}}
	s := &session{client: client}
	got, err := s.DownloadCertificate(ctx, base+"/cert")
	if len(got) != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("response-body cancellation lost: bytes=%d error=%v", len(got), err)
	}
}
