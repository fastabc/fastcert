package xacme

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
	xacme "golang.org/x/crypto/acme"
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
		got := translateProblemAt(&xacme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited", Header: http.Header{"Retry-After": {tc.value}}}, now)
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
	client := &xacme.Client{Key: key, KID: url + "/acct", DirectoryURL: url + "/dir", HTTPClient: &http.Client{Transport: tripFunc(func(r *http.Request) (*http.Response, error) {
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
