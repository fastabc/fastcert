package lego_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/lego"
	"github.com/fastabc/fastkit/netx/ssrf"
)

func TestIssuerRejectsPlainHTTPByDefault(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss := lego.NewIssuer()
	_, err = iss.Open(context.Background(), fastcert.AccountInput{
		DirectoryURL: "http://127.0.0.1:9999/dir",
		Key:          key,
	}, &http.Client{})
	if !errors.Is(err, ssrf.ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination, got %v", err)
	}
}

func TestEnsureAccountPreservesEABRejection(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/account", "newOrder": srv.URL + "/order"})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "test account binding rejected", "status": 403})
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	session, err := lego.NewIssuer().Open(t.Context(), fastcert.AccountInput{
		DirectoryURL: srv.URL + "/dir", Key: key, EABKID: "test-binding", EABHMAC: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	kid, err := session.EnsureAccount(t.Context())
	var problem *fastcert.CAProblem
	if kid != "" || !errors.As(err, &problem) || problem.Kind != "unauthorized" || problem.Status != http.StatusForbidden {
		t.Fatalf("got kid=%q err=%v; want CA unauthorized error", kid, err)
	}
}

func TestOpenRejectsIncompleteDirectory(t *testing.T) {
	dir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newAccount": "https://ca.example.test/account",
			"newOrder":   "https://ca.example.test/order",
		})
	}))
	t.Cleanup(dir.Close)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := lego.NewIssuer().Open(t.Context(), fastcert.AccountInput{Key: key, DirectoryURL: dir.URL}, dir.Client())
	if err == nil || s != nil {
		t.Fatal("Open accepted directory missing newNonce")
	}
}
