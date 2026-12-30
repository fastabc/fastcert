package acmex_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/acmex"
	"github.com/fastabc/fastkit/netx/ssrf"
)

func TestIssuerBlocksPlainHTTPByDefault(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss := acmex.NewIssuer()
	_, err = iss.Open(context.Background(), fastcert.AccountInput{
		DirectoryURL: "http://127.0.0.1:1234/dir",
		Key:          key,
	}, &http.Client{})
	if !errors.Is(err, ssrf.ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination for http directory, got %v", err)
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
	s, err := acmex.NewIssuer().Open(t.Context(), fastcert.AccountInput{Key: key, DirectoryURL: dir.URL}, dir.Client())
	if err == nil || s != nil {
		t.Fatal("Open accepted directory missing newNonce")
	}
}
