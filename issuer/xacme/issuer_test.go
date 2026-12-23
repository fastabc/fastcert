package xacme_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/xacme"
	"github.com/fastabc/fastkit/netx/ssrf"
)

func TestIssuerBlocksPlainHTTPByDefault(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iss := xacme.NewIssuer()
	_, err = iss.Open(context.Background(), fastcert.AccountInput{
		DirectoryURL: "http://127.0.0.1:1234/dir",
		Key:          key,
	}, &http.Client{})
	if !errors.Is(err, ssrf.ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination for http directory, got %v", err)
	}
}
