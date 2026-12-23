package lego_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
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
	iss := lego.NewIssuer(lego.WithNetworkStack(fastcert.NetworkStackIPv4Only))
	if stack, locked := iss.NetworkStackPolicy(); !locked || stack != fastcert.NetworkStackIPv4Only {
		t.Fatalf("unexpected stack policy: %v %v", stack, locked)
	}
	_, err = iss.Open(context.Background(), fastcert.AccountInput{
		DirectoryURL: "http://127.0.0.1:9999/dir",
		Key:          key,
	}, &http.Client{})
	if !errors.Is(err, ssrf.ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination, got %v", err)
	}
}
