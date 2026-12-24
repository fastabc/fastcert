package lego_test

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
	"testing/synctest"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/lego"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDirectoryOpenHonorsCancellation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started, unblock := make(chan struct{}), make(chan struct{})
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			close(started)
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-unblock:
				return nil, errors.New("fixture stopped")
			}
		})}
		done := make(chan error, 1)
		go func() {
			_, err := lego.NewIssuer().Open(ctx, fastcert.AccountInput{DirectoryURL: "https://ca.example.test/directory", Key: key}, client)
			done <- err
		}()
		<-started
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation not preserved: %v", err)
			}
		case <-time.After(time.Second):
			close(unblock)
			<-done
			t.Fatal("directory Open ignored cancellation")
		}
	})
}

func TestDirectoryContextDoesNotOwnLaterSessionRequests(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://ca.example.test"
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		h := http.Header{"Replay-Nonce": {"nonce"}}
		body := ""
		switch r.URL.Path {
		case "/directory":
			body = `{"newNonce":"https://ca.example.test/nonce","newAccount":"https://ca.example.test/account","newOrder":"https://ca.example.test/new-order"}`
		case "/nonce":
		case "/order/1":
			body = `{"status":"ready","finalize":"https://ca.example.test/finalize"}`
		default:
			return nil, errors.New("unexpected fixture request")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	client := &http.Client{Transport: transport}
	s, err := lego.NewIssuer().Open(ctx, fastcert.AccountInput{DirectoryURL: base + "/directory", Key: key, AccountID: base + "/account/1"}, client)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	order, err := s.GetOrder(t.Context(), base+"/order/1")
	if err != nil || order.Status != "ready" {
		t.Fatalf("canceled opening context owned subsequent request: %v", err)
	}
}
