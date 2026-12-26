package ondemand_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert/ondemand"
	"github.com/fastabc/fastkit/netx/ssrf"
)

func TestControllerFailClosedAndSingleflight(t *testing.T) {
	// Fail closed with no guard.
	if _, err := ondemand.New(ondemand.Config{
		Issue: func(context.Context, string) (*tls.Certificate, error) { return &tls.Certificate{}, nil },
	}); !errors.Is(err, ondemand.ErrMissingGuard) {
		t.Fatalf("expected ErrMissingGuard, got %v", err)
	}

	var askCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		askCalls.Add(1)
		if r.URL.Query().Get("domain") == "ok.example.test" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	var issueCalls atomic.Int32
	ctrl, err := ondemand.New(ondemand.Config{
		AskURL: srv.URL,
		AskPolicy: ssrf.Policy{
			AllowLoopback:  true,
			AllowPlainHTTP: true,
		},
		NegativeCacheTTL: time.Minute,
		Issue: func(context.Context, string) (*tls.Certificate, error) {
			time.Sleep(30 * time.Millisecond)
			issueCalls.Add(1)
			return &tls.Certificate{}, nil
		},
	})
	if err != nil {
		t.Fatalf("ondemand.New: %v", err)
	}

	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ctrl.GetCertificate(&tls.ClientHelloInfo{ServerName: "ok.example.test"}); err != nil {
				t.Errorf("GetCertificate ok: %v", err)
			}
		}()
	}
	wg.Wait()
	if issueCalls.Load() != 1 {
		t.Fatalf("expected singleflight to dedup to 1 issue, got %d", issueCalls.Load())
	}

	// Denied domain should be negatively cached.
	if _, err := ctrl.GetCertificate(&tls.ClientHelloInfo{ServerName: "deny.example.test"}); !errors.Is(err, ondemand.ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
	afterFirst := askCalls.Load()
	if _, err := ctrl.GetCertificate(&tls.ClientHelloInfo{ServerName: "deny.example.test"}); !errors.Is(err, ondemand.ErrDenied) {
		t.Fatalf("expected ErrDenied from cache, got %v", err)
	}
	if askCalls.Load() != afterFirst {
		t.Fatal("expected negative cache to suppress repeated ask_url call")
	}
}

func TestAskClientReusesKeepAliveConnections(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("allowed"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	client := ondemand.NewAskClient(srv.URL, nil, ssrf.Policy{
		AllowLoopback:  true,
		AllowPlainHTTP: true,
	}, 2*time.Second)
	for range 5 {
		if err := client.Allow(t.Context(), "keepalive.example.test"); err != nil {
			t.Fatalf("Allow: %v", err)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused keep-alive TCP connection, got %d", got)
	}
}
