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

	client, err := ondemand.NewAskClient(srv.URL, nil, ssrf.Policy{
		AllowLoopback:  true,
		AllowPlainHTTP: true,
	}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := client.Allow(t.Context(), "keepalive.example.test"); err != nil {
			t.Fatalf("Allow: %v", err)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused keep-alive TCP connection, got %d", got)
	}
}

func TestAdmissionPolicyValidation(t *testing.T) {
	for _, cfg := range []ondemand.Config{
		{}, {AllowedDomains: []string{" "}},
		{AllowedDomains: []string{"ok.example.test", "foo*.example.test"}},
		{AskURL: "/local", AllowedDomains: []string{"ok.example.test"}},
	} {
		cfg.Issue = func(context.Context, string) (*tls.Certificate, error) {
			t.Fatal("constructor must not issue certificates")
			return nil, nil
		}
		if _, err := ondemand.New(cfg); err == nil {
			t.Fatal("accepted invalid admission configuration")
		}
		if _, err := ondemand.NewAskClient(cfg.AskURL, cfg.AllowedDomains, cfg.AskPolicy, 0); err == nil {
			t.Fatal("standalone client accepted invalid configuration")
		}
	}
	var zero ondemand.AskClient
	if err := zero.Allow(t.Context(), "ok.example.test"); !errors.Is(err, ondemand.ErrMissingGuard) {
		t.Fatalf("zero-value guard: %v", err)
	}
	client, err := ondemand.NewAskClient("", []string{" *.Example.Test. "}, ssrf.Policy{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []ondemand.Config{
		{Decider: client, AllowedDomains: []string{"other.test"}},
		{Decider: client, AskURL: "https://guard.example.test"},
	} {
		cfg.Issue = func(context.Context, string) (*tls.Certificate, error) { t.Fatal("unexpected issue"); return nil, nil }
		if _, err := ondemand.New(cfg); err == nil {
			t.Fatal("configured competing guards should fail rather than silently ignore one")
		}
	}
	if err := client.Allow(t.Context(), "ok.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := client.Allow(t.Context(), "nested.ok.example.test"); err == nil {
		t.Fatal("wildcard accepted more than one label")
	}
}

func TestExistingCertificateUsesCanonicalHostname(t *testing.T) {
	for _, missOnce := range []bool{false, true} {
		t.Run(map[bool]string{false: "immediate", true: "second lookup"}[missOnce], func(t *testing.T) {
			const name = "Tenant.Example.Test."
			hello := &tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{"h2"}}
			cached := &tls.Certificate{}
			calls := 0
			ctrl, err := ondemand.New(ondemand.Config{AllowedDomains: []string{"tenant.example.test"},
				LookupExisting: func(got *tls.ClientHelloInfo) (*tls.Certificate, error) {
					calls++
					if got.ServerName != "tenant.example.test" || len(got.SupportedProtos) != 1 || got.SupportedProtos[0] != "h2" {
						return nil, errors.New("noncanonical cache key or missing hello metadata")
					}
					if missOnce && calls == 1 {
						return nil, nil
					}
					return cached, nil
				},
				Issue: func(context.Context, string) (*tls.Certificate, error) {
					return nil, errors.New("unexpected issuance on cache hit")
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			cert, err := ctrl.GetCertificate(hello)
			if err != nil || cert != cached || hello.ServerName != name {
				t.Fatalf("canonical lookup: hit=%t original=%s err=%v", cert == cached, hello.ServerName, err)
			}
		})
	}
}
