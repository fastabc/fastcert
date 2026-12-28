package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	certHTTPS "github.com/fastabc/fastcert/https"
	"github.com/fastabc/fastkit/tlsstore"
)

func testOrigins(t *testing.T, values ...string) certHTTPS.Origins {
	t.Helper()
	o, err := certHTTPS.NewOrigins(values)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestManagerSourcePolicy(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	m, err := fastcert.New(fastcert.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	o := testOrigins(t, "https://app.example.test")
	if _, err := certHTTPS.NewManagerSource(nil, o, map[string]string{"app.example.test": "app"}); err == nil {
		t.Fatal("accepted nil manager")
	}
	for _, invalid := range []certHTTPS.Origins{{}, testOrigins(t, "https://127.0.0.1", "https://app.example.test")} {
		if _, err := certHTTPS.NewManagerSource(m, invalid, nil); err == nil {
			t.Fatal("accepted invalid native origins")
		}
	}
	cfg := certHTTPS.Config{Mode: certHTTPS.ModeExternal}
	const addr = "127.0.0.1:0"
	if err := certHTTPS.Validate(cfg, addr, o); err != nil {
		t.Fatal(err)
	}
	if err := certHTTPS.Doctor(cfg, o); err != nil {
		t.Fatal(err)
	}
	for _, c := range []certHTTPS.Config{{CertFile: "path"}, {CAFile: "path"}, {ACME: &certHTTPS.ACMEConfig{}}, {DisableReload: true}} {
		c.Mode = certHTTPS.ModeExternal
		if certHTTPS.Validate(c, addr, o) == nil {
			t.Fatal("external mode accepted lifecycle settings")
		}
	}
	if _, err := certHTTPS.Open(ctx, cfg, o); err == nil {
		t.Fatal("external mode must use a host-supplied source")
	}
	if _, err := certHTTPS.ConfigureServer(&http.Server{Addr: addr}, cfg, o, nil); err == nil {
		t.Fatal("external TLS without source")
	}
	ip := testOrigins(t, "https://127.0.0.1")
	src, err := certHTTPS.NewManagerSource(m, ip, map[string]string{"127.0.0.1": "ip"})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "ip", IPs: []string{"127.0.0.1"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, "ip", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	cert, err := src.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || !src.Ready() || src.ReadyFor("") {
		t.Fatal("single IP selection", err)
	}
	now = cert.Leaf.NotAfter
	if src.Ready() || src.ReadyFor("127.0.0.1") {
		t.Fatal("expired slot reported ready")
	}
	if _, err := src.GetCertificate(&tls.ClientHelloInfo{}); !errors.Is(err, tlsstore.ErrNoCertificate) {
		t.Fatal("expired certificate returned", err)
	}
}

func TestSharedManagerHTTPS(t *testing.T) {
	const app, ops, edge = "app.example.test", "ops.example.test", "edge.example.test"
	ctx := t.Context()
	m, err := fastcert.New(fastcert.WithSNIFallback(func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		t.Error("unexpected fallback")
		return nil, tlsstore.ErrNoCertificate
	}))
	if err != nil {
		t.Fatal(err)
	}
	o := testOrigins(t, "https://"+app, "https://"+ops)
	bindings := map[string]string{app: app, ops: ops}
	src, err := certHTTPS.NewManagerSource(m, o, bindings)
	bindings[app] = edge // the caller can reuse its map without changing the source
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	issue := func(host string) *x509.Certificate {
		t.Helper()
		if _, err := m.Issue(ctx, host, fastcert.IssueOptions{Force: true}); err != nil {
			t.Fatal(err)
		}
		pair, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil {
			t.Fatal(err)
		}
		return pair.Leaf
	}
	for _, host := range []string{app, ops, edge} {
		if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: host, Domains: []string{host}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	// A valid alternate record covers both management names. It must never
	// satisfy an unissued/disabled bound ID or get selected over the bound record.
	const other = "zz-edge-wildcard"
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: other, Domains: []string{"*.example.test"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, other, fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LookupCertificate(&tls.ClientHelloInfo{ServerName: app}); err != nil || src.ReadyFor(app) {
		t.Fatal("overlapping record must exist but not satisfy the binding", err)
	}
	edgeCert := issue(edge)
	first := issue(app)
	if !src.ReadyFor("APP.EXAMPLE.TEST") || src.ReadyFor(ops) || src.Ready() || src.ReadyFor(edge) {
		t.Fatal("partial readiness or allowlist incorrect")
	}
	for _, hello := range []*tls.ClientHelloInfo{nil, {}, {ServerName: ops}, {ServerName: edge}, {ServerName: app + ":443"}, {ServerName: " " + app}} {
		if cert, err := src.GetCertificate(hello); cert != nil || !errors.Is(err, tlsstore.ErrNoCertificate) {
			t.Fatal("accepted missing, malformed or disallowed name")
		}
	}
	second := issue(ops)
	if !src.Ready() {
		t.Fatal("both origins should be ready")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	srv := &http.Server{Addr: l.Addr().String(), ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	serve, err := certHTTPS.ConfigureServer(srv, certHTTPS.Config{Mode: certHTTPS.ModeExternal}, o, src)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serve(l) }()
	defer func() {
		_ = srv.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	roots := x509.NewCertPool()
	for _, cert := range []*x509.Certificate{edgeCert, first, second} {
		roots.AddCert(cert)
	}
	check := func(host string, want *x509.Certificate) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", srv.Addr, &tls.Config{ServerName: host, RootCAs: roots})
		if err != nil {
			if want != nil {
				t.Fatal(err)
			}
			return
		}
		defer conn.Close()
		if want == nil || !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, want.Raw) {
			t.Fatal("unexpected served certificate", host)
		}
	}
	check(edge, nil)
	check(app, first)
	check(ops, second)
	rotated := issue(app)
	if first.Equal(rotated) {
		t.Fatal("renewal did not rotate certificate")
	}
	roots.AddCert(rotated)
	check(app, rotated)
	if _, err := m.RollbackBundleVersion(ctx, app, 1, fastcert.RollbackOptions{}); err != nil {
		t.Fatal(err)
	}
	check(app, first)
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: app, RootCAs: roots}, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	for host, want := range map[string]int{app: 204, ops: 421} {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+srv.Addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.ProtoMajor != 2 || resp.StatusCode != want {
			t.Fatalf("HTTP/2 authority %s: %s %d", host, resp.Proto, resp.StatusCode)
		}
	}
	rec, err := m.GetCertificateRecord(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	rec.Enabled = false
	if _, err := m.UpdateCertificateIfVersion(ctx, rec, nil, rec.ConfigVersion); err != nil {
		t.Fatal(err)
	}
	if src.ReadyFor(app) || !src.ReadyFor(ops) {
		t.Fatal("disabled bound record borrowed a wildcard or affected its sibling")
	}
	check(app, nil)
	check(ops, second)
	src.Close()
	if src.Ready() || src.ReadyFor(app) {
		t.Fatal("closed source still ready")
	}
	if _, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: app}); !errors.Is(err, tlsstore.ErrNoCertificate) {
		t.Fatal("closed source returned a certificate")
	}
	check(app, nil)
	issue(edge)
}
