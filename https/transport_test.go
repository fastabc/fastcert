package https

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testServingCertificates struct {
	cert  *tls.Certificate
	ready atomic.Bool
}

func (s *testServingCertificates) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.cert, nil
}
func (s *testServingCertificates) Ready() bool          { return s.ready.Load() }
func (s *testServingCertificates) ReadyFor(string) bool { return s.ready.Load() }
func (s *testServingCertificates) Close()               {}

// testOrigins builds HTTPS origins from host[:port] values.
func testOrigins(t *testing.T, hosts ...string) Origins {
	t.Helper()
	values := make([]string, len(hosts))
	for i, h := range hosts {
		values[i] = "https://" + h
	}
	o, err := NewOrigins(values)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestHTTPSTransportPolicy(t *testing.T) {
	const host = "app.example.org"
	origins := testOrigins(t, host)
	if c := (Config{}); c.EffectiveMode() != "proxy" || Validate(c, "127.0.0.1:8089", origins) != nil {
		t.Fatal("default proxy not available")
	}
	for _, tc := range []struct {
		listen string
		tls    Config
	}{
		{"0.0.0.0:443", Config{Mode: "proxy"}},
		{"[::ffff:239.0.0.1]:443", Config{Mode: ModeExternal}},
		{"127.0.0.1:00443", Config{Mode: ModeExternal}},
		{"127.0.0.1:443", Config{CAFile: "/unused"}},
		{"127.0.0.1:443", Config{ACME: &ACMEConfig{}}},
		{"127.0.0.1:443", Config{Mode: "unknown"}},
		{"0.0.0.0:443", Config{Mode: "files", ACME: &ACMEConfig{}}},
		{"", Config{Mode: "files"}},
		{"localhost:443", Config{Mode: "files"}},
		{":443", Config{Mode: "files"}},
		{"127.0.0.1:443", Config{Mode: "acme", CertFile: "/unused", ACME: &ACMEConfig{}}},
		{"127.0.0.1:443", Config{Mode: "acme"}},
	} {
		if err := Validate(tc.tls, tc.listen, origins); err == nil {
			t.Errorf("accepted mode %q on %q", tc.tls.Mode, tc.listen)
		}
	}
	if _, err := ConfigureServer(&http.Server{Addr: "127.0.0.1:443"}, Config{Mode: "files"}, origins, nil); err == nil {
		t.Fatal("native TLS silently downgraded")
	}
	for _, tc := range []Config{
		{CertFile: "relative", KeyFile: "/tls/key"},
		{CertFile: "/tls/pair", KeyFile: "/tls/pair"},
		{CertFile: "/a/cert", KeyFile: "/b/key"},
		{CertFile: "/tls/cert", KeyFile: "/tls/key", ReloadInterval: "99ms"},
		{CertFile: "/tls/cert", KeyFile: "/tls/key", ReloadInterval: "2h"},
	} {
		tc.Mode = ModeFiles
		if err := Validate(tc, "127.0.0.1:443", origins); err == nil {
			t.Fatalf("invalid files mode accepted")
		}
	}
}

func TestHTTPSTransportTLSAndExpiry(t *testing.T) {
	// The standard library fixture is valid for 127.0.0.1 and example.com.
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	src := &testServingCertificates{cert: &seed.TLS.Certificates[0]}
	roots := x509.NewCertPool()
	roots.AddCert(seed.Certificate())
	cert := seed.Certificate()
	names := cert.DNSNames
	seed.Close()
	if len(names) == 0 {
		t.Fatal("TLS fixture has no DNS SAN")
	}
	host := names[0]
	origins := testOrigins(t, host, host+":2443")
	src.ready.Store(true)
	c := Config{Mode: "files"}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var dispatched atomic.Int64
	tv := &http.Server{Addr: l.Addr().String(), ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { dispatched.Add(1); w.WriteHeader(http.StatusNoContent) })}
	serve, err := ConfigureServer(tv, c, origins, src, WithLivenessProbe("/health/live"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serve(l) }()
	t.Cleanup(func() {
		_ = tv.Close()
		e := <-done
		if !errors.Is(e, http.ErrServerClosed) {
			t.Error(e)
		}
	})
	clientTLS := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(2)}
	tr := &http.Transport{TLSClientConfig: clientTLS, ForceAttemptHTTP2: true, Proxy: nil}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	url := "https://" + l.Addr().String()
	get := func(path string, want int) {
		t.Helper()
		req, e := http.NewRequest("GET", url+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		req.Host = host
		res, e := cl.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != want || res.ProtoMajor != 2 {
			t.Fatalf("GET %s: %d %s", path, res.StatusCode, res.Proto)
		}
	}
	get("/readyz", 204)
	dialer := &net.Dialer{Timeout: time.Second}
	bad := clientTLS.Clone()
	// This alternate name is covered by the same fixture chain. Rejection
	// is attributable to the HTTPS SNI policy rather than client PKI.
	bad.ServerName = "other.example.com"
	if err := cert.VerifyHostname(bad.ServerName); err != nil {
		t.Fatal("test SNI must be covered by the fixture certificate", err)
	}
	if conn, e := tls.DialWithDialer(dialer, "tcp", l.Addr().String(), bad); e == nil {
		conn.Close()
		t.Error("unexpected SNI accepted")
	}
	src.ready.Store(false)
	before := dispatched.Load()
	get("/readyz", 503)
	get("/resource", 503)
	get("/livez", 503)
	get("/health/live", 204)
	if dispatched.Load() != before {
		t.Fatal("unready request reached application handler")
	}
	for _, tc := range []struct {
		method, path, authority string
		want                    int
	}{
		{"HEAD", "/health/live", host, 204},
		{"GET", "/health/live", host + ":2443", 204},
		{"GET", "/health/live", host + ":8443", 421},
		{"GET", "/health/live", "other.example.com", 421},
		{"GET", "/health/live", "other.example.com:2443", 421},
		{"POST", "/health/live", host, 503},
		{"GET", "/health/live/subpath", host, 503},
	} {
		req, err := http.NewRequest(tc.method, url+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.authority
		res, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != tc.want || dispatched.Load() != before {
			t.Fatalf("unready %s %s (Host %s): %d, or application reached", tc.method, tc.path, tc.authority, res.StatusCode)
		}
	}
	// A malformed authority may be rejected before reaching the handler by the
	// standard HTTP server. Check the library wrapper's own defensive branch.
	request := httptest.NewRequest("GET", "https://"+host+"/health/live", nil)
	request.Host = host + ":abc"
	rr := httptest.NewRecorder()
	tv.Handler.ServeHTTP(rr, request)
	if rr.Code != 421 || dispatched.Load() != before {
		t.Fatal("malformed Host reached liveness success or application")
	}
	if conn, e := tls.DialWithDialer(dialer, "tcp", l.Addr().String(), clientTLS.Clone()); e == nil {
		conn.Close()
		t.Error("expired source accepted on new TLS connection")
	}
	src.ready.Store(true)
	get("/readyz", 204)
}

func TestHTTPSTransportIPAndTrustFile(t *testing.T) {
	c := Config{Mode: "files"}
	s := &testServingCertificates{}
	s.ready.Store(true)
	tv := &http.Server{Addr: "127.0.0.1:443"}
	if _, e := ConfigureServer(tv, c, testOrigins(t, "127.0.0.1"), s); e != nil {
		t.Fatal(e)
	}
	if _, e := tv.TLSConfig.GetConfigForClient(&tls.ClientHelloInfo{}); e != nil {
		t.Fatal("IP literal must work without SNI", e)
	}
	if !tv.TLSConfig.SessionTicketsDisabled || tv.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("unsafe TLS defaults")
	}
	dir := t.TempDir()
	for _, v := range []string{"", "not a CA", strings.Repeat("x", 1<<20+1)} {
		path := filepath.Join(dir, "ca.pem")
		if e := os.WriteFile(path, []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := loadTrustRoots(path); e == nil {
			t.Fatal("accepted invalid trust file")
		}
	}
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: seed.Certificate().Raw})
	seed.Close()
	path := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(path, rootPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if pool, err := loadTrustRoots(path); err != nil || pool == nil {
		t.Fatal("trusted CA refused", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		if _, err := loadTrustRoots(path); err == nil {
			t.Fatal("unsafe CA file mode accepted")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "bundle-link.pem")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := loadTrustRoots(link); err == nil {
			t.Fatal("mutable CA symlink accepted")
		}
	}
	if err := os.WriteFile(path, bytes.Join([][]byte{[]byte("-----BEGIN CERTIFICATE-----\ninvalid\n"), rootPEM}, nil), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTrustRoots(path); err == nil {
		t.Fatal("partial trust bundle accepted")
	}

	if pool, err := loadTrustRoots(""); pool != nil || err != nil {
		t.Fatal("empty ca_file does not select system roots", err)
	}

}

// The serve function itself, not only config validation, is a security
// boundary. A host accidentally passes a non-loopback listener: reject it
// without ever accepting a connection or starting plaintext on that socket.
type listenerAddress struct{ net.Listener }

func (listenerAddress) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8080}
}
func TestHTTPSServeBoundary(t *testing.T) {
	const host = "app.example.org"
	origins := testOrigins(t, host)
	s := &http.Server{Addr: "127.0.0.1:8080"}
	serve, err := ConfigureServer(s, Config{}, origins, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := serve(listenerAddress{}); err == nil {
		t.Fatal("proxy accepted external actual listener")
	}

	files := Config{Mode: ModeFiles}
	src := &testServingCertificates{}
	for _, test := range []struct {
		name    string
		server  *http.Server
		source  CertificateSource
		options []ServerOption
	}{
		{"typed nil source", &http.Server{Addr: s.Addr}, (*testServingCertificates)(nil), nil},
		{"existing TLS config", &http.Server{Addr: s.Addr, TLSConfig: &tls.Config{}}, src, nil},
		{"empty liveness", &http.Server{Addr: s.Addr}, src, []ServerOption{WithLivenessProbe("")}},
		{"root liveness", &http.Server{Addr: s.Addr}, src, []ServerOption{WithLivenessProbe("/")}},
		{"encoded liveness", &http.Server{Addr: s.Addr}, src, []ServerOption{WithLivenessProbe("/%2flive")}},
		{"duplicate liveness", &http.Server{Addr: s.Addr}, src, []ServerOption{WithLivenessProbe("/a"), WithLivenessProbe("/b")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ConfigureServer(test.server, files, origins, test.source, test.options...); err == nil {
				t.Fatal("invalid native TLS server accepted")
			}
		})
	}

	if err := Validate(Config{}, s.Addr, Origins{}); err == nil {
		t.Fatal("empty whitelist accepted")
	}
}

func TestHTTPSOriginWhitelist(t *testing.T) {
	o := testOrigins(t, "APP.example.org:443", "app.example.org:2443", "other.example.org", "[2001:db8::1]:8443")
	if !slices.Equal(o.Values(), []string{"https://app.example.org", "https://app.example.org:2443", "https://other.example.org", "https://[2001:db8::1]:8443"}) || !slices.Equal(o.Hosts(), []string{"app.example.org", "other.example.org", "2001:db8::1"}) {
		t.Fatal("canonical whitelist differs", o.Values(), o.Hosts())
	}
	if !o.AllowsHost("2001:0db8::1") || o.AllowsHost("[2001:db8::1]") || o.AllowsHost("app.example.org:443") {
		t.Fatal("TLS names must be unbracketed and cannot carry a port")
	}
	values, hosts := o.Values(), o.Hosts()
	values[0] = "https://evil.example.org"
	hosts[0] = "evil.example.org"
	if o.AllowsHost("evil.example.org") || !o.AllowsHost("APP.EXAMPLE.ORG") {
		t.Fatal("mutable whitelist snapshot")
	}
	for _, tc := range []struct{ authority, origin, host string }{
		{"APP.example.org:443", "https://app.example.org", "app.example.org"},
		{"app.example.org:00443", "https://app.example.org", "app.example.org"},
		{"app.example.org:02443", "https://app.example.org:2443", "app.example.org"},
		{"app.example.org:2443", "https://app.example.org:2443", "app.example.org"},
		{"other.example.org", "https://other.example.org", "other.example.org"},
		{"[2001:0db8:0:0::1]:8443", "https://[2001:db8::1]:8443", "2001:db8::1"},
	} {
		a, h, ok := o.MatchAuthority(tc.authority)
		if !ok || a != tc.origin || h != tc.host {
			t.Errorf("authority %q result %q %q %v", tc.authority, a, h, ok)
		}
		if got, ok := o.MatchOrigin("https://" + tc.authority); !ok || got != tc.origin {
			t.Errorf("origin did not canonicalize: %q", tc.authority)
		}
	}
	for _, v := range []string{"", "null", "app.example.org:8443", "app.example.org:0", "app.example.org:65536", "app.example.org+", "app.example.org.", "app.example.org.evil.test", "x.app.example.org", "*.example.org", "app.example.org%00", "evil@app.example.org", "app.example.org:abc", "app.example.org:", "app.example.org,other.example.org", "[2001:db8::1]", "2001:db8::1:8443"} {
		if _, _, ok := o.MatchAuthority(v); ok {
			t.Errorf("unlisted/malformed authority accepted: %q", v)
		}
	}
	for _, v := range []string{"http://app.example.org", "https://app.example.org/", "https://app.example.org?query=x", "https://app.example.org#f", "https://u@app.example.org", "https://*.example.org", "https://app..example.org", "https://app.example.org.", "https://bad/path", "https://127.1", "https://2130706433", "https://0x7f000001", "https://0127.0.0.1", "https://[fe80::1%en0]", "https://%61pp.example.org", "HTTPS://app.example.org", "https://app.example.org\\evil", "https://[example.org]", "https://2001:db8::1", " https://app.example.org", "https://app.example.org "} {
		if _, err := NewOrigins([]string{v}); err == nil {
			t.Errorf("malformed HTTPS origin accepted: %q", v)
		}
	}
	for _, values := range [][]string{nil, {}, {"https://app.example.org", "https://APP.example.org:443"}, {"https://[2001:db8::1]", "https://[2001:0db8:0:0:0:0:0:1]:443"}} {
		if _, err := NewOrigins(values); err == nil {
			t.Fatal("empty/duplicate whitelist accepted")
		}
	}
	// Explicitly cap immutable host/handler/certificate fanout at 64 origins.
	limit := make([]string, MaxOrigins)
	for i := range limit {
		limit[i] = fmt.Sprintf("https://host%d.example.test", i)
	}
	if _, err := NewOrigins(limit); err != nil {
		t.Fatal("max origins rejected", err)
	}
	if _, err := NewOrigins(append(limit, "https://overflow.example.test")); err == nil {
		t.Fatal("origin limit bypassed")
	}
	if err := Validate(Config{}, "127.0.0.1:8080", o); err != nil {
		t.Fatal("proxy cannot serve explicitly whitelisted DNS/IP authorities", err)
	}
	if _, err := ConfigureServer(&http.Server{Addr: "127.0.0.1:443"}, Config{Mode: ModeFiles}, o, &testServingCertificates{}); err == nil {
		t.Fatal("mixed DNS/IP TLS whitelist accepted without unambiguous SNI")
	}

}
