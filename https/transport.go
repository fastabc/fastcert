package https

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path"
	"reflect"
	"strings"
)

type serverOptions struct{ livenessPath string }

// ServerOption configures transport-only behavior.
type ServerOption func(*serverOptions) error

// WithLivenessProbe permits a static 204 response on an existing TLS
// connection even when certificate readiness has expired. Only an exact
// GET/HEAD path for the configured server name is allowed; no application
// handler is invoked while unready.
func WithLivenessProbe(p string) ServerOption {
	return func(o *serverOptions) error {
		if p == "/" || !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "?%#\\\r\n") {
			return errors.New("https: invalid liveness probe path")
		}
		if o.livenessPath != "" {
			return errors.New("https: duplicate liveness probe")
		}
		o.livenessPath = p
		return nil
	}
}

func nilSource(src CertificateSource) bool {
	if src == nil {
		return true
	}
	v := reflect.ValueOf(src)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// ConfigureServer configures the host's unstarted HTTP server, returning the
// only serve function that should be used with the configured transport.
// s.Addr must be the explicit listen address. For native TLS this package owns
// TLSConfig through shutdown; callers must not replace its security settings.
// ConfigureServer is called once before serving. It enforces the actual Host
// whitelist (and binds it to SNI for native TLS); authentication and CSRF remain
// application policy. Proxy transport is explicit loopback only.
func ConfigureServer(s *http.Server, c Config, origins Origins, src CertificateSource, options ...ServerOption) (func(net.Listener) error, error) {
	if s == nil {
		return nil, errors.New("https: server required")
	}
	if err := validateConfig(c, origins); err != nil {
		return nil, err
	}
	if err := validateListen(c, s.Addr); err != nil {
		return nil, err
	}
	opts := serverOptions{}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("https: invalid server option")
		}
		if err := option(&opts); err != nil {
			return nil, err
		}
	}
	app := s.Handler
	if app == nil {
		app = http.DefaultServeMux
	}
	if c.EffectiveMode() == ModeProxy {
		if src != nil {
			return nil, errors.New("https: proxy mode does not use a certificate source")
		}
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, _, ok := origins.MatchAuthority(r.Host); !ok {
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusMisdirectedRequest)
				return
			}
			app.ServeHTTP(w, r)
		})
		return func(l net.Listener) error {
			if l == nil || !loopback(l.Addr().String()) {
				return errors.New("https: refusing plaintext outside loopback")
			}
			return s.Serve(l)
		}, nil
	}
	if nilSource(src) {
		return nil, errors.New("https: native TLS requires a certificate source")
	}
	if s.TLSConfig != nil || s.TLSNextProto != nil {
		return nil, errors.New("https: TLS server must not have an existing TLS configuration")
	}
	checkHost := func(h *tls.ClientHelloInfo) (string, bool) {
		if h == nil {
			return "", false
		}
		return origins.hostForSNI(h.ServerName)
	}
	base := &tls.Config{MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true, NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host, ok := checkHost(h)
			if !ok || !src.ReadyFor(host) {
				return nil, errors.New("https: no usable certificate for TLS client")
			}
			return src.GetCertificate(h)
		},
	}
	// Internal ACME code alone may configure the isolated challenge handshake.
	if specialized, ok := src.(interface{ configureTLS(*tls.Config) *tls.Config }); ok {
		base = specialized.configureTLS(base)
		if base == nil {
			return nil, errors.New("https: invalid TLS challenge configuration")
		}
	}
	configForClient := base.GetConfigForClient
	base.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if _, ok := checkHost(h); !ok {
			return nil, errors.New("https: unexpected TLS server name")
		}
		if configForClient != nil {
			return configForClient(h)
		}
		return nil, nil
	}
	s.TLSConfig = base
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.NegotiatedProtocol != "" && r.TLS.NegotiatedProtocol != "http/1.1" && r.TLS.NegotiatedProtocol != "h2" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Match HTTP authority before readiness, including on pooled H2
		// connections using a certificate valid for several names. Never
		// switch origins implicitly merely because the certificate covers both.
		_, host, known := origins.MatchAuthority(r.Host)
		sni, sniKnown := origins.hostForSNI(r.TLS.ServerName)
		if !known || !sniKnown || host != sni {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		// Existing H1/H2 connections can outlive the selected certificate.
		// Fail closed for that host without affecting the other configured hosts.
		if !src.ReadyFor(host) {
			w.Header().Set("Cache-Control", "no-store")
			if opts.livenessPath != "" && r.URL.Path == opts.livenessPath && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		app.ServeHTTP(w, r)
	})
	return func(l net.Listener) error {
		if l == nil {
			return errors.New("https: listener required")
		}
		return s.ServeTLS(l, "", "")
	}, nil
}
