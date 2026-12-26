// Package https configures an HTTP server for an explicit HTTPS origin
// whitelist with loopback reverse-proxy termination, externally managed PEM
// files, a host-supplied source, or opt-in ACME.
// Authorization, CSRF policy, middleware, and shutdown of the HTTP
// server itself remain the application's responsibilities.
package https

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
)

const (
	ModeProxy    = "proxy"
	ModeFiles    = "files"
	ModeACME     = "acme"
	ModeExternal = "external"
)

// Config is the transport-only configuration. Empty Mode means proxy; there
// are no fallback modes. The serving origins and binding are supplied by the host.
type Config struct {
	Mode           string            `json:"mode,omitempty"`
	CertFile       string            `json:"cert_file,omitempty"`
	KeyFile        string            `json:"key_file,omitempty"`
	CAFile         string            `json:"ca_file,omitempty"`
	RootDir        string            `json:"root_dir,omitempty"`
	ReloadInterval string            `json:"reload_interval,omitempty"`
	DisableReload  bool              `json:"disable_reload,omitempty"`
	ACME           *ACMEConfig       `json:"acme,omitempty"`
	Certificates   []FileCertificate `json:"certificates,omitempty"`
}

func (c Config) EffectiveMode() string {
	if c.Mode == "" {
		return ModeProxy
	}
	return c.Mode
}

func validateConfig(c Config, origins Origins) error {
	if len(origins.hosts) == 0 {
		return errors.New("https: an explicit HTTPS origin whitelist is required")
	}
	// TLS clients omit SNI for IP literals. When multiple hostnames share
	// a TLS listener there is no safe way to select that IP certificate.
	if c.EffectiveMode() != ModeProxy && len(origins.hosts) > 1 {
		for _, host := range origins.hosts {
			if _, err := netip.ParseAddr(host); err == nil {
				return errors.New("https: native TLS cannot combine IP literals with multiple server names")
			}
		}
	}
	fileOptions := c.CertFile != "" || c.KeyFile != "" || c.RootDir != "" || c.ReloadInterval != "" || c.DisableReload || c.Certificates != nil
	switch c.EffectiveMode() {
	case ModeProxy, ModeExternal:
		if c.ACME != nil || c.CAFile != "" || fileOptions {
			return errors.New("https: " + c.EffectiveMode() + " mode does not accept certificates or ACME settings")
		}
	case ModeFiles:
		if c.DisableReload && c.ReloadInterval != "" {
			return errors.New("https: tls.reload_interval is unused when tls.disable_reload is true")
		}
		if c.ACME != nil {
			return errors.New("https: files mode does not accept ACME settings")
		}
	case ModeACME:
		if c.ACME == nil || fileOptions {
			return errors.New("https: acme mode requires tls.acme and does not accept file-certificate options")
		}
	default:
		return errors.New("https: tls.mode must be proxy, files, external or acme")
	}
	return nil
}
func loopback(addr string) bool {
	ap, e := netip.ParseAddrPort(addr)
	return e == nil && ap.Addr().Zone() == "" && ap.Addr().Unmap().IsLoopback()
}
func validateListen(c Config, listen string) error {
	if c.EffectiveMode() == ModeProxy {
		if !loopback(listen) {
			return errors.New("https: proxy listen must be an explicit loopback IP:port behind a trusted HTTPS terminator")
		}
	} else {
		ap, e := netip.ParseAddrPort(listen)
		if e != nil || ap.Addr().Zone() != "" || ap.Addr().IsMulticast() {
			return errors.New("https: native TLS listen must be an explicit IP:port")
		}
	}
	return nil
}

// Validate checks mode, binding, origin, and operator-provided inputs offline.
// No listener, renewal goroutine, or CA/DNS request is started.
func Validate(c Config, listen string, origins Origins) error {
	if err := validateConfig(c, origins); err != nil {
		return err
	}
	if err := validateListen(c, listen); err != nil {
		return err
	}
	switch c.EffectiveMode() {
	case ModeFiles:
		return validateFiles(c, origins)
	case ModeACME:
		return validateACME(c, origins)
	}
	return nil
}

// CertificateSource serves only explicitly configured origins. Ready reports
// whether every host is ready; ReadyFor checks one host independently. Close
// releases the source without closing a host-owned Manager. Proxy uses nil.
type CertificateSource interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Ready() bool
	ReadyFor(host string) bool
	Close()
}

// Open starts the configured certificate lifecycle. A successful ACME cold
// start may still be unready until durable certificate adoption. The caller
// must Close the returned non-nil source on shutdown, after draining HTTP.
// ModeExternal requires a host-supplied source instead of Open.
func Open(ctx context.Context, c Config, origins Origins) (CertificateSource, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateConfig(c, origins); err != nil {
		return nil, err
	}
	var src CertificateSource
	var err error
	switch c.EffectiveMode() {
	case ModeProxy:
		return nil, nil
	case ModeExternal:
		return nil, errors.New("https: external mode requires a host-provided source passed to ConfigureServer")
	case ModeFiles:
		src, err = openFiles(ctx, c, origins)
	case ModeACME:
		settings := *c.ACME
		c.ACME = &settings
		src, err = openACME(ctx, c, origins)
	default:
		return nil, errors.New("https: invalid TLS mode")
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		src.Close()
		return nil, err
	}
	return src, nil
}

// Doctor checks local inputs and, for ACME, persisted adopted state read-only
// without mutating records or contacting the CA or DNS provider.
func Doctor(c Config, origins Origins) error {
	if err := validateConfig(c, origins); err != nil {
		return err
	}
	switch c.EffectiveMode() {
	case ModeFiles:
		return validateFiles(c, origins)
	case ModeACME:
		return doctorACME(c, origins)
	}
	return nil
}
