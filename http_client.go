package fastcert

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"

	"github.com/fastabc/fastkit/netx/ssrf"
)

const maxCAResponseBytes int64 = 4 << 20 // 4 MiB

type cappedRoundTripper struct {
	base     http.RoundTripper
	maxBytes int64
}

func (t *cappedRoundTripper) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (t *cappedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}
	// Reject known oversize bodies immediately. For streaming/decompressed bodies
	// report a size error on overflow instead of presenting a truncated prefix as EOF.
	// HEAD and 304 carry no body but may advertise the size of the full GET
	// representation. Continue to cap any bytes a custom transport supplies.
	headerDescribesBody := (req == nil || req.Method != http.MethodHead) && resp.StatusCode != http.StatusNotModified
	if headerDescribesBody && resp.ContentLength > t.maxBytes {
		_ = resp.Body.Close()
		return nil, &http.MaxBytesError{Limit: t.maxBytes}
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, t.maxBytes)
	return resp, nil
}

func buildCAHTTPClient(policy ssrf.Policy, stack NetworkStack, roots *x509.CertPool, allowLoopback, allowPlainHTTP bool) *http.Client {
	p := policy
	if p.Timeout <= 0 {
		p.Timeout = 30 * time.Second
	}
	if p.DialTimeout <= 0 {
		p.DialTimeout = 10 * time.Second
	}
	if stack != "" {
		p.NetworkStack = ToSSRFStack(stack)
	}
	if allowLoopback {
		p.AllowLoopback = true
	}
	if allowPlainHTTP {
		p.AllowPlainHTTP = true
	}
	if p.MaxRedirects < 0 {
		p.MaxRedirects = 0
	}
	if roots != nil {
		var tlsCfg *tls.Config
		if p.TLSClientConfig != nil {
			tlsCfg = p.TLSClientConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		tlsCfg.RootCAs = roots
		p.TLSClientConfig = tlsCfg
	}
	client := ssrf.NewHTTPClient(p)
	if client.Transport != nil {
		client.Transport = &cappedRoundTripper{
			base:     client.Transport,
			maxBytes: maxCAResponseBytes,
		}
	}
	return client
}
