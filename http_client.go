package fastcert

import (
	"crypto/tls"
	"crypto/x509"
	"io"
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
	resp.Body = &limitedReadCloser{
		ReadCloser: resp.Body,
		r:          io.LimitReader(resp.Body, t.maxBytes),
	}
	return resp, nil
}

type limitedReadCloser struct {
	io.ReadCloser
	r io.Reader
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	return l.r.Read(p)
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
