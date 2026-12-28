package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/tlsstore"
)

type challengeListener struct {
	addr  string
	close func() error
}

func startHTTP01Server(addr string, handler http.Handler) (*challengeListener, error) {
	if strings.TrimSpace(addr) == "" {
		addr = ":80"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen HTTP-01 on %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return &challengeListener{
		addr: ln.Addr().String(),
		close: func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				_ = srv.Close()
				return err
			}
			return nil
		},
	}, nil
}

const maxTLSALPNConcurrentHandshakes = 32

func startTLSALPN01Server(addr string, challenge func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*challengeListener, error) {
	if strings.TrimSpace(addr) == "" {
		addr = ":443"
	}
	tlsCfg := tlsstore.InstallACMEHandshake(nil, challenge)
	ln, err := tls.Listen("tcp", addr, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("listen TLS-ALPN-01 on %s: %w", addr, err)
	}
	handshakes, cancel := context.WithCancel(context.Background())
	sem := make(chan struct{}, maxTLSALPNConcurrentHandshakes)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case sem <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { <-sem }()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.HandshakeContext(handshakes)
				}
			}(conn)
		}
	}()
	return &challengeListener{
		addr: ln.Addr().String(),
		close: func() error {
			cancel()
			err := ln.Close()
			wg.Wait()
			return err
		},
	}, nil
}

// manualDNSProvider prompts the operator to create and later remove DNS-01 TXT records manually.
type manualDNSProvider struct {
	in  io.Reader
	out io.Writer
}

func manualDNSDescriptor() fastcert.DNSProviderDescriptor {
	return fastcert.DNSProviderDescriptor{
		Name:        "manual",
		DisplayName: "Manual DNS (interactive TXT prompt)",
	}
}

func (p *manualDNSProvider) Present(ctx context.Context, target fastcert.DNSTarget) error {
	fmt.Fprintf(p.out, "\n[manual dns-01] Please create the following TXT record:\n")
	fmt.Fprintf(p.out, "  FQDN:  %s\n", target.EffectiveFQDN)
	fmt.Fprintf(p.out, "  TYPE:  TXT\n")
	fmt.Fprintf(p.out, "  VALUE: %s\n", target.Value)
	fmt.Fprintf(p.out, "  TTL:   %d\n", target.TTL)
	fmt.Fprintf(p.out, "  Check: dig +short TXT %s\n", strings.TrimSuffix(target.EffectiveFQDN, "."))
	fmt.Fprintf(p.out, "Press Enter once the TXT record is published...")
	return waitForEnter(ctx, p.in)
}

func (p *manualDNSProvider) CleanUp(_ context.Context, target fastcert.DNSTarget) error {
	fmt.Fprintf(p.out, "[manual dns-01] You may now remove TXT record %s = %q\n", target.EffectiveFQDN, target.Value)
	return nil
}

func waitForEnter(ctx context.Context, r io.Reader) error {
	if r == nil {
		return errors.New("manual DNS provider requires interactive stdin")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		// Stdin is caller-owned. Consume exactly one line, without buffering a
		// following challenge's confirmation, or accepting EOF as Enter.
		var b [1]byte
		for ctx.Err() == nil {
			if _, err := io.ReadFull(r, b[:]); err != nil {
				done <- fmt.Errorf("manual DNS confirmation interrupted: %w", err)
				return
			}
			if b[0] == '\n' {
				done <- nil
				return
			}
		}
		done <- ctx.Err()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}
