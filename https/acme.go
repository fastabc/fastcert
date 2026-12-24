//go:build fastcert_acme

package https

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/issuer/xacme"
	"github.com/fastabc/fastkit/fsx"
)

// servingCertID is the former single-host record ID. resolveState only
// preserves it for its original hostname, never reassigns it to another.
const servingCertID = "https-serving"
const acmeALPN = fastcert.ACMEProtocol

func newACME(c Config, origins Origins, serving bool) (*acmeSource, error) {
	inputs, e := readACMEInputs(c, origins)
	defer clear(inputs.key)
	if e != nil {
		return nil, e
	}
	cfg := *c.ACME
	src := &acmeSource{hosts: origins.Hosts(), challenge: cfg.challenge(), roots: inputs.roots, issuer: cfg.directory()}
	src.slots = make(map[string]*acmeSlot, len(src.hosts))
	src.byID = make(map[string]*acmeSlot, len(src.hosts))
	for _, host := range src.hosts {
		slot := &acmeSlot{host: host, id: acmeCertID(host)}
		src.slots[host] = slot
		src.byID[slot.id] = slot
	}
	success := false
	defer func() {
		if !success {
			src.Close()
		}
	}()
	if serving {
		src.lock, e = fsx.AcquireDirLock(cfg.StateDir)
		if e != nil {
			return nil, errors.New("https: ACME state already in use or cannot be locked")
		}
	} else if st, e := os.Lstat(filepath.Join(cfg.StateDir, ".fastcert.lock")); e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("https: ACME state has not been initialized")
	}
	src.sealer, e = fastcert.NewSecretBoxSealer("https-v1", map[string][]byte{"https-v1": inputs.key})
	if e != nil {
		return nil, errors.New("https: cannot initialize sealed storage")
	}
	var stg *fastcert.FileStore
	if serving {
		stg, e = fastcert.NewFileStore(cfg.StateDir, src.sealer)
	} else {
		stg, e = fastcert.NewReadOnlyFileStore(cfg.StateDir, src.sealer)
	}
	if e != nil {
		return nil, errors.New("https: cannot open ACME state")
	}
	opts := []fastcert.Option{fastcert.WithStore(stg), fastcert.WithIssuer(xacme.NewIssuer()), fastcert.WithDeployHook(src.deploy), fastcert.WithTrustedRoots(inputs.directoryRoots), fastcert.WithAllowLoopbackCA(cfg.localCA()), fastcert.WithTLSALPNEnabled(cfg.challenge() == fastcert.ChallengeTLSALPN01), fastcert.WithRenewInterval(5 * time.Minute)}
	if cfg.challenge() == fastcert.ChallengeDNS01 {
		opts = append(opts, fastcert.WithDNSPropagator(dnsPropagator()))
	}
	src.m, e = fastcert.New(opts...)
	if e != nil {
		return nil, e
	}
	if cfg.challenge() == fastcert.ChallengeDNS01 {
		factory := func(_ map[string]string) (fastcert.DNSProvider, error) { return cfg.dnsDriver() }
		if e := src.m.RegisterDNSProvider(cfg.DNSProvider, factory); e != nil {
			return nil, e
		}
	}
	success = true
	return src, nil
}

func openACME(parent context.Context, c Config, origins Origins) (CertificateSource, error) {
	a, e := newACME(c, origins, true)
	if e != nil {
		return nil, e
	}
	success := false
	defer func() {
		if !success {
			a.Close()
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	a.cancel = cancel
	cfg := *c.ACME
	startup, stopStartup := context.WithTimeout(ctx, 30*time.Second)
	defer stopStartup()
	existing, e := a.resolveState(startup)
	if e != nil {
		return nil, e
	}
	if cfg.challenge() == fastcert.ChallengeHTTP01 {
		ln, e := net.Listen("tcp", cfg.httpListen())
		if e != nil {
			return nil, errors.New("https: cannot bind dedicated HTTP-01 challenge listener")
		}
		a.httpServer = &http.Server{Handler: a.http01Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10}
		a.wg.Add(1)
		go func() { defer a.wg.Done(); _ = a.httpServer.Serve(ln) }()
	}
	if e = a.configureState(startup, cfg, existing); e != nil {
		return nil, e
	}
	if e = a.m.Start(startup); e != nil {
		return nil, errors.New("https: cannot recover ACME state")
	}
	for _, host := range a.hosts {
		_ = a.adopt(startup, a.slots[host])
	}
	// Renewal continues to use FastCert's serial, fenced maintenance cycle.
	// Adoption polling is independent: a ready origin never waits on the rest
	// of the issuance batch before its successfully adopted certificate serves.
	a.wg.Add(2)
	go func() {
		defer a.wg.Done()
		initial, finishInitial := context.WithTimeout(ctx, 10*time.Minute)
		defer finishInitial()
		if _, err := a.m.RenewDue(initial); err != nil && ctx.Err() == nil {
			slog.Warn("fastcert/https: ACME issuance failed; retaining valid certificates until expiry")
		}
	}()
	go a.watchAdoption(ctx)
	success = true
	return a, nil
}

// http01Handler accepts only configured DNS names. The challenge's HTTP port
// is independent of the whitelist's HTTPS origin port.
func (a *acmeSource) http01Handler() http.Handler {
	h := a.m.HTTP01Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, host, ok := parseAuthority(r.Host)
		if !ok || a.slot(host) == nil {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (a *acmeSource) watchAdoption(ctx context.Context) {
	defer a.wg.Done()
	seen := make(map[string]*tls.Certificate, len(a.hosts))
	syncAdoption := func() {
		for _, host := range a.hosts {
			if ctx.Err() != nil {
				return
			}
			pair, err := a.m.LookupCertificate(&tls.ClientHelloInfo{ServerName: host})
			if err != nil || pair == nil || pair == seen[host] {
				continue
			}
			// Cache the FastCert snapshot pointer only after the durable generation
			// and chain have independently verified. Other hosts stay untouched.
			if err = a.adopt(ctx, a.slots[host]); err == nil {
				seen[host] = pair
			}
		}
	}
	syncAdoption()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			syncAdoption()
		}
	}
}

func doctorACME(c Config, origins Origins) error {
	a, e := newACME(c, origins, false)
	if e != nil {
		return e
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, e := a.resolveState(ctx); e != nil {
		return e
	}
	for _, host := range a.hosts {
		if e := a.adopt(ctx, a.slots[host]); e != nil {
			return e
		}
	}
	return nil
}
func (a *acmeSource) Close() {
	a.closeOnce.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
		if a.httpServer != nil {
			_ = a.httpServer.Close()
		}
		a.wg.Wait()
		if a.m != nil {
			_ = a.m.Shutdown(context.Background())
		}
		for _, slot := range a.slots {
			slot.current.Store(nil)
		}
		if a.sealer != nil {
			a.sealer.Close()
		}
		_ = a.lock.Release()
	})
}
