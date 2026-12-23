package cli

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/prop"
	"github.com/fastabc/fastcert/issuer/xacme"
)

type managerBundle struct {
	mgr      *fastcert.Manager
	exporter *certExporter
	sealer   *fastcert.SecretBoxSealer
	stateDir string
}

func (b *managerBundle) Close() {
	if b == nil {
		return
	}
	if b.mgr != nil {
		_ = b.mgr.Shutdown(context.Background())
	}
	if b.sealer != nil {
		b.sealer.Close()
	}
}

func openManager(ctx context.Context, lc *loadedConfig, rt Runtime, enableTLSALPN bool) (*managerBundle, error) {
	cfg := lc.Cfg
	stateDir := filepath.Join(cfg.Path, "state")

	sealer, err := loadOptionalSealer(cfg, rt.Getenv)
	if err != nil {
		return nil, err
	}
	var sealerSPI fastcert.Sealer
	if sealer != nil {
		sealerSPI = sealer
	}
	store, err := fastcert.NewFileStore(stateDir, sealerSPI)
	if err != nil {
		if sealer != nil {
			sealer.Close()
		}
		return nil, fmt.Errorf("open state store %q: %w", stateDir, err)
	}

	exporter, err := newCertExporter(cfg.Layout, cfg.Out)
	if err != nil {
		if sealer != nil {
			sealer.Close()
		}
		return nil, err
	}

	var propOpts []prop.Option
	if cfg.AllowLoopbackDNS {
		propOpts = append(propOpts, prop.WithAllowLoopbackResolvers(true))
	}

	opts := []fastcert.Option{
		fastcert.WithStore(store),
		fastcert.WithIssuer(xacme.NewIssuer()),
		fastcert.WithDNSPropagator(prop.New(propOpts...)),
		fastcert.WithDeployHook(exporter.DeployHook),
		fastcert.WithAllowLoopbackCA(cfg.AllowLoopbackCA),
		fastcert.WithAllowPlainHTTPCA(cfg.AllowPlainHTTPCA),
		fastcert.WithTLSALPNEnabled(enableTLSALPN),
	}
	if cfg.NetworkStack != "" {
		opts = append(opts, fastcert.WithNetworkStack(fastcert.NetworkStack(cfg.NetworkStack)))
	}
	if strings.TrimSpace(cfg.CARoot) != "" {
		pool, err := loadCertPool(cfg.CARoot)
		if err != nil {
			if sealer != nil {
				sealer.Close()
			}
			return nil, err
		}
		opts = append(opts, fastcert.WithTrustedRoots(pool))
	}
	if rt.ExtraOptions != nil {
		opts = append(opts, rt.ExtraOptions...)
	}

	mgr, err := fastcert.New(opts...)
	if err != nil {
		if sealer != nil {
			sealer.Close()
		}
		return nil, fmt.Errorf("initialize fastcert manager: %w", err)
	}

	// Register all compiled libdns providers wrapped with fastconf env/file/CLI cred overlays.
	for _, desc := range clibdns.Descriptors() {
		d := desc
		name := d.Name
		envCreds := cfg.DNSCreds[name]
		baseFactory := func(creds map[string]string) (fastcert.DNSProvider, error) {
			return clibdns.New(name, creds)
		}
		wrapped := wrapDNSFactory(d, baseFactory, envCreds, lc.CLICreds)
		if err := mgr.RegisterDNSProvider(name, wrapped); err != nil {
			return nil, err
		}
		if err := mgr.RegisterDNSDescriptor(d); err != nil {
			return nil, err
		}
	}

	// Register built-in interactive manual DNS-01 provider.
	manualDesc := manualDNSDescriptor()
	_ = mgr.RegisterDNSProvider(manualDesc.Name, func(map[string]string) (fastcert.DNSProvider, error) {
		return &manualDNSProvider{in: rt.Stdin, out: rt.Stderr}, nil
	})
	_ = mgr.RegisterDNSDescriptor(manualDesc)

	// Allow test harnesses or custom wrappers to register additional providers.
	if rt.ExtraRegistrar != nil {
		if err := rt.ExtraRegistrar(mgr, cfg, lc.CLICreds); err != nil {
			return nil, err
		}
	}

	// Persist effective propagation & network settings for this run.
	if err := applySettings(ctx, mgr, cfg); err != nil {
		return nil, err
	}

	return &managerBundle{
		mgr:      mgr,
		exporter: exporter,
		sealer:   sealer,
		stateDir: stateDir,
	}, nil
}

func applySettings(ctx context.Context, mgr *fastcert.Manager, cfg CLIConfig) error {
	settings, err := mgr.GetSettings(ctx)
	if err != nil {
		return err
	}
	changed := false
	if cfg.NetworkStack != "" {
		if ns, ok := fastcert.NormalizeNetworkStack(cfg.NetworkStack); ok && settings.NetworkStack != ns {
			settings.NetworkStack = ns
			changed = true
		}
	}
	if cfg.DNS.PropagationMode != "" {
		if pm, ok := fastcert.NormalizeDNSPropagationMode(cfg.DNS.PropagationMode); ok && settings.PropagationMode != pm {
			settings.PropagationMode = pm
			changed = true
		}
	}
	if cfg.DNS.Timeout > 0 {
		sec := int(cfg.DNS.Timeout.Seconds())
		if sec > 0 && settings.PropagationTimeoutSeconds != sec {
			settings.PropagationTimeoutSeconds = sec
			changed = true
		}
	}
	if cfg.DNS.Interval > 0 {
		sec := int(cfg.DNS.Interval.Seconds())
		if sec > 0 && settings.PollingIntervalSeconds != sec {
			settings.PollingIntervalSeconds = sec
			changed = true
		}
	}
	if cfg.DNS.Delay > 0 {
		sec := int(cfg.DNS.Delay.Seconds())
		if sec > 0 && settings.PropagationDelaySeconds != sec {
			settings.PropagationDelaySeconds = sec
			changed = true
		}
	}
	if len(cfg.DNS.Resolvers) > 0 {
		settings.RecursiveNameservers = append([]string(nil), cfg.DNS.Resolvers...)
		changed = true
	}
	if changed {
		_, err = mgr.UpdateSettings(ctx, settings)
		return err
	}
	return nil
}

func loadCertPool(pemPath string) (*x509.CertPool, error) {
	data, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, fmt.Errorf("read --ca-root %q: %w", pemPath, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("--ca-root %q does not contain valid PEM certificates", pemPath)
	}
	return pool, nil
}

func loadOptionalSealer(cfg CLIConfig, getenv func(string) (string, bool)) (*fastcert.SecretBoxSealer, error) {
	var raw string
	if path := strings.TrimSpace(cfg.SealerKeyFile); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read --sealer-key-file %q: %w", path, err)
		}
		raw = strings.TrimSpace(string(data))
	} else if envName := strings.TrimSpace(cfg.SealerKeyEnv); envName != "" {
		if getenv == nil {
			getenv = os.LookupEnv
		}
		v, ok := getenv(envName)
		if !ok || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("sealer key env %q is unset or empty", envName)
		}
		raw = strings.TrimSpace(v)
	}
	if raw == "" {
		return nil, nil
	}
	key, err := decode32ByteKey(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid FileStore sealer key: %w", err)
	}
	return fastcert.NewSecretBoxSealer("v1", map[string][]byte{"v1": key})
}

func decode32ByteKey(raw string) ([]byte, error) {
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	return nil, errors.New("expected 32-byte key encoded as hex (64 chars) or base64")
}

// attachProgress streams live Manager.Broker events for certID to w until stop() is called.
func attachProgress(mgr *fastcert.Manager, certID string, w io.Writer, quiet bool) func() {
	if quiet || w == nil {
		return func() {}
	}
	ch, unsub := mgr.Broker().SubscribeCert(certID)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ev := range ch {
			msg := strings.TrimSpace(ev.Message)
			if msg == "" {
				msg = ev.State
			}
			stage := ev.Stage
			if stage == "" {
				stage = ev.Event
			}
			fmt.Fprintf(w, "[%s] %s: %s\n", ev.CertID, stage, msg)
		}
	}()
	return func() {
		unsub()
		wg.Wait()
	}
}
