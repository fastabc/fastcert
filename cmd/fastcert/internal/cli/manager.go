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
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/prop"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastcert/issuer/xacme"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
)

type managerBundle struct {
	mgr      *fastcert.Manager
	exporter *certExporter
	rawStore *file.Store
	encStore *encrypted.Store
	keyRing  *cryptox.StaticKeyRing
	stateDir string
}

func (b *managerBundle) Close() {
	if b == nil {
		return
	}
	if b.mgr != nil {
		_ = b.mgr.Shutdown(context.Background())
	}
	if b.encStore != nil {
		_ = b.encStore.Close()
	}
	if b.keyRing != nil {
		_ = b.keyRing.Close()
	}
	if b.rawStore != nil {
		_ = b.rawStore.Close()
	}
}

func hasFileStoreState(dir string) bool {
	if st, err := os.Lstat(filepath.Join(dir, "snapshot.json")); err == nil && st.Mode().IsRegular() {
		return true
	}
	if st, err := os.Lstat(filepath.Join(dir, "wal")); err == nil && st.IsDir() {
		return true
	}
	return false
}

// openManager initializes the manager without writing unrelated settings. Mutation
// callers open durable objstore/file storage; diagnostic callers use a read-only view.
func openManager(ctx context.Context, lc *loadedConfig, rt Runtime, enableTLSALPN, readOnly bool) (*managerBundle, error) {
	cfg := lc.Cfg
	stateDir := filepath.Join(cfg.Path, "state")

	keyRing, err := loadOptionalKeyRing(cfg, rt.Getenv)
	if err != nil {
		return nil, err
	}
	var rawStore *file.Store
	var encStore *encrypted.Store
	var mgr *fastcert.Manager
	opened := false
	defer func() {
		if !opened {
			if mgr != nil {
				_ = mgr.Shutdown(context.Background())
			}
			if encStore != nil {
				_ = encStore.Close()
			}
			if keyRing != nil {
				_ = keyRing.Close()
			}
			if rawStore != nil {
				_ = rawStore.Close()
			}
		}
	}()

	var store objstore.Store
	if readOnly {
		_, statErr := os.Stat(stateDir)
		if errors.Is(statErr, os.ErrNotExist) || (statErr == nil && !hasFileStoreState(stateDir)) {
			store = fastcert.NewReadOnlyStore(memory.New())
		} else if statErr != nil {
			err = statErr
		} else {
			absDir, absErr := filepath.Abs(stateDir)
			if absErr != nil {
				err = absErr
			} else {
				rawStore, err = file.Open(absDir, file.Options{})
			}
		}
	} else {
		absDir, absErr := filepath.Abs(stateDir)
		if absErr != nil {
			err = absErr
		} else {
			rawStore, err = file.Open(absDir, file.Options{})
		}
	}
	if err != nil {
		return nil, fmt.Errorf("open state store %q: %w", stateDir, err)
	}
	if rawStore != nil {
		var base objstore.Store = rawStore
		if keyRing != nil {
			encStore, err = encrypted.Wrap(rawStore, encrypted.Policy{
				Scope:      "fastcert/cli",
				ProtectAll: true,
				Keys:       keyRing,
			})
			if err != nil {
				return nil, fmt.Errorf("initialize encrypted state store %q: %w", stateDir, err)
			}
			base = encStore
		}
		if readOnly {
			store = fastcert.NewReadOnlyStore(base)
		} else {
			store = base
		}
	}

	exporter, err := newCertExporter(cfg.Layout, cfg.Out)
	if err != nil {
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
	if lc.supplied("network_stack") && cfg.NetworkStack != "" {
		opts = append(opts, fastcert.WithNetworkStack(fastcert.NetworkStack(cfg.NetworkStack)))
	}
	if strings.TrimSpace(cfg.CARoot) != "" {
		pool, err := loadCertPool(cfg.CARoot)
		if err != nil {
			return nil, err
		}
		opts = append(opts, fastcert.WithTrustedRoots(pool))
	}
	if rt.ExtraOptions != nil {
		opts = append(opts, rt.ExtraOptions...)
	}

	mgr, err = fastcert.New(opts...)
	if err != nil {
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
		if err := mgr.RegisterDNSDefinition(d, wrapped); err != nil {
			return nil, err
		}
	}

	// Register built-in interactive manual DNS-01 provider.
	manualDesc := manualDNSDescriptor()
	if err := mgr.RegisterDNSDefinition(manualDesc, func(map[string]string) (fastcert.DNSProvider, error) {
		return &manualDNSProvider{in: rt.Stdin, out: rt.Stderr}, nil
	}); err != nil {
		return nil, err
	}

	// Allow test harnesses or custom wrappers to register additional providers.
	if rt.ExtraRegistrar != nil {
		if err := rt.ExtraRegistrar(mgr, cfg, lc.CLICreds); err != nil {
			return nil, err
		}
	}

	opened = true
	return &managerBundle{
		mgr:      mgr,
		exporter: exporter,
		rawStore: rawStore,
		encStore: encStore,
		keyRing:  keyRing,
		stateDir: stateDir,
	}, nil
}

func openIssueManager(ctx context.Context, lc *loadedConfig, rt Runtime, enableTLSALPN bool) (*managerBundle, error) {
	mb, err := openManager(ctx, lc, rt, enableTLSALPN, false)
	if err != nil {
		return nil, err
	}
	if err = applySettings(ctx, mb.mgr, lc); err != nil {
		mb.Close()
		return nil, err
	}
	return mb, nil
}

func applySettings(ctx context.Context, mgr *fastcert.Manager, lc *loadedConfig) error {
	cfg := lc.Cfg
	settings, err := mgr.GetSettings(ctx)
	if err != nil {
		return err
	}
	changed := false
	if lc.supplied("network_stack") {
		if ns, ok := fastcert.NormalizeNetworkStack(cfg.NetworkStack); ok && settings.NetworkStack != ns {
			settings.NetworkStack = ns
			changed = true
		}
	}
	if lc.supplied("dns.propagation_mode") {
		if pm, ok := fastcert.NormalizeDNSPropagationMode(cfg.DNS.PropagationMode); ok && settings.PropagationMode != pm {
			settings.PropagationMode = pm
			changed = true
		}
	}
	// loadCLIConfig checked exact, representable whole seconds. Zero explicitly
	// requests the built-in default; never convert through floating point.
	for _, f := range []struct {
		path   string
		target *int
		value  time.Duration
	}{
		{"dns.timeout", &settings.PropagationTimeoutSeconds, cfg.DNS.Timeout},
		{"dns.interval", &settings.PollingIntervalSeconds, cfg.DNS.Interval},
		{"dns.delay", &settings.PropagationDelaySeconds, cfg.DNS.Delay},
	} {
		if sec := int(f.value / time.Second); lc.supplied(f.path) && *f.target != sec {
			*f.target = sec
			changed = true
		}
	}
	if lc.supplied("dns.resolvers") || len(cfg.DNS.Resolvers) > 0 {
		settings.RecursiveNameservers = append([]string(nil), cfg.DNS.Resolvers...)
		changed = true
	}
	if changed {
		_, err = mgr.UpdateSettingsConditional(ctx, settings, nil, settings.ConfigVersion)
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

func loadOptionalKeyRing(cfg CLIConfig, getenv func(string) (string, bool)) (*cryptox.StaticKeyRing, error) {
	var raw string
	if path := strings.TrimSpace(cfg.SealerKeyFile); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read --sealer-key-file %q: %w", path, err)
		}
		raw = strings.TrimSpace(string(data))
		clear(data)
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
		return nil, fmt.Errorf("invalid state store sealer key: %w", err)
	}
	defer clear(key)
	var key32 [32]byte
	copy(key32[:], key)
	defer clear(key32[:])
	return cryptox.NewStaticKeyRing("v1", map[string][32]byte{"v1": key32})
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
			msg := presentation.Diagnostic(ev.Message)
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
