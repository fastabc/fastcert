package fastcert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/lifecycle"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
	"github.com/fastabc/fastkit/tlsstore"
)

const (
	defaultSyncInterval  = 15 * time.Second
	defaultRenewInterval = time.Hour
	maintenanceLeaseTTL  = 2 * time.Minute
	defaultPollInterval  = 500 * time.Millisecond
	maxTLSLookups        = 16
	operationTTL         = 15 * time.Minute
)

// Option configures a Manager.
type Option func(*Manager)

// WithStore sets the persistence objstore.Store (defaults to objstore/memory.New()).
func WithStore(s objstore.Store) Option { return func(m *Manager) { m.store = s } }

// WithStoreScope namespaces all fastcert records under an objstore.Key.Scope
// (defaults to objstore.DefaultScope).
func WithStoreScope(scope string) Option { return func(m *Manager) { m.storeScope = scope } }

// WithMaxBundleVersions sets how many adopted certificate bundle versions are
// archived per certificate in CollBundleVersions (default DefaultMaxBundleVersions = 20).
// Pass 0 to disable bundle version archiving. Negative values fail validation in New.
func WithMaxBundleVersions(n int) Option {
	return func(m *Manager) {
		m.maxBundleVersions = n
		m.maxBundleVersionsSet = true
	}
}

// WithIssuer sets the ACME protocol Issuer.
func WithIssuer(i Issuer) Option { return func(m *Manager) { m.issuer = i } }

// WithDNSPropagator sets the DNS-01 TXT propagation waiter.
func WithDNSPropagator(p DNSPropagator) Option { return func(m *Manager) { m.dnsProp = p } }

// WithLeaseStore sets the optional distributed leadership coordinator.
// When omitted, Manager automatically discovers an underlying objstore.LeaseStore
// via objstore.LeaseStoreOf(store). Pass nil to disable distributed leasing.
func WithLeaseStore(ls objstore.LeaseStore) Option {
	return func(m *Manager) {
		m.leaseStore = ls
		m.leaseStoreSet = true
	}
}

// WithDomainProof enables host-level identifier ownership verification.
func WithDomainProof(dp DomainProof) Option { return func(m *Manager) { m.domainProof = dp } }

// WithDeployHook sets the host deployment callback verified via DeployReceipt.
func WithDeployHook(fn DeployHookFunc) Option { return func(m *Manager) { m.deployHook = fn } }

// WithAuditHook records security events; returning an error fails closed on sensitive actions.
func WithAuditHook(fn AuditHook) Option { return func(m *Manager) { m.auditHook = fn } }

// WithChallengeHook registers pre/post challenge hooks for HTTP-01 and TLS-ALPN-01.
func WithChallengeHook(h ChallengeHook) Option { return func(m *Manager) { m.challengeHook = h } }

// WithPeriodicRegistrar bridges periodic work to an external queue/scheduler.
func WithPeriodicRegistrar(r PeriodicRegistrar) Option {
	return func(m *Manager) { m.periodicRegistrar = r }
}

// WithSSRFPolicy overrides the default zero-trust outbound SSRF policy.
func WithSSRFPolicy(p ssrf.Policy) Option { return func(m *Manager) { m.ssrfPolicy = p } }

// WithTrustedRoots sets custom CA root certificates for ACME directory HTTPS connections.
func WithTrustedRoots(pool *x509.CertPool) Option { return func(m *Manager) { m.trustedRoots = pool } }

// WithAllowLoopbackCA permits loopback ACME directory endpoints (primarily for local tests).
func WithAllowLoopbackCA(allow bool) Option { return func(m *Manager) { m.allowLoopback = allow } }

// WithAllowPlainHTTPCA permits plain HTTP ACME endpoints (primarily for local tests).
func WithAllowPlainHTTPCA(allow bool) Option { return func(m *Manager) { m.allowPlainHTTP = allow } }

// WithNetworkStack sets the host outbound IPv4/IPv6 network stack preference.
func WithNetworkStack(stack NetworkStack) Option {
	return func(m *Manager) {
		if norm, ok := NormalizeNetworkStack(string(stack)); ok {
			m.hostStack = norm
		}
	}
}

// WithClock overrides the Manager wall clock (primarily for tests).
func WithClock(fn func() time.Time) Option {
	return func(m *Manager) {
		if fn != nil {
			m.nowFn = fn
		}
	}
}

// WithSyncInterval sets the store watermark sync interval.
func WithSyncInterval(d time.Duration) Option {
	return func(m *Manager) {
		if d > 0 {
			m.syncInterval = d
		}
	}
}

// WithWatchSync enables sub-second SNI snapshot synchronization driven by
// fastkit/objstore.Follow alongside nextValidityChange wakeups and periodic
// SyncIfChanged fallback.
func WithWatchSync(enabled bool) Option {
	return func(m *Manager) { m.watchSync = enabled }
}

// WithRenewInterval sets the background renewal check interval.
func WithRenewInterval(d time.Duration) Option {
	return func(m *Manager) {
		if d > 0 {
			m.renewInterval = d
		}
	}
}

// WithPollInterval sets the ACME order/authorization polling interval.
func WithPollInterval(d time.Duration) Option {
	return func(m *Manager) {
		if d > 0 {
			m.pollInterval = d
		}
	}
}

// WithTLSALPNEnabled enables TLS-ALPN-01 challenge handling via ACMEChallenge.
func WithTLSALPNEnabled(enabled bool) Option {
	return func(m *Manager) { m.tlsALPNEnabled = enabled }
}

// WithBootstrapSelfSigned generates a short-lived self-signed certificate on Start
// when enabled and the store contains no certificates yet.
func WithBootstrapSelfSigned(enabled bool) Option {
	return func(m *Manager) { m.bootstrapSelf = enabled }
}

// WithLogger sets a structured logger.
func WithLogger(l *slog.Logger) Option {
	return func(m *Manager) {
		if l != nil {
			m.logger = l
		}
	}
}

// WithSNIFallback attaches a fallback certificate callback (such as an ondemand.Controller)
// invoked when no adopted certificate matches the handshake SNI.
func WithSNIFallback(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) Option {
	return func(m *Manager) { m.sniFallback = fn }
}

// Manager orchestrates certificate lifecycle state, ACME orders, challenges,
// background renewals, and lock-free runtime SNI serving.
type Manager struct {
	store                objstore.Store
	storeScope           string
	maxBundleVersions    int
	maxBundleVersionsSet bool
	issuer               Issuer
	dnsProp              DNSPropagator
	leaseStore           objstore.LeaseStore
	leaseStoreSet        bool
	leaseStoreNative     bool
	nodeID               string
	domainProof          DomainProof
	deployHook           DeployHookFunc
	auditHook            AuditHook
	challengeHook        ChallengeHook
	periodicRegistrar    PeriodicRegistrar
	ssrfPolicy           ssrf.Policy
	trustedRoots         *x509.CertPool
	allowLoopback        bool
	allowPlainHTTP       bool
	hostStack            NetworkStack
	nowFn                func() time.Time
	syncInterval         time.Duration
	watchSync            bool
	renewInterval        time.Duration
	pollInterval         time.Duration
	tlsALPNEnabled       bool
	bootstrapSelf        bool
	logger               *slog.Logger
	sniFallback          func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	sniStore   *tlsstore.Store
	broker     *RunBroker
	tlsLookups chan struct{}

	mu                 sync.RWMutex
	metaDigest         string
	servingWindows     map[string]servingWindow
	nextValidityChange time.Time
	state              managerState
	startDone          chan struct{}
	shutdown           lifecycle.Shutdown
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	maintenanceMu      sync.Mutex

	refreshMu        sync.Mutex // serializes serving state, not TLS handshakes
	servingRevision  int64
	removalEpoch     uint64
	requireFreshView bool // local removal occurred without a known store revision
	serving          map[string]servingRecord
	dnsRegistry      DNSRegistry
}

var _ TLSProvider = (*Manager)(nil)

// New constructs a Manager with sensible defaults.
func New(opts ...Option) (*Manager, error) {
	nodeID, err := cryptox.RandomID("node_")
	if err != nil {
		return nil, err
	}
	m := &Manager{
		store:             memory.New(),
		storeScope:        objstore.DefaultScope,
		maxBundleVersions: DefaultMaxBundleVersions,
		nodeID:            nodeID,
		nowFn:             func() time.Time { return time.Now().UTC() },
		syncInterval:      defaultSyncInterval,
		renewInterval:     defaultRenewInterval,
		pollInterval:      defaultPollInterval,
		logger:            slog.Default(),
		sniStore:          tlsstore.NewStore(),
		broker:            NewRunBroker(),
		tlsLookups:        make(chan struct{}, maxTLSLookups),
		serving:           make(map[string]servingRecord),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if m.store == nil {
		return nil, fmt.Errorf("%w: store cannot be nil", ErrValidation)
	}
	if m.storeScope == "" {
		m.storeScope = objstore.DefaultScope
	}
	if err := (objstore.Key{Scope: m.storeScope, Kind: CollCerts, Name: "check"}).Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid store scope", ErrValidation)
	}
	if m.maxBundleVersions < 0 {
		return nil, fmt.Errorf("%w: max bundle versions must be non-negative", ErrValidation)
	}
	if !m.leaseStoreSet {
		if ls, ok := objstore.LeaseStoreOf(m.store); ok {
			m.leaseStore = ls
			m.leaseStoreNative = true
		}
	} else if m.leaseStore != nil {
		if storeLS, ok := objstore.LeaseStoreOf(m.store); ok && sameLeaseStore(m.leaseStore, storeLS) {
			m.leaseStoreNative = true
		}
	}
	if m.sniFallback != nil {
		m.sniStore.SetFallback(m.sniFallback)
	}
	return m, nil
}

func (m *Manager) now() time.Time {
	return m.nowFn().UTC()
}

// Broker returns the in-process RunBroker for subscribing to live SSE events.
func (m *Manager) Broker() *RunBroker {
	return m.broker
}

// SetSNIFallback updates the fallback callback on the internal lock-free SNI store.
func (m *Manager) SetSNIFallback(fn func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	m.sniStore.SetFallback(fn)
}

// LookupCertificate resolves only explicit exact/wildcard/IP SAN matches without
// falling back to defaultSlot or SNIFallback (suitable for ondemand.Config.LookupExisting).
func (m *Manager) LookupCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.sniStore.LookupCertificate(hello)
}

// GetCertificate resolves an adopted certificate without locking on the hot path.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.sniStore.GetCertificate(hello)
}

type managerState uint8

const (
	managerIdle managerState = iota
	managerStarting
	managerRunning
	managerClosed
)

// Start loads adopted certificates, runs optional bootstrap and crash recovery,
// and starts background loops or registers both external jobs. A failed start
// leaves any partially registered callbacks inert. A closed Manager is terminal.
func (m *Manager) Start(ctx context.Context) error {
	var runCtx context.Context
	var cancel context.CancelFunc
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		switch m.state {
		case managerClosed:
			m.mu.Unlock()
			return ErrManagerClosed
		case managerRunning:
			m.mu.Unlock()
			return nil
		case managerStarting:
			done := m.startDone
			m.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		default:
			m.state = managerStarting
			m.startDone = make(chan struct{})
			runCtx, cancel = context.WithCancel(context.WithoutCancel(ctx))
			m.cancel = cancel
			m.wg.Add(1)
			m.mu.Unlock()
		}
		break
	}
	defer m.wg.Done()
	initCtx, cancelInit := context.WithCancel(ctx)
	stop := context.AfterFunc(runCtx, cancelInit)
	defer func() { stop(); cancelInit() }()
	err := m.initialize(initCtx, runCtx)
	m.mu.Lock()
	defer m.mu.Unlock()
	defer close(m.startDone)
	if m.state == managerClosed {
		cancel()
		return ErrManagerClosed
	}
	if err == nil {
		err = initCtx.Err()
	}
	if err != nil {
		cancel()
		m.cancel = nil
		m.state = managerIdle
		return err
	}
	m.state = managerRunning
	if m.periodicRegistrar == nil {
		m.wg.Add(2)
		if m.watchSync {
			go m.watchSyncLoop(runCtx)
		} else {
			go m.syncLoop(runCtx)
		}
		go m.renewLoop(runCtx)
	} else if m.watchSync {
		m.wg.Add(1)
		go m.watchSyncLoop(runCtx)
	}
	return nil
}

func (m *Manager) initialize(ctx, runCtx context.Context) error {
	if m.bootstrapSelf {
		if err := m.ensureBootstrapSelfSigned(ctx); err != nil {
			return err
		}
	}
	if err := m.Refresh(ctx); err != nil {
		return err
	}
	if err := m.Recover(ctx); err != nil {
		return fmt.Errorf("fastcert: initial recovery: %w", err)
	}
	if m.periodicRegistrar == nil {
		return nil
	}
	for _, spec := range []PeriodicSpec{
		{Name: "fastcert.sync", Interval: m.syncInterval, Run: m.SyncIfChanged},
		{Name: "fastcert.renew", Interval: m.renewInterval, Run: m.runMaintenanceLeader},
	} {
		spec.Run = m.bindMaintenance(runCtx, spec.Run)
		if err := m.periodicRegistrar.RegisterPeriodic(spec); err != nil {
			return fmt.Errorf("fastcert: register %s: %w", spec.Name, err)
		}
	}
	return nil
}

// Bind callbacks to this successful start attempt. A registrar without
// unregister support may retain callbacks, but failed/closed attempts do no work.
func (m *Manager) bindMaintenance(runCtx context.Context, fn func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		m.mu.Lock()
		if m.state != managerRunning || runCtx.Err() != nil {
			m.mu.Unlock()
			return nil
		}
		m.wg.Add(1)
		m.mu.Unlock()
		defer m.wg.Done()
		ctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(runCtx, cancel)
		defer func() { stop(); cancel() }()
		if runCtx.Err() != nil || ctx.Err() != nil {
			return ctx.Err()
		}
		return fn(ctx)
	}
}

// Shutdown permanently closes the Manager, cancels active runs/callbacks and
// awaits the same cleanup on repeated calls. Create a new Manager to restart.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if m.state != managerClosed {
		m.state = managerClosed
		if m.cancel != nil {
			m.cancel()
			m.cancel = nil
		}
		m.broker.Close()
	}
	m.mu.Unlock()
	return m.shutdown.Wait(ctx, func(progress func(string)) error {
		progress("waiting for background loops")
		m.wg.Wait()
		progress("waiting for active runs")
		m.broker.runs.Wait()
		return nil
	})
}

// EmitAudit invokes the configured AuditHook (if any) with a normalized timestamp.
// Returning an error fails closed on sensitive actions.
func (m *Manager) EmitAudit(ctx context.Context, ev AuditEvent) error {
	return m.emitAudit(ctx, ev)
}

func (m *Manager) emitAudit(ctx context.Context, ev AuditEvent) error {
	if m.auditHook == nil {
		return nil
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = m.now()
	}
	return m.auditHook(ctx, ev)
}

func sameLeaseStore(a, b objstore.LeaseStore) bool {
	if a == nil || b == nil {
		return false
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	return ta == tb && ta.Comparable() && a == b
}

func (m *Manager) effectiveStack(settings Settings) NetworkStack {
	if m.hostStack != "" {
		return m.hostStack
	}
	if settings.NetworkStack != "" {
		return settings.NetworkStack
	}
	return NetworkStackAuto
}
