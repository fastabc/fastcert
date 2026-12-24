package fastcert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/netx/ssrf"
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

// WithStore sets the persistence Store (defaults to MemoryStore).
func WithStore(s Store) Option { return func(m *Manager) { m.store = s } }

// WithIssuer sets the ACME protocol Issuer.
func WithIssuer(i Issuer) Option { return func(m *Manager) { m.issuer = i } }

// WithDNSPropagator sets the DNS-01 TXT propagation waiter.
func WithDNSPropagator(p DNSPropagator) Option { return func(m *Manager) { m.dnsProp = p } }

// WithLeaser sets the optional distributed leadership coordinator.
func WithLeaser(l Leaser) Option { return func(m *Manager) { m.leaser = l } }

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
	store             Store
	issuer            Issuer
	dnsProp           DNSPropagator
	leaser            Leaser
	domainProof       DomainProof
	deployHook        DeployHookFunc
	auditHook         AuditHook
	challengeHook     ChallengeHook
	periodicRegistrar PeriodicRegistrar
	ssrfPolicy        ssrf.Policy
	trustedRoots      *x509.CertPool
	allowLoopback     bool
	allowPlainHTTP    bool
	hostStack         NetworkStack
	nowFn             func() time.Time
	syncInterval      time.Duration
	renewInterval     time.Duration
	pollInterval      time.Duration
	tlsALPNEnabled    bool
	bootstrapSelf     bool
	logger            *slog.Logger
	sniFallback       func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	sniStore   *tlsstore.Store
	broker     *RunBroker
	tlsLookups chan struct{}

	mu                 sync.RWMutex
	metaDigest         string
	servingWindows     map[string]servingWindow
	nextValidityChange time.Time
	state              managerState
	startDone          chan struct{}
	shutdownDone       chan struct{}
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	maintenanceMu      sync.Mutex

	refreshMu   sync.Mutex
	serving     map[string]servingRecord
	dnsRegistry DNSRegistry
}

var _ TLSProvider = (*Manager)(nil)

// New constructs a Manager with sensible defaults.
func New(opts ...Option) (*Manager, error) {
	m := &Manager{
		store:         NewMemoryStore(),
		leaser:        NoopLeaser{},
		nowFn:         func() time.Time { return time.Now().UTC() },
		syncInterval:  defaultSyncInterval,
		renewInterval: defaultRenewInterval,
		pollInterval:  defaultPollInterval,
		logger:        slog.Default(),
		sniStore:      tlsstore.NewStore(),
		broker:        NewRunBroker(),
		tlsLookups:    make(chan struct{}, maxTLSLookups),
		serving:       make(map[string]servingRecord),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if m.store == nil {
		return nil, fmt.Errorf("%w: store cannot be nil", ErrValidation)
	}
	if m.leaser == nil {
		m.leaser = NoopLeaser{}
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
		go m.syncLoop(runCtx)
		go m.renewLoop(runCtx)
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
	if m.shutdownDone == nil {
		m.state = managerClosed
		if m.cancel != nil {
			m.cancel()
			m.cancel = nil
		}
		m.broker.Close()
		m.shutdownDone = make(chan struct{})
		done := m.shutdownDone
		go func() { m.wg.Wait(); m.broker.runs.Wait(); close(done) }()
	}
	done := m.shutdownDone
	m.mu.Unlock()
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) syncLoop(ctx context.Context) {
	defer m.wg.Done()
	t := time.NewTicker(m.syncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.SyncIfChanged(ctx); err != nil && ctx.Err() == nil {
				m.logger.Warn("fastcert: sync failed", "err", FailureDetail(err))
			}
		}
	}
}

func (m *Manager) renewLoop(ctx context.Context) {
	defer m.wg.Done()
	t := time.NewTicker(m.renewInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.runMaintenanceLeader(ctx); err != nil && ctx.Err() == nil {
				m.logger.Warn("fastcert: renewal cycle failed", "err", FailureDetail(err))
			}
		}
	}
}

func (m *Manager) runMaintenanceLeader(ctx context.Context) (retErr error) {
	if !m.maintenanceMu.TryLock() {
		return nil
	}
	defer m.maintenanceMu.Unlock()
	lease, ok, err := m.leaser.Acquire(ctx, "fastcert:maintenance", maintenanceLeaseTTL)
	if err != nil || !ok {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(maintenanceLeaseTTL / 3)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				renewCtx, cancel := context.WithTimeout(ctx, maintenanceLeaseTTL/3)
				err := lease.Renew(renewCtx, maintenanceLeaseTTL)
				cancel()
				if err != nil {
					if ctx.Err() == nil {
						stop()
						m.logger.Warn("fastcert: maintenance lease lost", "err", FailureDetail(err))
					}
					return
				}
			}
		}
	}()
	defer func() {
		stop()
		<-done
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := lease.Release(relCtx); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("fastcert: release maintenance lease: %w", err))
		}
	}()
	if err := m.Recover(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := errors.Join(m.pruneHTTP01Tokens(ctx), m.pruneTLSALPNChallenges(ctx), m.pruneRuns(ctx)); err != nil {
		return err
	}
	_, err = m.RenewDue(ctx)
	return err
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

func (m *Manager) effectiveStack(settings Settings) NetworkStack {
	if m.hostStack != "" {
		return m.hostStack
	}
	if iss, ok := m.issuer.(NetworkStackIssuer); ok {
		if stack, locked := iss.NetworkStackPolicy(); locked {
			return stack
		}
	}
	if settings.NetworkStack != "" {
		return settings.NetworkStack
	}
	return NetworkStackAuto
}

func getJSON(ctx context.Context, s Store, collection, id string, dst any) error {
	rec, err := s.Get(ctx, collection, id)
	if err != nil {
		return err
	}
	return unmarshalJSON(rec.Data, dst)
}

func putJSON(ctx context.Context, s Store, collection, id string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Put(ctx, collection, id, raw)
}

func unmarshalJSON(raw []byte, dst any) error {
	if len(raw) == 0 {
		return errors.New("fastcert: empty record payload")
	}
	return json.Unmarshal(raw, dst)
}
