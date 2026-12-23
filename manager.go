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

// WithTaskDispatcher bridges periodic work to an external queue/scheduler.
func WithTaskDispatcher(d TaskDispatcher) Option { return func(m *Manager) { m.dispatcher = d } }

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
	store          Store
	issuer         Issuer
	dnsProp        DNSPropagator
	leaser         Leaser
	domainProof    DomainProof
	deployHook     DeployHookFunc
	auditHook      AuditHook
	challengeHook  ChallengeHook
	dispatcher     TaskDispatcher
	ssrfPolicy     ssrf.Policy
	trustedRoots   *x509.CertPool
	allowLoopback  bool
	allowPlainHTTP bool
	hostStack      NetworkStack
	nowFn          func() time.Time
	syncInterval   time.Duration
	renewInterval  time.Duration
	pollInterval   time.Duration
	tlsALPNEnabled bool
	bootstrapSelf  bool
	logger         *slog.Logger
	sniFallback    func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	sniStore   *tlsstore.Store
	broker     *RunBroker
	tlsLookups chan struct{}

	mu         sync.RWMutex
	metaDigest string
	started    bool
	cancel     context.CancelFunc
	wg         sync.WaitGroup

	dnsFactories   map[string]DNSProviderFactory
	dnsDescriptors map[string]DNSProviderDescriptor
}

var _ TLSProvider = (*Manager)(nil)

// New constructs a Manager with sensible defaults.
func New(opts ...Option) (*Manager, error) {
	m := &Manager{
		store:          NewMemoryStore(),
		leaser:         NoopLeaser{},
		nowFn:          func() time.Time { return time.Now().UTC() },
		syncInterval:   defaultSyncInterval,
		renewInterval:  defaultRenewInterval,
		pollInterval:   defaultPollInterval,
		logger:         slog.Default(),
		sniStore:       tlsstore.NewStore(),
		broker:         NewRunBroker(),
		tlsLookups:     make(chan struct{}, maxTLSLookups),
		dnsFactories:   make(map[string]DNSProviderFactory),
		dnsDescriptors: make(map[string]DNSProviderDescriptor),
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

// Start loads adopted certificates, runs optional bootstrap and crash recovery,
// and starts background sync and renewal loops (or registers them with TaskDispatcher).
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = true
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	m.cancel = cancel
	m.mu.Unlock()

	if m.bootstrapSelf {
		if err := m.ensureBootstrapSelfSigned(ctx); err != nil {
			m.stopCancel()
			return err
		}
	}
	if err := m.Refresh(ctx); err != nil {
		m.stopCancel()
		return err
	}
	if err := m.Recover(ctx); err != nil {
		m.logger.Warn("fastcert: initial recovery returned error", "err", FailureDetail(err))
	}

	if m.dispatcher != nil {
		_ = m.dispatcher.RegisterPeriodic(PeriodicSpec{
			Name:     "fastcert.sync",
			Interval: m.syncInterval,
			Run:      m.SyncIfChanged,
		})
		_ = m.dispatcher.RegisterPeriodic(PeriodicSpec{
			Name:     "fastcert.renew",
			Interval: m.renewInterval,
			Run:      m.runMaintenanceLeader,
		})
		return nil
	}

	m.wg.Add(2)
	go m.syncLoop(runCtx)
	go m.renewLoop(runCtx)
	return nil
}

// Shutdown stops background loops and closes the run broker cleanly.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.stopCancel()
	m.broker.Close()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		m.broker.runs.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func (m *Manager) stopCancel() {
	m.mu.Lock()
	cancel := m.cancel
	m.cancel = nil
	m.started = false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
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

func (m *Manager) runMaintenanceLeader(ctx context.Context) error {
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
		_ = lease.Release(relCtx)
	}()
	if err := m.Recover(ctx); err != nil {
		m.logger.Warn("fastcert: recover error", "err", FailureDetail(err))
	}
	_ = m.pruneHTTP01Tokens(ctx)
	_ = m.pruneTLSALPNChallenges(ctx)
	_ = m.pruneRuns(ctx)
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
