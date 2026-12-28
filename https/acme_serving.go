//go:build fastcert_acme

package https

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/encrypted"
	"github.com/fastabc/fastkit/tlsstore"
)

type verifiedBundle struct {
	pair        *tls.Certificate
	start, end  time.Time
	generation  uint64
	fingerprint string
}

func (b *verifiedBundle) valid(now time.Time) bool {
	return b != nil && !now.Before(b.start) && now.Before(b.end)
}

// IDs are deterministic and independent of whitelist ordering, or of the
// HTTPS port at which another origin for the same DNS name is exposed.
func acmeCertID(host string) string {
	sum := sha256.Sum256([]byte(host))
	return "https-" + hex.EncodeToString(sum[:])
}

type acmeSlot struct {
	host, id string
	current  atomic.Pointer[verifiedBundle]
}
type acmeSource struct {
	m                 *fastcert.Manager
	challenge, issuer string
	roots             *x509.CertPool
	// Membership is fixed once started. Only each slot's verified bundle
	// can change. byID contains the deterministic certificate IDs.
	hosts      []string
	slots      map[string]*acmeSlot
	byID       map[string]*acmeSlot
	cancel     context.CancelFunc
	httpServer *http.Server
	wg         sync.WaitGroup
	closeOnce  sync.Once
	rawStore   io.Closer
	encStore   *encrypted.Store
	keyRing    *cryptox.StaticKeyRing
	store      objstore.Store
}

func (a *acmeSource) slot(host string) *acmeSlot { return a.slots[strings.ToLower(host)] }

func (a *acmeSource) ReadyFor(host string) bool {
	slot := a.slot(host)
	return slot != nil && slot.current.Load().valid(time.Now())
}
func (a *acmeSource) Ready() bool {
	if len(a.hosts) == 0 {
		return false
	}
	now := time.Now()
	for _, host := range a.hosts {
		if !a.slots[host].current.Load().valid(now) {
			return false
		}
	}
	return true
}
func (a *acmeSource) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		return nil, errors.New("https: unknown TLS server name")
	}
	slot := a.slot(hello.ServerName)
	if slot == nil {
		return nil, errors.New("https: unknown TLS server name")
	}
	b := slot.current.Load()
	if !b.valid(time.Now()) {
		return nil, errors.New("https: no valid adopted certificate for server name")
	}
	return b.pair, nil
}
func (a *acmeSource) configureTLS(base *tls.Config) *tls.Config {
	if a.challenge != fastcert.ChallengeTLSALPN01 {
		return base
	}
	cfg := tlsstore.InstallACMEHandshake(base, a.m.ACMEChallenge)
	inner := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h == nil {
			return nil, errors.New("https: invalid TLS client hello")
		}
		if slices.Contains(h.SupportedProtos, acmeALPN) && a.slot(h.ServerName) == nil {
			return nil, errors.New("https: invalid ACME challenge handshake")
		}
		return inner(h)
	}
	return cfg
}
func (a *acmeSource) checkBundle(host string, b fastcert.CertificateBundle) (*verifiedBundle, error) {
	pair, e := tlsstore.ParseKeyPairStrict(b.FullchainPEM, b.KeyPEM)
	if e != nil {
		return nil, errors.New("https: invalid certificate key pair")
	}
	start, end, e := tlsstore.VerifyServerCertificate(&pair, host, a.roots, time.Now())
	if e != nil {
		return nil, errors.New("https: certificate does not verify for configured server name")
	}
	info, e := fastcert.InspectPEMBytes(b.FullchainPEM, time.Now())
	if e != nil || !strings.EqualFold(info.SHA256Fingerprint, b.Info.SHA256Fingerprint) {
		return nil, errors.New("https: certificate fingerprint mismatch")
	}
	// A managed certificate belongs to one explicit DNS name. A chain valid
	// for multiple SANs or a wildcard cannot substitute another slot, and
	// the FastCert SNI snapshot cannot mask an independent slot's renewal.
	if !slices.Equal(info.DNSNames, []string{host}) || len(info.IPs) != 0 {
		return nil, errors.New("https: ACME certificate SAN set differs from its managed DNS name")
	}
	return &verifiedBundle{&pair, start, end, b.Generation, b.Info.SHA256Fingerprint}, nil
}
func (a *acmeSource) deploy(ctx context.Context, r fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
	if err := ctx.Err(); err != nil {
		return fastcert.DeployReceipt{}, err
	}
	if r.OperationID == "" || r.Generation == 0 || r.Generation != r.Bundle.Generation {
		return fastcert.DeployReceipt{}, errors.New("https: ACME deployment does not identify its candidate generation")
	}
	slot := a.byID[r.CertID]
	if slot == nil {
		return fastcert.DeployReceipt{}, errors.New("https: unrelated certificate")
	}
	if _, e := a.checkBundle(slot.host, r.Bundle); e != nil {
		return fastcert.DeployReceipt{}, e
	}
	// Publish only after the durable adoption, never on receipt.
	return fastcert.DeployReceipt{Generation: r.Generation, OperationID: r.OperationID, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
}
func (a *acmeSource) matchesIssuer(rec fastcert.CertificateRecord) bool {
	return (rec.CA == fastcert.CALetsEncrypt && a.issuer == fastcert.LetsEncryptProductionURL) || (rec.CA == fastcert.CACustom && rec.CustomDirectoryURL == a.issuer)
}
func (a *acmeSource) adopt(ctx context.Context, slot *acmeSlot) error {
	rec, e := a.m.GetCertificateRecord(ctx, slot.id)
	if e != nil || rec.CurrentGeneration == 0 || !rec.Enabled || !slices.Equal(rec.Domains, []string{slot.host}) || len(rec.IPs) != 0 || !a.matchesIssuer(rec) {
		return errors.New("https: ACME certificate has not been adopted")
	}
	if old := slot.current.Load(); old != nil {
		// FastCert issues and rolls back into monotonically increasing
		// generations. A stale or conflicting read must not replace the
		// last verified serving generation.
		if rec.CurrentGeneration < old.generation ||
			rec.CurrentGeneration == old.generation && !strings.EqualFold(old.fingerprint, rec.CurrentInfo.SHA256Fingerprint) {
			return errors.New("https: ACME adopted generation regressed or changed identity")
		}
		if rec.CurrentGeneration == old.generation && old.valid(time.Now()) {
			return nil
		}
	}
	b, e := a.m.GetBundle(ctx, slot.id, true)
	defer clear(b.KeyPEM)
	if e != nil || b.Generation != rec.CurrentGeneration || !strings.EqualFold(b.Info.SHA256Fingerprint, rec.CurrentInfo.SHA256Fingerprint) {
		return errors.New("https: ACME bundle and adopted generation do not match")
	}
	verified, e := a.checkBundle(slot.host, b)
	if e != nil {
		return e
	}
	slot.current.Store(verified)
	return nil
}
