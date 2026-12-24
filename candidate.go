package fastcert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
)

func candidateCoversTargets(info CertInfo, domains []string, ips []netip.Addr) bool {
	if !info.Present || !info.Valid {
		return false
	}
	haveDomains, haveIPs, err := NormalizeTargets(info.DNSNames, info.IPs)
	return err == nil && slices.Equal(haveDomains, domains) && slices.Equal(haveIPs, ips) &&
		len(info.DNSNames) == len(domains) && len(info.IPs) == len(ips)
}

func certificateIdentity(rec CertificateRecord) string {
	// Only public certificate/signing-policy identity; no credentials.
	// Normalization represents absent SAN families with empty slices; a JSON
	// record round trip with omitempty returns nil. Hash both as the same [];
	// otherwise DNS-only and IP-only records would renew every scheduler tick.
	if rec.Domains == nil {
		rec.Domains = []string{}
	}
	if rec.IPs == nil {
		rec.IPs = []string{}
	}
	v := struct {
		Domains, IPs                []string
		CA, Directory, Key, Profile string
	}{rec.Domains, rec.IPs, rec.CA, rec.CustomDirectoryURL, rec.KeyType, rec.Profile}
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (run *flight) specID() string {
	// Preserve valid retries across unrelated settings updates (e.g. history
	// retention, repeated CLI defaults). Account identity, not secret bytes,
	// participates in the candidate binding. Certificate-local secret changes
	// rotate IssuanceVersion without exposing a secret-derived hash.
	email := strings.TrimSpace(run.cert.Email)
	if email == "" {
		email = strings.TrimSpace(run.settings.DefaultEmail)
	}
	eab := run.cert.EAB
	if eab.KID == "" && eab.HMACKey == "" {
		eab = run.settings.DefaultEAB
	}
	fields := []string{run.cert.IssuanceVersion, strings.ToLower(email), strings.TrimSpace(eab.KID), string(run.manager.effectiveStack(run.settings)), certificateIdentity(run.cert)}
	raw, _ := json.Marshal(fields)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (run *flight) validateCandidate(b *CertificateBundle, now time.Time) error {
	if b == nil || b.Generation != run.op.Generation {
		return ErrCandidateNeedsReview
	}
	pair, err := tlsstore.ParseKeyPairStrict(b.FullchainPEM, b.KeyPEM)
	if err != nil {
		return ErrCandidateNeedsReview
	}
	if _, _, err := tlsstore.PresentedValidity(&pair, now); err != nil {
		return ErrCandidateNeedsReview
	}
	info, err := InspectPEMBytes(b.FullchainPEM, now)
	if err != nil || !candidateCoversTargets(info, run.domains, run.ips) ||
		!strings.EqualFold(info.SHA256Fingerprint, b.Info.SHA256Fingerprint) {
		return ErrCandidateNeedsReview
	}
	if run.cert.CA == CASelfSigned && !info.IsSelfSigned || run.cert.CA != CASelfSigned && info.IsSelfSigned {
		return ErrCandidateNeedsReview
	}
	switch run.cert.KeyType {
	case "", KeyTypeEC256:
		if info.KeyType != "ECDSA P-256" {
			return ErrCandidateNeedsReview
		}
	case KeyTypeEC384:
		if info.KeyType != "ECDSA P-384" {
			return ErrCandidateNeedsReview
		}
	case KeyTypeRSA2048:
		if info.KeyType != "RSA 2048" {
			return ErrCandidateNeedsReview
		}
	default:
		return ErrCandidateNeedsReview
	}
	b.Info = info
	b.LeafPEM, b.ChainPEM = SplitPEMChain(b.FullchainPEM)
	return nil
}
