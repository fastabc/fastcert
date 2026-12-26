package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastcert/publisher"
	"github.com/fastabc/fastkit/domainmatch"
	"github.com/fastabc/fastkit/fsx"
)

const (
	LayoutLego      = "lego"
	LayoutFlat      = "flat"
	LayoutVersioned = "versioned"
)

// PublishedFiles records the concrete on-disk paths created by a certificate export.
type PublishedFiles struct {
	Layout     string `json:"layout"`
	Dir        string `json:"dir"`
	CertPath   string `json:"cert_path"`
	KeyPath    string `json:"key_path"`
	IssuerPath string `json:"issuer_path,omitempty"`
	LeafPath   string `json:"leaf_path,omitempty"`
	MetaPath   string `json:"meta_path,omitempty"`
}

// legoCertMeta mirrors lego's <domain>.json metadata file with fastcert details.
type legoCertMeta struct {
	Domain            string    `json:"domain"`
	CertID            string    `json:"cert_id"`
	CertURL           string    `json:"certUrl,omitempty"`
	Generation        uint64    `json:"generation"`
	SANs              []string  `json:"sans,omitempty"`
	IPs               []string  `json:"ips,omitempty"`
	KeyType           string    `json:"key_type,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotBefore         time.Time `json:"not_before,omitempty"`
	NotAfter          time.Time `json:"not_after,omitempty"`
	SHA256Fingerprint string    `json:"sha256_fingerprint,omitempty"`
}

// certExporter implements fastcert.DeployHookFunc for lego, flat, and versioned layouts
// while recording the latest published file paths per certificate ID.
type certExporter struct {
	layout string
	outDir string

	mu   sync.Mutex
	last map[string]PublishedFiles
}

func newCertExporter(layout, outDir string) (*certExporter, error) {
	l := strings.ToLower(strings.TrimSpace(layout))
	if l == "" {
		l = LayoutLego
	}
	switch l {
	case LayoutLego, LayoutFlat, LayoutVersioned:
	default:
		return nil, fmt.Errorf("unsupported --layout %q (supported: lego, flat, versioned)", layout)
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return nil, fmt.Errorf("resolve output directory %q: %w", outDir, err)
	}
	return &certExporter{
		layout: l,
		outDir: absOut,
		last:   make(map[string]PublishedFiles),
	}, nil
}

func (e *certExporter) LastFiles(certID string) (PublishedFiles, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f, ok := e.last[certID]
	return f, ok
}

func (e *certExporter) DeployHook(ctx context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
	primary := primaryTargetFromBundle(req.Bundle, req.CertID)
	files, err := e.Export(ctx, req.CertID, primary, req.Bundle)
	if err != nil {
		return fastcert.DeployReceipt{}, err
	}
	e.mu.Lock()
	e.last[req.CertID] = files
	e.mu.Unlock()
	return fastcert.DeployReceipt{
		OperationID:       req.OperationID,
		Generation:        req.Generation,
		SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint,
	}, nil
}

func (e *certExporter) Export(ctx context.Context, certID, primary string, b fastcert.CertificateBundle) (PublishedFiles, error) {
	if len(b.FullchainPEM) == 0 || len(b.KeyPEM) == 0 {
		return PublishedFiles{}, errors.New("certificate bundle is missing fullchain or private key")
	}
	if _, err := tls.X509KeyPair(b.FullchainPEM, b.KeyPEM); err != nil {
		return PublishedFiles{}, fmt.Errorf("validate certificate keypair: %w", err)
	}
	if len(b.LeafPEM) == 0 {
		b.LeafPEM, b.ChainPEM = fastcert.SplitPEMChain(b.FullchainPEM)
	}
	if primary == "" {
		primary = primaryTargetFromBundle(b, certID)
	}

	switch e.layout {
	case LayoutLego:
		return e.exportLego(ctx, certID, primary, b)
	case LayoutFlat:
		return e.exportFlat(ctx, primary, b)
	case LayoutVersioned:
		return e.exportVersioned(ctx, certID, b)
	default:
		return PublishedFiles{}, fmt.Errorf("unsupported layout %q", e.layout)
	}
}

func (e *certExporter) exportLego(ctx context.Context, certID, primary string, b fastcert.CertificateBundle) (PublishedFiles, error) {
	if err := ctx.Err(); err != nil {
		return PublishedFiles{}, err
	}
	certDir := filepath.Join(e.outDir, "certificates")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return PublishedFiles{}, fmt.Errorf("create certificates dir: %w", err)
	}
	base := sanitizeLegoBaseName(primary)
	if base == "" {
		base = sanitizeLegoBaseName(certID)
	}
	if base == "" {
		return PublishedFiles{}, fmt.Errorf("cannot derive filename for %q", primary)
	}

	lock, err := fsx.AcquireLockContext(ctx, filepath.Join(certDir, ".export-"+base+".lock"), 10*time.Millisecond)
	if err != nil {
		return PublishedFiles{}, fmt.Errorf("lock certificates dir: %w", err)
	}
	defer func() { _ = lock.Release() }()
	if err := ctx.Err(); err != nil {
		return PublishedFiles{}, err
	}

	certPath := filepath.Join(certDir, base+".crt")
	keyPath := filepath.Join(certDir, base+".key")
	issuerPath := filepath.Join(certDir, base+".issuer.crt")
	metaPath := filepath.Join(certDir, base+".json")

	meta := legoCertMeta{
		Domain:            primary,
		CertID:            certID,
		CertURL:           presentation.DisplayURL(b.CertURL),
		Generation:        b.Generation,
		SANs:              b.Info.SANs,
		IPs:               b.Info.IPs,
		KeyType:           b.Info.KeyType,
		Issuer:            b.Info.IssuerDisplayName,
		NotBefore:         b.Info.NotBefore,
		NotAfter:          b.Info.NotAfter,
		SHA256Fingerprint: b.Info.SHA256Fingerprint,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return PublishedFiles{}, err
	}
	metaBytes = append(metaBytes, '\n')

	type outFile struct {
		path  string
		data  []byte
		perm  os.FileMode
		isKey bool
	}
	files := []outFile{
		{path: certPath, data: b.FullchainPEM, perm: 0o644},
		{path: keyPath, data: b.KeyPEM, perm: 0o600, isKey: true},
		{path: metaPath, data: metaBytes, perm: 0o644},
	}
	if len(b.ChainPEM) > 0 {
		files = append(files, outFile{path: issuerPath, data: b.ChainPEM, perm: 0o644})
	} else {
		issuerPath = ""
	}

	// Stage backups of existing files and all new files before atomic renames
	// so partial failure rolls back cleanly without mixing cert/key generations.
	staged := make([]*fsx.StagedFile, len(files))
	backups := make([]*fsx.StagedFile, len(files))
	defer func() {
		for _, s := range staged {
			if s != nil {
				s.Discard()
			}
		}
		for _, bk := range backups {
			if bk != nil {
				bk.Discard()
			}
		}
	}()
	for i, f := range files {
		if prev, rerr := os.ReadFile(f.path); rerr == nil {
			bPerm := f.perm
			if f.isKey {
				bPerm = 0o600
			}
			bk, berr := fsx.StageFileAtomic(f.path, prev, fsx.WriteOptions{Perm: bPerm, SyncFile: true})
			clear(prev)
			if berr != nil {
				return PublishedFiles{}, fmt.Errorf("backup %s: %w", filepath.Base(f.path), berr)
			}
			backups[i] = bk
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return PublishedFiles{}, fmt.Errorf("read existing %s: %w", filepath.Base(f.path), rerr)
		}
		s, err := fsx.StageFileAtomic(f.path, f.data, fsx.WriteOptions{
			Perm:     f.perm,
			SyncFile: true,
			SyncDir:  true,
		})
		if err != nil {
			return PublishedFiles{}, fmt.Errorf("stage %s: %w", filepath.Base(f.path), err)
		}
		staged[i] = s
	}
	for i, f := range files {
		if err := os.Rename(staged[i].TempPath(), f.path); err != nil {
			var rbErr error
			for j := i - 1; j >= 0; j-- {
				if backups[j] != nil {
					rbErr = errors.Join(rbErr, os.Rename(backups[j].TempPath(), files[j].path))
					backups[j] = nil
				} else {
					rbErr = errors.Join(rbErr, os.Remove(files[j].path))
				}
			}
			return PublishedFiles{}, fmt.Errorf("commit %s: %w", filepath.Base(f.path), errors.Join(err, rbErr))
		}
		staged[i] = nil
	}
	if err := fsx.SyncDir(certDir); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return PublishedFiles{}, fmt.Errorf("sync certificates dir: %w", err)
	}

	return PublishedFiles{
		Layout:     LayoutLego,
		Dir:        certDir,
		CertPath:   certPath,
		KeyPath:    keyPath,
		IssuerPath: issuerPath,
		MetaPath:   metaPath,
	}, nil
}

func (e *certExporter) exportFlat(ctx context.Context, primary string, b fastcert.CertificateBundle) (PublishedFiles, error) {
	pub, err := publisher.NewFlatPublisher(e.outDir, nil)
	if err != nil {
		return PublishedFiles{}, err
	}
	if _, err := pub.ExportCertificate(ctx, primary, b.FullchainPEM, b.KeyPEM); err != nil {
		return PublishedFiles{}, err
	}
	dirName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(primary)), ".")
	dirName = strings.ReplaceAll(dirName, "*", "_wildcard_")
	dir := filepath.Join(e.outDir, dirName)
	return PublishedFiles{
		Layout:   LayoutFlat,
		Dir:      dir,
		CertPath: filepath.Join(dir, "fullchain.pem"),
		KeyPath:  filepath.Join(dir, "privkey.pem"),
		MetaPath: filepath.Join(dir, "revision"),
	}, nil
}

func (e *certExporter) exportVersioned(ctx context.Context, certID string, b fastcert.CertificateBundle) (PublishedFiles, error) {
	if err := os.MkdirAll(e.outDir, 0o700); err != nil {
		return PublishedFiles{}, err
	}
	pub, err := publisher.NewVersionedPublisher([]string{e.outDir}, true, nil)
	if err != nil {
		return PublishedFiles{}, err
	}
	if _, err := pub.Publish(ctx, e.outDir, certID, b); err != nil {
		return PublishedFiles{}, err
	}
	currentDir := filepath.Join(e.outDir, certID, "current")
	files := PublishedFiles{
		Layout:   LayoutVersioned,
		Dir:      currentDir,
		CertPath: filepath.Join(currentDir, "fullchain.pem"),
		LeafPath: filepath.Join(currentDir, "cert.pem"),
		KeyPath:  filepath.Join(currentDir, "privkey.pem"),
	}
	if len(b.ChainPEM) > 0 {
		files.IssuerPath = filepath.Join(currentDir, "chain.pem")
	}
	return files, nil
}

// PredictFiles computes expected export paths for an already-adopted certificate record.
func (e *certExporter) PredictFiles(rec fastcert.CertificateRecord) PublishedFiles {
	primary := primaryTargetFromRecord(rec)
	switch e.layout {
	case LayoutFlat:
		dirName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(primary)), ".")
		dirName = strings.ReplaceAll(dirName, "*", "_wildcard_")
		dir := filepath.Join(e.outDir, dirName)
		return PublishedFiles{
			Layout:   LayoutFlat,
			Dir:      dir,
			CertPath: filepath.Join(dir, "fullchain.pem"),
			KeyPath:  filepath.Join(dir, "privkey.pem"),
			MetaPath: filepath.Join(dir, "revision"),
		}
	case LayoutVersioned:
		currentDir := filepath.Join(e.outDir, rec.ID, "current")
		return PublishedFiles{
			Layout:     LayoutVersioned,
			Dir:        currentDir,
			CertPath:   filepath.Join(currentDir, "fullchain.pem"),
			LeafPath:   filepath.Join(currentDir, "cert.pem"),
			KeyPath:    filepath.Join(currentDir, "privkey.pem"),
			IssuerPath: filepath.Join(currentDir, "chain.pem"),
		}
	default:
		certDir := filepath.Join(e.outDir, "certificates")
		base := sanitizeLegoBaseName(primary)
		if base == "" {
			base = sanitizeLegoBaseName(rec.ID)
		}
		return PublishedFiles{
			Layout:     LayoutLego,
			Dir:        certDir,
			CertPath:   filepath.Join(certDir, base+".crt"),
			KeyPath:    filepath.Join(certDir, base+".key"),
			IssuerPath: filepath.Join(certDir, base+".issuer.crt"),
			MetaPath:   filepath.Join(certDir, base+".json"),
		}
	}
}

// splitDomainsAndIPs lets users pass IP literals via -d or --ip without friction.
func splitDomainsAndIPs(rawDomains, rawIPs []string) ([]string, []string) {
	domains := make([]string, 0, len(rawDomains))
	ips := make([]string, 0, len(rawIPs))
	for _, raw := range rawDomains {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		unwrapped := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
		if addr, err := netip.ParseAddr(unwrapped); err == nil && addr.Zone() == "" {
			ips = append(ips, addr.Unmap().String())
			continue
		}
		domains = append(domains, s)
	}
	for _, raw := range rawIPs {
		if s := strings.TrimSpace(raw); s != "" {
			ips = append(ips, s)
		}
	}
	return domains, ips
}

// deriveCertID generates a stable, isSafeID-compliant identifier when --id is omitted.
func deriveCertID(domains, ips []string) string {
	// Prefer first non-wildcard domain so example.com + *.example.com uses "example.com".
	for _, d := range domains {
		norm := domainmatch.NormalizeDomain(d)
		if norm != "" && !strings.HasPrefix(norm, "*.") {
			return sanitizeSafeID(norm)
		}
	}
	if len(domains) > 0 {
		norm := domainmatch.NormalizeDomain(domains[0])
		return sanitizeSafeID(strings.ReplaceAll(norm, "*", "_wildcard_"))
	}
	if len(ips) > 0 {
		clean := strings.NewReplacer(":", "-", "[", "", "]", "").Replace(strings.TrimSpace(ips[0]))
		return sanitizeSafeID("ip-" + clean)
	}
	return ""
}

func sanitizeSafeID(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

// sanitizeLegoBaseName mirrors lego's filename sanitization ("*.example.com" -> "_.example.com").
func sanitizeLegoBaseName(target string) string {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
	s = strings.ReplaceAll(s, "*", "_")
	s = strings.NewReplacer(":", "_", "[", "", "]", "").Replace(s)
	if s == "" || s == "." || strings.ContainsAny(s, `/\`) || strings.Contains(s, "..") {
		return ""
	}
	return s
}

func primaryTargetFromBundle(b fastcert.CertificateBundle, fallback string) string {
	for _, d := range b.Info.DNSNames {
		if !strings.HasPrefix(d, "*.") {
			return d
		}
	}
	if len(b.Info.DNSNames) > 0 {
		return b.Info.DNSNames[0]
	}
	if len(b.Info.IPs) > 0 {
		return b.Info.IPs[0]
	}
	return fallback
}

func primaryTargetFromRecord(rec fastcert.CertificateRecord) string {
	for _, d := range rec.Domains {
		if !strings.HasPrefix(d, "*.") {
			return d
		}
	}
	if len(rec.Domains) > 0 {
		return rec.Domains[0]
	}
	if len(rec.IPs) > 0 {
		return rec.IPs[0]
	}
	return rec.ID
}
