package publisher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/fsx"
)

const (
	flatCertFile     = "fullchain.pem"
	flatKeyFile      = "privkey.pem"
	flatRevisionFile = "revision"
)

// FlatPublisher mirrors certificates to <root>/<domain>/{fullchain.pem,privkey.pem,revision}
// using fsx.AcquireLockContext and staged atomic commits with rollback on failure.
type FlatPublisher struct {
	root      string
	auditHook fastcert.AuditHook
}

// NewFlatPublisher validates root (must be absolute and non-filesystem-root).
func NewFlatPublisher(root string, auditHook fastcert.AuditHook) (*FlatPublisher, error) {
	if !filepath.IsAbs(root) {
		return nil, errors.New("publisher: flat root must be an absolute path")
	}
	clean := filepath.Clean(root)
	if clean == filepath.VolumeName(clean)+string(filepath.Separator) {
		return nil, errors.New("publisher: flat root must not be filesystem root")
	}
	return &FlatPublisher{root: clean, auditHook: auditHook}, nil
}

// ExportCertificate stages fullchain.pem, privkey.pem (0600), and revision atomically.
func (p *FlatPublisher) ExportCertificate(ctx context.Context, domain string, certPEM, keyPEM []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	safeName := sanitizeFlatDomain(domain)
	if safeName == "" {
		return "", fmt.Errorf("publisher: invalid domain %q", domain)
	}
	if p.auditHook != nil {
		if err := p.auditHook(ctx, fastcert.AuditEvent{
			Action:     "certificate.publish_flat",
			CertID:     safeName,
			Outcome:    "requested",
			OccurredAt: time.Now().UTC(),
		}); err != nil {
			return "", err
		}
	}
	pair, err := tlsstore.ParseKeyPairStrict(certPEM, keyPEM)
	if err != nil {
		return "", fmt.Errorf("publisher: invalid keypair: %w", err)
	}
	now := time.Now().UTC()
	if _, _, err := tlsstore.PresentedValidity(&pair, now); err != nil {
		return "", err
	}
	info, err := fastcert.InspectPEMBytes(certPEM, now)
	if err != nil {
		return "", err
	}
	if !info.Valid || !info.MatchesHost(domain) {
		return "", fmt.Errorf("publisher: certificate invalid or does not match %q", domain)
	}

	dir := filepath.Join(p.root, safeName)
	digest := flatDigest(certPEM, keyPEM)
	marker := []byte(digest + "\n")
	files := []flatFile{
		{name: flatCertFile, data: certPEM, mode: 0o644},
		{name: flatKeyFile, data: keyPEM, mode: 0o600},
		{name: flatRevisionFile, data: marker, mode: 0o644},
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(p.root, 0o750); err != nil {
		return "", err
	}
	if err := requireFlatDirectory(p.root); err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := requireFlatDirectory(dir); err != nil {
		return "", err
	}

	lock, err := fsx.AcquireLockContext(ctx, filepath.Join(p.root, ".export-"+safeName+".lock"), 10*time.Millisecond)
	if err != nil {
		return "", err
	}
	defer func() { _ = lock.Release() }()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if flatMatches(dir, files) {
		return digest, nil
	}
	if err := commitFlatWithRollback(dir, files, os.Rename); err != nil {
		return "", err
	}
	return digest, nil
}

type flatFile struct {
	name string
	data []byte
	mode os.FileMode
}

func commitFlatWithRollback(dir string, files []flatFile, rename func(string, string) error) error {
	staged := make([]*fsx.StagedFile, len(files))
	backups := make([]*fsx.StagedFile, len(files))
	defer func() {
		for _, s := range staged {
			if s != nil {
				s.Discard()
			}
		}
		for _, b := range backups {
			if b != nil {
				b.Discard()
			}
		}
	}()
	for i, f := range files {
		target := filepath.Join(dir, f.name)
		if prev, _, err := readFlatFile(target); err == nil {
			bMode := f.mode
			if f.name == flatKeyFile {
				bMode = 0o600
			}
			b, berr := fsx.StageFileAtomic(target, prev, fsx.WriteOptions{Perm: bMode, SyncFile: true})
			clear(prev)
			if berr != nil {
				return berr
			}
			backups[i] = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s, err := fsx.StageFileAtomic(target, f.data, fsx.WriteOptions{Perm: f.mode, SyncFile: true, SyncDir: true})
		if err != nil {
			return err
		}
		staged[i] = s
	}
	for i, f := range files {
		target := filepath.Join(dir, f.name)
		if err := rename(staged[i].TempPath(), target); err != nil {
			var rbErr error
			for j := i - 1; j >= 0; j-- {
				p := filepath.Join(dir, files[j].name)
				if backups[j] != nil {
					rbErr = errors.Join(rbErr, os.Rename(backups[j].TempPath(), p))
					backups[j] = nil
				} else {
					rbErr = errors.Join(rbErr, os.Remove(p))
				}
			}
			return errors.Join(err, rbErr)
		}
		staged[i] = nil
	}
	return nil
}

func flatDigest(cert, key []byte) string {
	h := sha256.New()
	_, _ = h.Write(cert)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(key)
	return hex.EncodeToString(h.Sum(nil))
}

// A flat export is operator-managed, even though it does not expose the
// versioned publisher's multi-root configuration. Do not create or update
// a mirror through a symbolic-link destination or writable shared directory.
func requireFlatDirectory(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() || !ownedDirectory(st) || !fsx.PermissionsAllow(st.Mode(), fsx.OperatorManaged) {
		return os.ErrPermission
	}
	return nil
}

func readFlatFile(path string) ([]byte, os.FileMode, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("publisher: %s is not a regular file", filepath.Base(path))
	}
	var limit int64
	switch filepath.Base(path) {
	case flatCertFile:
		limit = tlsstore.MaxCertificatePEMBytes
	case flatKeyFile:
		limit = tlsstore.MaxPrivateKeyPEMBytes
	case flatRevisionFile:
		limit = 2*sha256.Size + 1
	default:
		return nil, 0, os.ErrInvalid
	}
	data, err := fsx.ReadFileWithin(filepath.Dir(path), filepath.Base(path), limit)
	return data, info.Mode().Perm(), err
}

func flatMatches(dir string, files []flatFile) bool {
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		have, mode, err := readFlatFile(filepath.Join(dir, f.name))
		match := err == nil && bytes.Equal(have, f.data) && fsx.PermissionsAllow(mode, fsx.OperatorManaged) &&
			(f.name != flatKeyFile || runtime.GOOS == "windows" || mode&0o077 == 0)
		clear(have)
		if !match {
			return false
		}
	}
	return true
}

func sanitizeFlatDomain(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	d = strings.ReplaceAll(d, "*", "_wildcard_")
	if d == "" || d == "." || strings.ContainsAny(d, `/\`) || strings.Contains(d, "..") {
		return ""
	}
	return d
}
