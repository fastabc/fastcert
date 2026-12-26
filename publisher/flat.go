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
	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/tlsstore"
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
	syncDir   func(string) error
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
	return &FlatPublisher{root: clean, auditHook: auditHook, syncDir: syncFlatDir}, nil
}

// ExportCertificate stages and renames fullchain.pem, privkey.pem (0600),
// and revision in that order. Only individual renames are atomic; use a
// VersionedPublisher to switch a complete generation atomically.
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
	rootInfo, err := requireFlatDirectory(p.root)
	if err != nil {
		return "", err
	}
	rootOwner, err := targetDirOwner(rootInfo)
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0o750); err == nil {
		if chownErr := chownPath(dir, rootOwner); chownErr != nil {
			return "", chownErr
		}
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	dirInfo, err := requireFlatDirectory(dir)
	if err != nil {
		return "", err
	}
	owner, err := targetDirOwner(dirInfo)
	if err != nil {
		return "", err
	}

	lockPath := filepath.Join(p.root, ".export-"+safeName+".lock")
	lock, err := fsx.AcquireLockContext(ctx, lockPath, 10*time.Millisecond)
	if err != nil {
		return "", err
	}
	defer func() { _ = lock.Release() }()
	if rootOwner.inherit {
		_ = chownPath(lockPath, rootOwner)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// A previous export may have created the directory or renamed the files,
	// then failed to sync. Visibility after a retry is not proof of durability.
	if err := p.syncDir(p.root); err != nil {
		return "", err
	}
	if flatMatches(dir, files, owner) {
		if err := p.syncDir(dir); err != nil {
			return "", err
		}
		return digest, nil
	}
	if err := commitFlatWithRollback(dir, files, owner, os.Rename, p.syncDir); err != nil {
		return "", err
	}
	return digest, nil
}

type flatFile struct {
	name string
	data []byte
	mode os.FileMode
}

func commitFlatWithRollback(dir string, files []flatFile, owner dirOwner, rename func(string, string) error, syncDir func(string) error) error {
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
			if err := chownPath(b.TempPath(), owner); err != nil {
				b.Discard()
				return err
			}
			backups[i] = b
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		s, err := fsx.StageFileAtomic(target, f.data, fsx.WriteOptions{Perm: f.mode, SyncFile: true, SyncDir: true})
		if err != nil {
			return err
		}
		if err := chownPath(s.TempPath(), owner); err != nil {
			s.Discard()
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
			if i > 0 {
				rbErr = errors.Join(rbErr, syncDir(dir))
			}
			return errors.Join(err, rbErr)
		}
		staged[i] = nil
	}
	return syncDir(dir)
}

func syncFlatDir(dir string) error {
	if err := fsx.SyncDir(dir); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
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
func requireFlatDirectory(path string) (os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || !ownedDirectory(st) || !fsx.PermissionsAllow(st.Mode(), fsx.OperatorManaged) {
		return nil, os.ErrPermission
	}
	return st, nil
}

func readFlatFile(path string) ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("publisher: %s is not a regular file", filepath.Base(path))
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
		return nil, nil, os.ErrInvalid
	}
	data, err := fsx.ReadFileWithin(filepath.Dir(path), filepath.Base(path), limit)
	return data, info, err
}

func flatMatches(dir string, files []flatFile, owner dirOwner) bool {
	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		have, info, err := readFlatFile(filepath.Join(dir, f.name))
		mode := os.FileMode(0)
		if info != nil {
			mode = info.Mode().Perm()
		}
		match := err == nil && bytes.Equal(have, f.data) && fileOwnerMatches(info, owner) &&
			fsx.PermissionsAllow(mode, fsx.OperatorManaged) &&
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
