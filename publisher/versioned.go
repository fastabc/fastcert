// Package publisher atomically exports adopted certificate bundles to local
// directories using fastkit/fsx without executing shell commands.
package publisher

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/cryptox"
	"github.com/fastabc/fastkit/fsx"
)

var (
	versionNamePattern = regexp.MustCompile(`^[0-9]{8,20}-[A-F0-9]{64}-(public|key)$`)
	safePublishID      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// VersionedPublisher writes immutable versions/<gen>-<sha>-{public,key}/ directories
// and atomically flips a current symlink inside an os.Root boundary.
type VersionedPublisher struct {
	roots      fsx.Roots
	auditHook  fastcert.AuditHook
	includeKey bool
}

// NewVersionedPublisher creates a VersionedPublisher restricted to allowedRoots.
func NewVersionedPublisher(allowedRoots []string, includeKey bool, auditHook fastcert.AuditHook) (*VersionedPublisher, error) {
	roots, err := fsx.NewRoots(allowedRoots)
	if err != nil {
		return nil, err
	}
	return &VersionedPublisher{
		roots:      roots,
		auditHook:  auditHook,
		includeKey: includeKey,
	}, nil
}

// Publish atomically publishes b under <baseDir>/<id>/current (or <baseDir>/current when id is empty).
// Non-empty reloadCmd is rejected; shell execution is forbidden.
func (p *VersionedPublisher) Publish(ctx context.Context, baseDir, id string, b fastcert.CertificateBundle, reloadCmd string) (string, error) {
	if strings.TrimSpace(reloadCmd) != "" {
		return "", fmt.Errorf("%w: reload_cmd is forbidden in publisher", fastcert.ErrValidation)
	}
	if b.Generation == 0 {
		return "", fmt.Errorf("%w: bundle generation must be >= 1", fastcert.ErrValidation)
	}
	if p.auditHook != nil {
		if err := p.auditHook(ctx, fastcert.AuditEvent{
			Action:     "certificate.publish_versioned",
			CertID:     id,
			Outcome:    "requested",
			OccurredAt: time.Now().UTC(),
		}); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return "", err
	}
	root, err := p.roots.OpenRoot(baseDir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if id != "" {
		if !safePublishID.MatchString(id) {
			return "", fmt.Errorf("%w: invalid publish id %q", fastcert.ErrValidation, id)
		}
		if err := ensurePrivateDir(root, id); err != nil {
			return "", err
		}
		sub, err := root.OpenRoot(id)
		if err != nil {
			return "", err
		}
		defer sub.Close()
		root = sub
	}

	if len(b.LeafPEM) == 0 && len(b.FullchainPEM) > 0 {
		b.LeafPEM, b.ChainPEM = fastcert.SplitPEMChain(b.FullchainPEM)
	}
	if b.Info.SHA256Fingerprint == "" {
		info, err := fastcert.InspectPEMBytes(b.FullchainPEM, time.Now().UTC())
		if err != nil {
			return "", err
		}
		b.Info = info
	}
	if _, err := tls.X509KeyPair(b.FullchainPEM, b.KeyPEM); err != nil {
		return "", err
	}
	target := versionDirPath(b, p.includeKey)
	if !versionNamePattern.MatchString(filepath.Base(target)) {
		return "", fastcert.ErrConflict
	}
	if err := ensurePrivateDir(root, "versions"); err != nil {
		return "", err
	}
	old, err := readCurrentVersion(root)
	if err != nil {
		return "", err
	}
	files := versionFilesMap(b, p.includeKey)
	if _, err := root.Lstat(target); errors.Is(err, fs.ErrNotExist) {
		nonce, rerr := cryptox.RandomHex(12)
		if rerr != nil {
			return "", rerr
		}
		tmp := filepath.Join("versions", ".stage-"+nonce)
		if err := root.Mkdir(tmp, 0o700); err != nil {
			return "", err
		}
		defer root.RemoveAll(tmp)
		for name, data := range files {
			if err := writeVersionFile(root, filepath.Join(tmp, name), data); err != nil {
				return "", err
			}
		}
		if err := verifyVersionDir(root, tmp, files); err != nil {
			return "", err
		}
		if err := syncRootDir(root, tmp); err != nil {
			return "", err
		}
		if err := root.Rename(tmp, target); err != nil {
			return "", err
		}
		if err := syncRootDir(root, "versions"); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	} else if err := verifyVersionDir(root, target, files); err != nil {
		return "", err
	}

	if old != target {
		nonce, rerr := cryptox.RandomHex(12)
		if rerr != nil {
			return "", rerr
		}
		link := ".current-" + nonce
		if err := root.Symlink(target, link); err != nil {
			return "", err
		}
		defer root.Remove(link)
		if err := root.Rename(link, "current"); err != nil {
			return "", err
		}
	}
	if err := syncRootDir(root, "."); err != nil {
		return "", err
	}
	// Retain current and exactly one predecessor directory.
	entries, err := fs.ReadDir(root.FS(), "versions")
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		path := filepath.Join("versions", e.Name())
		if e.IsDir() && versionNamePattern.MatchString(e.Name()) && path != target && path != old {
			_ = root.RemoveAll(path)
		}
	}
	return target, nil
}

func versionDirPath(b fastcert.CertificateBundle, includeKey bool) string {
	suffix := "public"
	if includeKey {
		suffix = "key"
	}
	return filepath.Join("versions", fmt.Sprintf("%08d-%s-%s", b.Generation, strings.ToUpper(b.Info.SHA256Fingerprint), suffix))
}

func versionFilesMap(b fastcert.CertificateBundle, includeKey bool) map[string][]byte {
	files := map[string][]byte{
		"cert.pem":      b.LeafPEM,
		"fullchain.pem": b.FullchainPEM,
	}
	if len(b.ChainPEM) > 0 {
		files["chain.pem"] = b.ChainPEM
	}
	if includeKey {
		files["privkey.pem"] = b.KeyPEM
	}
	return files
}

func ensurePrivateDir(root *os.Root, path string) error {
	if err := root.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	st, err := root.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0o022 != 0 || !ownedDirectory(st) {
		return fs.ErrPermission
	}
	return nil
}

func syncRootDir(root *os.Root, path string) error {
	f, err := root.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func writeVersionFile(root *os.Root, path string, data []byte) error {
	mode := fs.FileMode(0o644)
	if filepath.Base(path) == "privkey.pem" {
		mode = 0o600
	}
	f, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func verifyVersionDir(root *os.Root, path string, files map[string][]byte) error {
	st, err := root.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0o022 != 0 || !ownedDirectory(st) {
		return fs.ErrPermission
	}
	entries, err := fs.ReadDir(root.FS(), path)
	if err != nil {
		return err
	}
	if len(entries) != len(files) {
		return fastcert.ErrConflict
	}
	for name, data := range files {
		file := filepath.Join(path, name)
		info, err := root.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 ||
			(name == "privkey.pem" && info.Mode().Perm() != 0o600) ||
			info.Size() != int64(len(data)) {
			return fastcert.ErrConflict
		}
		got, err := root.ReadFile(file)
		if err != nil || !bytes.Equal(got, data) {
			return fastcert.ErrConflict
		}
	}
	return nil
}

func readCurrentVersion(root *os.Root) (string, error) {
	old, err := root.Readlink("current")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if old != filepath.Join("versions", filepath.Base(old)) || !versionNamePattern.MatchString(filepath.Base(old)) {
		return "", fastcert.ErrConflict
	}
	return old, nil
}
