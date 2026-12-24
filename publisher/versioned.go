// Package publisher atomically exports adopted certificate bundles to local
// directories using fastkit/fsx without executing shell commands.
package publisher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/fsx"
)

var (
	versionNamePattern = regexp.MustCompile(`^[0-9]{8,20}-[A-F0-9]{64}-(public|key)$`)
	safePublishID      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// ErrPublishPending means current may already select the proposed
	// generation but directory durability could not be established.
	// Reconcile Current/Promote; do not blindly roll back.
	ErrPublishPending = errors.New("publisher: current promotion pending durability")
)

type VersionedPublisher struct {
	roots       fsx.Roots
	auditHook   fastcert.AuditHook
	includeKey  bool
	now         func() time.Time
	promoteLink func(*os.Root, string, string, string) (fsx.PromoteResult, error)
}

func NewVersionedPublisher(allowedRoots []string, includeKey bool, auditHook fastcert.AuditHook) (*VersionedPublisher, error) {
	roots, err := fsx.NewRoots(allowedRoots)
	if err != nil {
		return nil, err
	}
	return &VersionedPublisher{roots: roots, auditHook: auditHook, includeKey: includeKey, now: time.Now, promoteLink: fsx.PromoteLink}, nil
}

// StagedVersion is a certificate generation prepared by this publisher but
// not activated. It retains content digests, not private PEM bytes.
type StagedVersion struct {
	publisher        *VersionedPublisher
	rootInfo         os.FileInfo
	base, id, target string
	generation       uint64
	files            []versionFile
}
type versionFile struct {
	name string
	perm fs.FileMode
	size int64
	hash [32]byte
}

func (v StagedVersion) Target() string { return v.target }

// PromoteResult distinguishes the visible switch from its crash durability.
// An already-current, verified generation has Renamed=false, Durable=true.
// PruneError reports best-effort old-generation cleanup after durable
// promotion; it does not turn a successful publication into a rollback.
type PromoteResult struct {
	Target, Previous string
	Renamed, Durable bool
	PruneError       error
	prunable         *pruneReceipt
}

// A pruning capability binds the observed predecessor to the particular durable
// transition. Diagnostic fields on PromoteResult may be copied or edited freely.
type pruneReceipt struct {
	staged   StagedVersion
	previous string
}

// Stage validates a bundle and prepares its complete version under an
// allowlisted directory without changing current.
func (p *VersionedPublisher) Stage(ctx context.Context, baseDir, id string, b fastcert.CertificateBundle) (StagedVersion, error) {
	if err := ctx.Err(); err != nil {
		return StagedVersion{}, err
	}
	if err := validateDestination(id, b.Generation); err != nil {
		return StagedVersion{}, err
	}
	target, files, err := p.filesFor(b)
	if err != nil {
		return StagedVersion{}, err
	}
	if err := p.auditAction(ctx, id, "certificate.stage_versioned"); err != nil {
		return StagedVersion{}, err
	}
	root, err := p.openDestination(baseDir, id, true)
	if err != nil {
		return StagedVersion{}, err
	}
	defer root.Close()
	lock, err := lockRoot(ctx, root)
	if err != nil {
		return StagedVersion{}, err
	}
	defer lock.Release()
	old, err := readCurrentVersion(root)
	if err != nil {
		return StagedVersion{}, err
	}
	if err = checkGeneration(old, target, b.Generation); err != nil {
		return StagedVersion{}, err
	}
	return p.stageAt(root, baseDir, id, target, b.Generation, files)
}

// Current returns the currently selected relative version path. An absent
// destination or link returns empty. A malformed/dangling link fails closed.
func (p *VersionedPublisher) Current(ctx context.Context, baseDir, id string) (string, error) {
	if err := validateDestination(id, 1); err != nil {
		return "", err
	}
	root, err := p.openDestination(baseDir, id, false)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer root.Close()
	lock, err := lockRoot(ctx, root)
	if err != nil {
		return "", err
	}
	defer lock.Release()
	return readCurrentVersion(root)
}

// Promote selects a previously staged generation only when the exact
// expected current version still matches. Older/conflicting generations
// are rejected; an identical replay is verified without predecessor pruning.
func (p *VersionedPublisher) Promote(ctx context.Context, staged StagedVersion, expected string) (PromoteResult, error) {
	if staged.publisher != p || staged.target == "" {
		return PromoteResult{}, fastcert.ErrValidation
	}
	if err := p.auditAction(ctx, staged.id, "certificate.promote_versioned"); err != nil {
		return PromoteResult{}, err
	}
	root, err := p.openDestination(staged.base, staged.id, false)
	if err != nil {
		return PromoteResult{}, err
	}
	defer root.Close()
	lock, err := lockRoot(ctx, root)
	if err != nil {
		return PromoteResult{}, err
	}
	defer lock.Release()
	return p.promoteAt(root, staged, expected)
}

// Prune retries old-generation cleanup using an actual successful state-changing
// Promote receipt. An idempotent replay or uncertain switch never owns the
// predecessor, so cannot authorize pruning. Callers cannot override the
// previous generation by changing the receipt's public diagnostic fields.
func (p *VersionedPublisher) Prune(ctx context.Context, result PromoteResult) error {
	receipt := result.prunable
	if receipt == nil || receipt.staged.publisher != p {
		return fastcert.ErrValidation
	}
	staged, previous := receipt.staged, receipt.previous
	root, err := p.openDestination(staged.base, staged.id, false)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockRoot(ctx, root)
	if err != nil {
		return err
	}
	defer lock.Release()
	current, err := readCurrentVersion(root)
	if err != nil {
		return err
	}
	if current != staged.target {
		return fastcert.ErrConflict
	}
	if err := verifyStaged(root, staged, nil); err != nil {
		return err
	}
	return pruneOlder(root, staged.target, previous, staged.generation)
}

// Publish stages and selects a generation under one destination lock. Nonempty
// reload_cmd is forbidden. A post-rename durability failure returns target
// plus ErrPublishPending. No implicit backwards promotion is performed.
func (p *VersionedPublisher) Publish(ctx context.Context, baseDir, id string, b fastcert.CertificateBundle, reloadCmd string) (string, error) {
	if strings.TrimSpace(reloadCmd) != "" {
		return "", fmt.Errorf("%w: reload_cmd is forbidden in publisher", fastcert.ErrValidation)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateDestination(id, b.Generation); err != nil {
		return "", err
	}
	target, files, err := p.filesFor(b)
	if err != nil {
		return "", err
	}
	if err := p.audit(ctx, id); err != nil {
		return "", err
	}
	root, err := p.openDestination(baseDir, id, true)
	if err != nil {
		return "", err
	}
	defer root.Close()
	lock, err := lockRoot(ctx, root)
	if err != nil {
		return "", err
	}
	defer lock.Release()
	old, err := readCurrentVersion(root)
	if err != nil {
		return "", err
	}
	if err := checkGeneration(old, target, b.Generation); err != nil {
		return "", err
	}
	staged, err := p.stageAt(root, baseDir, id, target, b.Generation, files)
	if err != nil {
		return "", err
	}
	result, err := p.promoteAt(root, staged, old)
	return result.Target, err
}

func validateDestination(id string, generation uint64) error {
	if generation == 0 {
		return fmt.Errorf("%w: bundle generation must be >= 1", fastcert.ErrValidation)
	}
	if id != "" && (!safePublishID.MatchString(id) || id == "." || id == "..") {
		return fmt.Errorf("%w: invalid publish id", fastcert.ErrValidation)
	}
	return nil
}
func (p *VersionedPublisher) audit(ctx context.Context, id string) error {
	return p.auditAction(ctx, id, "certificate.publish_versioned")
}
func (p *VersionedPublisher) auditAction(ctx context.Context, id, action string) error {
	if p.auditHook == nil {
		return nil
	}
	return p.auditHook(ctx, fastcert.AuditEvent{Action: action, CertID: id, Outcome: "requested", OccurredAt: time.Now().UTC()})
}
func (p *VersionedPublisher) openDestination(baseDir, id string, create bool) (*os.Root, error) {
	if !filepath.IsAbs(baseDir) || filepath.Clean(baseDir) != baseDir {
		return nil, fs.ErrInvalid
	}
	// Never create a directory before allowed-root validation.
	if id != "" {
		baseDir = filepath.Join(baseDir, id)
	}
	var root *os.Root
	var err error
	if create {
		root, err = p.roots.OpenOrCreateDir(baseDir, 0700)
	} else {
		root, err = p.roots.OpenRoot(baseDir)
	}
	if err != nil {
		return nil, err
	}
	info, e := root.Stat(".")
	if e != nil || !info.IsDir() || !ownedDirectory(info) || !fsx.PermissionsAllow(info.Mode(), fsx.OperatorManaged) {
		root.Close()
		return nil, fs.ErrPermission
	}
	if create {
		// OpenOrCreateDir fences mkdir but deliberately leaves ancestor
		// durability to its caller. Sync every authorized parent; never
		// access outside the configured root.
		for parent := filepath.Dir(baseDir); parent != baseDir; parent = filepath.Dir(parent) {
			if _, err := p.roots.Check(parent); err != nil {
				break
			}
			r, err := p.roots.OpenRoot(parent)
			if err != nil {
				root.Close()
				return nil, err
			}
			err = syncRootDir(r, ".")
			_ = r.Close()
			if err != nil {
				root.Close()
				return nil, err
			}
			if parent == filepath.Dir(parent) {
				break
			}
		}
	}
	return root, nil
}
func lockRoot(ctx context.Context, root *os.Root) (*fsx.Lock, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, err := fsx.AcquireDirLockAt(root)
		if err == nil {
			if e := ctx.Err(); e != nil {
				lock.Release()
				return nil, e
			}
			return lock, nil
		}
		if !errors.Is(err, fsx.ErrLocked) {
			return nil, err
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (p *VersionedPublisher) filesFor(b fastcert.CertificateBundle) (string, []fsx.StagedFileSpec, error) {
	certs, err := tlsstore.VerifyPresentedCertificates(b.FullchainPEM, p.now())
	if err != nil {
		return "", nil, err
	}
	if p.includeKey || len(b.KeyPEM) > 0 {
		if _, err := tlsstore.ParseKeyPairStrict(b.FullchainPEM, b.KeyPEM); err != nil {
			return "", nil, err
		}
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})
	var chain []byte
	for _, c := range certs[1:] {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	full := append(bytes.Clone(leaf), chain...)
	fingerprint := fmt.Sprintf("%X", sha256.Sum256(certs[0].Raw))
	if b.Info.SHA256Fingerprint != "" && !strings.EqualFold(b.Info.SHA256Fingerprint, fingerprint) {
		return "", nil, fastcert.ErrConflict
	}
	if len(b.LeafPEM) > 0 && !sameChain(b.LeafPEM, certs[:1]) || len(b.ChainPEM) > 0 && !sameChain(b.ChainPEM, certs[1:]) {
		return "", nil, fastcert.ErrConflict
	}
	suffix := "public"
	if p.includeKey {
		suffix = "key"
	}
	target := filepath.Join("versions", fmt.Sprintf("%08d-%s-%s", b.Generation, fingerprint, suffix))
	files := []fsx.StagedFileSpec{{Name: "cert.pem", Data: leaf, Perm: 0644}, {Name: "fullchain.pem", Data: full, Perm: 0644}}
	if len(chain) > 0 {
		files = append(files, fsx.StagedFileSpec{Name: "chain.pem", Data: chain, Perm: 0644})
	}
	if p.includeKey {
		files = append(files, fsx.StagedFileSpec{Name: "privkey.pem", Data: b.KeyPEM, Perm: 0600})
	}
	return target, files, nil
}
func sameChain(raw []byte, expected []*x509.Certificate) bool {
	got, err := tlsstore.ParseCertificatePEM(raw)
	if err != nil || len(got) != len(expected) {
		return false
	}
	for i, c := range got {
		if !bytes.Equal(c.Raw, expected[i].Raw) {
			return false
		}
	}
	return true
}

func (p *VersionedPublisher) stageAt(root *os.Root, base, id, target string, generation uint64, files []fsx.StagedFileSpec) (StagedVersion, error) {
	if err := ensurePrivateDir(root, "versions"); err != nil {
		return StagedVersion{}, err
	}
	if err := syncRootDir(root, "."); err != nil {
		return StagedVersion{}, err
	}
	if err := fsx.StageDir(root, target, files); err != nil {
		return StagedVersion{}, err
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		return StagedVersion{}, err
	}
	v := StagedVersion{rootInfo: rootInfo, publisher: p, base: base, id: id, target: target, generation: generation, files: make([]versionFile, 0, len(files))}
	for _, f := range files {
		v.files = append(v.files, versionFile{f.Name, f.Perm, int64(len(f.Data)), sha256.Sum256(f.Data)})
	}
	return v, nil
}
func (p *VersionedPublisher) promoteAt(root *os.Root, staged StagedVersion, expected string) (PromoteResult, error) {
	old, err := readCurrentVersion(root)
	if err != nil {
		return PromoteResult{}, err
	}
	if old != expected {
		return PromoteResult{}, fastcert.ErrConflict
	}
	if err := checkGeneration(old, staged.target, staged.generation); err != nil {
		return PromoteResult{}, err
	}
	clock := p.now
	// Idempotent reconciliation of an already-visible version does not
	// activate any certificate. It must still be able to finish directory
	// synchronization after the certificate expires.
	if old == staged.target {
		clock = nil
	}
	if err := verifyStaged(root, staged, clock); err != nil {
		return PromoteResult{}, err
	}
	result, err := p.promoteLink(root, "current", staged.target, old)
	out := PromoteResult{Renamed: result.Renamed, Durable: result.Durable, Previous: old}
	if result.Renamed || old == staged.target {
		out.Target = staged.target
	}
	if err != nil {
		if out.Target != "" {
			return out, errors.Join(ErrPublishPending, err)
		}
		return out, err
	}
	out.Target = staged.target
	if old != staged.target {
		out.prunable = &pruneReceipt{staged: staged, previous: old}
		out.PruneError = pruneOlder(root, staged.target, old, staged.generation)
	}
	return out, nil
}

func generationOf(path string) (uint64, bool) {
	if !versionNamePattern.MatchString(filepath.Base(path)) || path != filepath.Join("versions", filepath.Base(path)) {
		return 0, false
	}
	prefix, _, _ := strings.Cut(filepath.Base(path), "-")
	v, err := strconv.ParseUint(prefix, 10, 64)
	return v, err == nil && v > 0
}
func checkGeneration(old, target string, generation uint64) error {
	if old == "" || old == target {
		return nil
	}
	v, ok := generationOf(old)
	if !ok || generation <= v {
		return fastcert.ErrConflict
	}
	return nil
}
func verifyStaged(root *os.Root, v StagedVersion, validityClock func() time.Time) error {
	infoRoot, e := root.Stat(".")
	if e != nil || v.rootInfo == nil || !os.SameFile(infoRoot, v.rootInfo) {
		return fastcert.ErrConflict
	}
	info, err := root.Lstat(v.target)
	if err != nil || !info.IsDir() || !ownedDirectory(info) || !fsx.PermissionsAllow(info.Mode(), fsx.OperatorManaged) {
		return fastcert.ErrConflict
	}
	dir, err := root.OpenRoot(v.target)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil || len(entries) != len(v.files) {
		return fastcert.ErrConflict
	}
	for _, f := range v.files {
		st, err := dir.Lstat(f.name)
		if err != nil || !st.Mode().IsRegular() || st.Size() != f.size {
			return fastcert.ErrConflict
		}
		policy := fsx.OperatorManaged
		if f.perm == 0600 {
			policy = fsx.OwnerOnly
		}
		raw, err := fsx.ReadRegularAt(dir, f.name, fsx.ReadPolicy{MaxBytes: f.size, Permissions: policy})
		if err != nil {
			return err
		}
		hash := sha256.Sum256(raw)
		if hash != f.hash {
			clear(raw)
			return fastcert.ErrConflict
		}
		// Staged content is immutable by digest, but certificate validity is
		// not immutable in time. Validate it again just before promotion.
		// Prune verifies ownership/content only, even if current has expired.
		if validityClock != nil && f.name == "fullchain.pem" {
			_, err = tlsstore.VerifyPresentedCertificates(raw, validityClock())
		}
		clear(raw)
		if err != nil {
			return err
		}
	}
	return nil
}

// pruneOlder retains current and its actual predecessor. A future staged
// generation can still be activated by a caller and is not deleted here.
func pruneOlder(root *os.Root, target, previous string, generation uint64) error {
	entries, err := fs.ReadDir(root.FS(), "versions")
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := filepath.Join("versions", e.Name())
		g, ok := generationOf(name)
		if e.IsDir() && ok && name != target && name != previous && g <= generation {
			err = errors.Join(err, root.RemoveAll(name))
		}
	}
	return errors.Join(err, syncRootDir(root, "versions"))
}
func ensurePrivateDir(root *os.Root, name string) error {
	if err := root.Mkdir(name, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	st, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !st.IsDir() || !ownedDirectory(st) || !fsx.PermissionsAllow(st.Mode(), fsx.OperatorManaged) {
		return fs.ErrPermission
	}
	return nil
}
func syncRootDir(root *os.Root, name string) error {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
func readCurrentVersion(root *os.Root) (string, error) {
	old, err := root.Readlink("current")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if _, ok := generationOf(old); !ok {
		return "", fastcert.ErrConflict
	}
	versions, err := root.Lstat("versions")
	if err != nil || !versions.IsDir() {
		return "", fastcert.ErrConflict
	}
	st, err := root.Lstat(old)
	if err != nil || !st.IsDir() || !ownedDirectory(st) || !fsx.PermissionsAllow(st.Mode(), fsx.OperatorManaged) {
		return "", fastcert.ErrConflict
	}
	return old, nil
}
