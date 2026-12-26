// Package publisher atomically exports adopted certificate bundles to local
// directories using fastkit/fsx without executing shell commands.
package publisher

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"time"

	"github.com/fastabc/fastcert"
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

// VersionedPublisher atomically stages and promotes immutable certificate
// generations under allowlisted operator directories.
type VersionedPublisher struct {
	roots       fsx.Roots
	auditHook   fastcert.AuditHook
	includeKey  bool
	now         func() time.Time
	promoteLink func(*os.Root, string, string, string) (fsx.PromoteResult, error)
}

// NewVersionedPublisher constructs a VersionedPublisher confined to allowedRoots.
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

// Publish stages and selects a generation under one destination lock. A
// post-rename durability failure returns target plus ErrPublishPending. No
// implicit backwards promotion is performed.
func (p *VersionedPublisher) Publish(ctx context.Context, baseDir, id string, b fastcert.CertificateBundle) (string, error) {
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

func (p *VersionedPublisher) stageAt(root *os.Root, base, id, target string, generation uint64, files []fsx.StagedFileSpec) (StagedVersion, error) {
	rootInfo, err := root.Stat(".")
	if err != nil {
		return StagedVersion{}, err
	}
	owner, err := targetDirOwner(rootInfo)
	if err != nil {
		return StagedVersion{}, err
	}
	if err := ensurePrivateDir(root, "versions", owner); err != nil {
		return StagedVersion{}, err
	}
	if err := syncRootDir(root, "."); err != nil {
		return StagedVersion{}, err
	}
	if err := fsx.StageDir(root, target, files); err != nil {
		return StagedVersion{}, err
	}
	if owner.inherit {
		if err := chownStagedVersionAt(root, target, files, owner); err != nil {
			return StagedVersion{}, err
		}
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
	rootInfo, err := root.Stat(".")
	if err != nil {
		return PromoteResult{}, err
	}
	owner, err := targetDirOwner(rootInfo)
	if err != nil {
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
	if owner.inherit {
		// The link may already be visible, but inherited ownership is also
		// part of this publication. Do not acknowledge durability until the
		// metadata change and its directory sync have both succeeded.
		out.Durable = false
		if lerr := lchownAt(root, "current", owner); lerr != nil {
			return out, errors.Join(ErrPublishPending, lerr)
		}
		if serr := syncRootDir(root, "."); serr != nil {
			return out, errors.Join(ErrPublishPending, serr)
		}
		out.Durable = true
	}
	out.Target = staged.target
	if old != staged.target {
		out.prunable = &pruneReceipt{staged: staged, previous: old}
		out.PruneError = pruneOlder(root, staged.target, old, staged.generation)
	}
	return out, nil
}
