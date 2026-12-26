package publisher

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/fsx"
)

func (p *VersionedPublisher) openDestination(baseDir, id string, create bool) (*os.Root, error) {
	if !filepath.IsAbs(baseDir) || filepath.Clean(baseDir) != baseDir {
		return nil, fs.ErrInvalid
	}
	// Never create a directory before allowed-root validation.
	destDir := baseDir
	if id != "" {
		destDir = filepath.Join(baseDir, id)
	}

	var (
		parentOwner dirOwner
		createdDirs []string
	)
	if create {
		if _, err := p.roots.Check(destDir); err != nil {
			return nil, err
		}
		var err error
		parentOwner, createdDirs, err = p.planInheritedDirOwners(destDir)
		if err != nil {
			return nil, err
		}
	}

	var (
		root *os.Root
		err  error
	)
	if create {
		root, err = p.roots.OpenOrCreateDir(destDir, 0700)
	} else {
		root, err = p.roots.OpenRoot(destDir)
	}
	if err != nil {
		return nil, err
	}
	if create && parentOwner.inherit && len(createdDirs) > 0 {
		for _, created := range createdDirs {
			parent := filepath.Dir(created)
			r, openErr := p.roots.OpenRoot(parent)
			if openErr != nil {
				root.Close()
				return nil, openErr
			}
			chownErr := chownAt(r, filepath.Base(created), parentOwner)
			_ = r.Close()
			if chownErr != nil {
				root.Close()
				return nil, chownErr
			}
		}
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
		for parent := filepath.Dir(destDir); parent != destDir; parent = filepath.Dir(parent) {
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

// planInheritedDirOwners identifies the nearest existing authorized ancestor
// of destDir before creation so root (euid == 0) preserves a non-root service
// directory's UID/GID on newly created subdirectories.
func (p *VersionedPublisher) planInheritedDirOwners(destDir string) (dirOwner, []string, error) {
	cur := destDir
	var missing []string
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if !info.IsDir() {
				return dirOwner{}, nil, fs.ErrPermission
			}
			owner, oerr := targetDirOwner(info)
			if oerr != nil {
				return dirOwner{}, nil, oerr
			}
			slices.Reverse(missing)
			return owner, missing, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return dirOwner{}, nil, err
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			return dirOwner{}, nil, fs.ErrNotExist
		}
		if _, checkErr := p.roots.Check(parent); checkErr != nil {
			return dirOwner{}, nil, checkErr
		}
		cur = parent
	}
}

func chownStagedVersionAt(root *os.Root, target string, files []fsx.StagedFileSpec, owner dirOwner) error {
	dir, err := root.OpenRoot(target)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := chownAt(dir, f.Name, owner); err != nil {
			_ = dir.Close()
			return err
		}
	}
	if err := syncRootDir(dir, "."); err != nil {
		_ = dir.Close()
		return err
	}
	if err := dir.Close(); err != nil {
		return err
	}
	if err := chownAt(root, target, owner); err != nil {
		return err
	}
	return syncRootDir(root, "versions")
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

func ensurePrivateDir(root *os.Root, name string, owner dirOwner) error {
	created := false
	if err := root.Mkdir(name, 0700); err == nil {
		created = true
	} else if !errors.Is(err, fs.ErrExist) {
		return err
	}
	if created && owner.inherit {
		if err := chownAt(root, name, owner); err != nil {
			return err
		}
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
