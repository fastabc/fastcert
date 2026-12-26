//go:build unix

package publisher

import (
	"io/fs"
	"os"
	"syscall"

	"github.com/fastabc/fastkit/fsx"
)

type dirOwner struct {
	inherit bool
	uid     int
	gid     int
}

var (
	osGeteuid  = os.Geteuid
	osChown    = os.Chown
	rootChown  = func(r *os.Root, name string, uid, gid int) error { return r.Chown(name, uid, gid) }
	rootLchown = func(r *os.Root, name string, uid, gid int) error { return r.Lchown(name, uid, gid) }
)

// ownedDirectory verifies that info represents an operator-owned directory.
// Non-root processes reuse fsx.CheckOwner(info, fsx.OwnerCurrentUser) (failing
// closed if Stat_t is unavailable). Root (euid == 0) is permitted to publish
// into non-root service directories (preserving their UID/GID via dirOwner)
// while still failing closed if Stat_t metadata cannot be inspected.
func ownedDirectory(info fs.FileInfo) bool {
	if info == nil {
		return false
	}
	if osGeteuid() != 0 {
		return fsx.CheckOwner(info, fsx.OwnerCurrentUser) == nil
	}
	_, ok := info.Sys().(*syscall.Stat_t)
	return ok
}

// targetDirOwner returns ownership metadata to preserve when root (euid == 0)
// writes into a non-root service user's directory (uid != 0 || gid != 0).
func targetDirOwner(info fs.FileInfo) (dirOwner, error) {
	if osGeteuid() != 0 {
		return dirOwner{}, nil
	}
	if info == nil {
		return dirOwner{}, fs.ErrPermission
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return dirOwner{}, fs.ErrPermission
	}
	if st.Uid == 0 && st.Gid == 0 {
		return dirOwner{}, nil
	}
	return dirOwner{inherit: true, uid: int(st.Uid), gid: int(st.Gid)}, nil
}

func fileOwnerMatches(info fs.FileInfo, owner dirOwner) bool {
	if !owner.inherit {
		return true
	}
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == owner.uid && int(st.Gid) == owner.gid
}

func chownPath(path string, owner dirOwner) error {
	if !owner.inherit {
		return nil
	}
	return osChown(path, owner.uid, owner.gid)
}

func chownAt(root *os.Root, name string, owner dirOwner) error {
	if !owner.inherit {
		return nil
	}
	return rootChown(root, name, owner.uid, owner.gid)
}

func lchownAt(root *os.Root, name string, owner dirOwner) error {
	if !owner.inherit {
		return nil
	}
	return rootLchown(root, name, owner.uid, owner.gid)
}
