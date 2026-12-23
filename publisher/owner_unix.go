//go:build unix

package publisher

import (
	"io/fs"
	"os"
	"syscall"
)

func ownedDirectory(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	uid := uint32(os.Geteuid())
	return st.Uid == uid || uid == 0
}
