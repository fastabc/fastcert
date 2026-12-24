//go:build fastcert_acme && unix

package https

import (
	"os"
	"syscall"
)

func ownsACMEState(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Uid) == uint64(os.Geteuid())
}
