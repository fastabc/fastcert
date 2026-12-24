//go:build unix

package https

import (
	"os"
	"syscall"
)

const readNonblock = syscall.O_NONBLOCK

func safePublicMode(mode os.FileMode) bool  { return mode.Perm()&0022 == 0 }
func privateFileMode(mode os.FileMode) bool { return mode.Perm() == 0400 || mode.Perm() == 0600 }
