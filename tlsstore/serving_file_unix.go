//go:build unix

package tlsstore

import (
	"os"
	"syscall"
)

const servingNonblock = syscall.O_NONBLOCK

func safeServingPerm(mode os.FileMode, key bool) bool {
	if key {
		switch mode.Perm() {
		case 0400, 0600, 0440, 0640:
			return true
		}
		return false
	}
	return mode.Perm()&0022 == 0
}
