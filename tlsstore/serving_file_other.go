//go:build !unix

package tlsstore

import "os"

const servingNonblock = 0

// Non-Unix hosts must restrict the root and private key with their native ACLs.
func safeServingPerm(mode os.FileMode, key bool) bool { return true }
