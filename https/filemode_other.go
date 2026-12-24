//go:build !unix

package https

import "os"

const readNonblock = 0

// Hosts with native ACLs must restrict secret files to the service identity.
func safePublicMode(mode os.FileMode) bool  { return true }
func privateFileMode(mode os.FileMode) bool { return true }
