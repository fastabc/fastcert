//go:build fastcert_acme && !unix

package https

import "os"

// Do not pretend Unix file mode bits establish a private, service-owned ACL.
func ownsACMEState(os.FileInfo) bool { return false }
