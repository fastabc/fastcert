//go:build fastcert_acme && unix

package https

import (
	"os"

	"github.com/fastabc/fastkit/fsx"
)

func ownsACMEState(info os.FileInfo) bool {
	return fsx.CheckOwner(info, fsx.OwnerCurrentUser) == nil
}
