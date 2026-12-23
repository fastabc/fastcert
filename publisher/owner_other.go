//go:build !unix

package publisher

import "io/fs"

func ownedDirectory(_ fs.FileInfo) bool {
	return true
}
