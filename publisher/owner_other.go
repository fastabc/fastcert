//go:build !unix

package publisher

import (
	"io/fs"
	"os"
)

type dirOwner struct {
	inherit bool
	uid     int
	gid     int
}

func ownedDirectory(_ fs.FileInfo) bool {
	return true
}

func targetDirOwner(_ fs.FileInfo) (dirOwner, error) {
	return dirOwner{}, nil
}

func fileOwnerMatches(_ fs.FileInfo, _ dirOwner) bool {
	return true
}

func chownPath(_ string, _ dirOwner) error {
	return nil
}

func chownAt(_ *os.Root, _ string, _ dirOwner) error {
	return nil
}

func lchownAt(_ *os.Root, _ string, _ dirOwner) error {
	return nil
}
