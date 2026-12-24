package https

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPrivateSecretFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	opaque := []byte{0, 1, 2, '\r', '\n', 0xff}
	if err := os.WriteFile(path, opaque, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := readPrivateSecret(path)
	if err != nil || !bytes.Equal(raw, opaque) {
		t.Fatal("opaque secret changed or rejected")
	}
	clear(raw)
	for _, tc := range []struct{ name, value string }{{"empty", ""}, {"oversize", strings.Repeat("x", 64<<10+1)}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.value), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readPrivateSecret(path); err == nil {
				t.Fatal("unsafe secret size accepted")
			}
		})
	}
	if _, err := readPrivateSecret("secret"); err == nil {
		t.Fatal("relative secret accepted")
	}
	if err := os.WriteFile(path, opaque, 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateSecret(path); err == nil {
		t.Fatal("group-readable seal or DNS secret accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "secret-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateSecret(link); err == nil {
		t.Fatal("mutable secret symlink accepted")
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if _, err := readPrivateSecret(path); err == nil {
		t.Fatal("unsafe parent accepted")
	}
}
