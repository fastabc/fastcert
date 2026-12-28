package cli_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	"github.com/fastabc/fastkit/objstore/file"
)

func TestEncryptedStateStoreKeyEnvFileAndKeyRing(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	stateRoot := filepath.Join(dir, "enc")

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_FASTCERT_STATE_KEY", hex.EncodeToString(key))

	code, _, errOut := runCLI(t, []string{
		"run", "--no-dotenv",
		"--path", stateRoot,
		"--state-key-env", "TEST_FASTCERT_STATE_KEY",
		"--ca", "selfsigned",
		"-d", "sealed.local.test",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("encrypted run failed (%d): %s", code, errOut)
	}

	// Verify no plaintext PEM private key exists anywhere inside state/.
	err := filepath.WalkDir(filepath.Join(stateRoot, "state"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if bytes.Contains(raw, []byte("BEGIN EC PRIVATE KEY")) || bytes.Contains(raw, []byte("BEGIN PRIVATE KEY")) {
			t.Fatalf("plaintext private key leaked in encrypted state file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reading without key fails; reading with --state-key-env or 0600 --state-key-file succeeds.
	code, _, _ = runCLI(t, []string{"list", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code == 0 {
		t.Fatal("expected list without state key to fail on encrypted store")
	}
	code, out, errOut := runCLI(t, []string{
		"list", "--no-dotenv", "--path", stateRoot, "--state-key-env", "TEST_FASTCERT_STATE_KEY",
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(out, "sealed.local.test") {
		t.Fatalf("list with state key env failed (%d): out=%s err=%s", code, out, errOut)
	}

	keyFile := filepath.Join(dir, "state.key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, []string{
		"list", "--no-dotenv", "--path", stateRoot, "--state-key-file", keyFile,
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(out, "sealed.local.test") {
		t.Fatalf("list with 0600 state key file failed (%d): out=%s err=%s", code, out, errOut)
	}
	if err := os.Chmod(keyFile, 0o644); err == nil {
		if code, _, _ := runCLI(t, []string{"list", "--no-dotenv", "--path", stateRoot, "--state-key-file", keyFile}, cli.Runtime{}); code == 0 {
			t.Fatal("expected 0644 state key file to be rejected")
		}
	}

	// FileKeyRing directory works for rotatable encryption.
	ringDir := filepath.Join(dir, "keyring")
	if err := os.Mkdir(ringDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ringDir, "k1.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ringDir, "active"), []byte("k1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ringState := filepath.Join(dir, "ring-state")
	code, _, errOut = runCLI(t, []string{
		"run", "--no-dotenv",
		"--path", ringState,
		"--state-keyring-dir", ringDir,
		"--ca", "selfsigned",
		"-d", "ring.local.test",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("run with FileKeyRing failed (%d): %s", code, errOut)
	}
	code, out, errOut = runCLI(t, []string{
		"list", "--no-dotenv", "--path", ringState, "--state-keyring-dir", ringDir,
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(out, "ring.local.test") {
		t.Fatalf("list with FileKeyRing failed (%d): out=%s err=%s", code, out, errOut)
	}
}

func TestRegistrarFailureClosesEncryptedStore(t *testing.T) {
	t.Setenv("TEST_FASTCERT_STATE_KEY", strings.Repeat("ab", 32))
	var captured *fastcert.Manager
	stateRoot := t.TempDir()
	withState(t, filepath.Join(stateRoot, "state"), func(store *file.Store) {
		putState(t, store, fastcert.CollSettings, "default", []byte(`{"config_version":"cfg_fixture"}`))
	})
	code, _, stderr := runCLI(t, []string{
		"list", "--no-dotenv", "--path", stateRoot, "--state-key-env", "TEST_FASTCERT_STATE_KEY",
	}, cli.Runtime{ExtraRegistrar: func(m *fastcert.Manager, _ cli.CLIConfig, _ map[string]string) error {
		captured = m
		return errors.New("registration failed")
	}})
	if code == 0 || captured == nil || !strings.Contains(stderr, "registration failed") {
		t.Fatal("expected registrar failure")
	}
	if _, err := captured.UpdateSettings(t.Context(), fastcert.Settings{DefaultEmail: "check@example.test"}); err == nil || (!errors.Is(err, fastcert.ErrForbidden) && !strings.Contains(err.Error(), "closed")) {
		t.Fatalf("expected closed/read-only store, got %v", err)
	}
}
