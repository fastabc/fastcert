package cli_test

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	"github.com/fastabc/fastkit/objstore/file"
)

func TestSelfSignedLifecycleDefaultLegoAndAlternateLayouts(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	stateRoot := filepath.Join(dir, "work")

	// 1. Default layout is `lego`; also test lego-style flag order (flags before `run`).
	code, out, errOut := runCLI(t, []string{
		"--no-dotenv",
		"--path", stateRoot,
		"--ca", "selfsigned",
		"-d", "app.local.test",
		"-d", "*.app.local.test",
		"-d", "127.0.0.1", // IP literal passed via -d is auto-classified into IPs
		"run",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("selfsigned run failed (%d): stdout=%s stderr=%s", code, out, errOut)
	}

	certPath := filepath.Join(stateRoot, "certificates", "app.local.test.crt")
	keyPath := filepath.Join(stateRoot, "certificates", "app.local.test.key")
	metaPath := filepath.Join(stateRoot, "certificates", "app.local.test.json")

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("expected default lego cert at %s: %v", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("expected default lego key at %s: %v", keyPath, err)
	}
	if st, err := os.Stat(keyPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on private key, got %v (err=%v)", st.Mode().Perm(), err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("exported lego keypair invalid: %v", err)
	}
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("expected lego metadata file %s: %v", metaPath, err)
	}

	// 2. Shell export output via `fastcert env`.
	code, envOut, errOut := runCLI(t, []string{
		"env", "app.local.test", "--no-dotenv", "--path", stateRoot,
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("env command failed (%d): %s", code, errOut)
	}
	if !strings.Contains(envOut, "export FASTCERT_CERT=") || !strings.Contains(envOut, certPath) || !strings.Contains(envOut, "export FASTCERT_KEY=") {
		t.Fatalf("unexpected env export output:\n%s", envOut)
	}

	// 3. Export to flat and versioned layouts.
	flatDir := filepath.Join(dir, "flat-out")
	code, _, errOut = runCLI(t, []string{
		"export", "app.local.test", "--no-dotenv", "--path", stateRoot, "--out", flatDir, "--layout", "flat",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("flat export failed (%d): %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(flatDir, "app.local.test", "fullchain.pem")); err != nil {
		t.Fatalf("expected flat fullchain.pem: %v", err)
	}

	verDir := filepath.Join(dir, "ver-out")
	code, _, errOut = runCLI(t, []string{
		"export", "app.local.test", "--no-dotenv", "--path", stateRoot, "--out", verDir, "--layout", "versioned",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("versioned export failed (%d): %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(verDir, "app.local.test", "current", "privkey.pem")); err != nil {
		t.Fatalf("expected versioned current/privkey.pem: %v", err)
	}

	// 4. List & Inspect.
	code, listOut, errOut := runCLI(t, []string{"list", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code != 0 || !strings.Contains(listOut, "app.local.test") {
		t.Fatalf("list failed (%d): out=%s err=%s", code, listOut, errOut)
	}
	code, inspectOut, errOut := runCLI(t, []string{"inspect", "app.local.test", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code != 0 || !strings.Contains(inspectOut, "generation 1") {
		t.Fatalf("inspect failed (%d): out=%s err=%s", code, inspectOut, errOut)
	}

	// 5. Renew skips when valid, forces when --force is passed.
	code, skipOut, errOut := runCLI(t, []string{"renew", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code != 0 || !strings.Contains(skipOut, "SKIP") {
		t.Fatalf("expected renew SKIP (%d): out=%s err=%s", code, skipOut, errOut)
	}
	code, forceOut, errOut := runCLI(t, []string{"renew", "app.local.test", "--force", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code != 0 || !strings.Contains(forceOut, "gen=2") {
		t.Fatalf("expected forced renew gen=2 (%d): out=%s err=%s", code, forceOut, errOut)
	}

	// 6. Archived versions & monotonic rollback.
	code, verOut, errOut := runCLI(t, []string{"versions", "app.local.test", "--no-dotenv", "--path", stateRoot, "--json"}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("versions failed (%d): out=%s err=%s", code, verOut, errOut)
	}
	var vers []struct {
		Generation uint64 `json:"generation"`
		Current    bool   `json:"current"`
		Info       struct {
			SHA256Fingerprint string `json:"sha256_fingerprint"`
		} `json:"info"`
	}
	if err := json.Unmarshal([]byte(verOut), &vers); err != nil || len(vers) != 2 || vers[0].Generation != 2 || !vers[0].Current || vers[1].Generation != 1 {
		t.Fatalf("unexpected versions output: %s err=%v", verOut, err)
	}
	gen1FP := vers[1].Info.SHA256Fingerprint

	code, rbOut, errOut := runCLI(t, []string{"rollback", "app.local.test", "1", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code != 0 || !strings.Contains(rbOut, "1 -> 3") {
		t.Fatalf("rollback failed (%d): out=%s err=%s", code, rbOut, errOut)
	}
	rolledCertPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	rolledInfo, err := fastcert.InspectPEMBytes(rolledCertPEM, fastcert.CertificateBundle{}.Info.NotBefore)
	if err != nil || !strings.EqualFold(rolledInfo.SHA256Fingerprint, gen1FP) {
		t.Fatalf("rollback did not export gen1 certificate: got=%s want=%s err=%v", rolledInfo.SHA256Fingerprint, gen1FP, err)
	}

	// 7. Read-only list/versions/export succeed while an active writer holds file.Open lock.
	activeWriter, err := file.Open(filepath.Join(stateRoot, "state"), file.Options{})
	if err != nil {
		t.Fatalf("open active writer: %v", err)
	}
	defer activeWriter.Close()
	concurrentOut := filepath.Join(dir, "concurrent-export")
	for _, args := range [][]string{
		{"list", "--no-dotenv", "--path", stateRoot},
		{"versions", "app.local.test", "--no-dotenv", "--path", stateRoot},
		{"export", "app.local.test", "--no-dotenv", "--path", stateRoot, "--out", concurrentOut, "--layout", "flat"},
	} {
		if code, _, errOut := runCLI(t, args, cli.Runtime{}); code != 0 {
			t.Fatalf("read-only %v failed while writer held lock (%d): %s", args, code, errOut)
		}
	}

	// 8. A successfully adopted run is not resettable.
	_ = activeWriter.Close()
	code, _, errOut = runCLI(t, []string{"reset", "app.local.test", "--no-dotenv", "--path", stateRoot}, cli.Runtime{})
	if code == 0 {
		t.Fatal("successful run must not reset", errOut)
	}
}

func TestShellQuoteSafety(t *testing.T) {
	got := cli.ShellQuote("a'b $HOME `id` \"x\"\ny")
	want := `'a'\''b $HOME ` + "`id`" + ` "x"` + "\ny'"
	if got != want {
		t.Fatalf("ShellQuote mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}
