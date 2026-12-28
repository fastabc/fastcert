package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	libdnsall "github.com/fastabc/fastcert/dns/libdns/all"
	"github.com/fastabc/fastcert/dns/libdns/azure"
	"github.com/fastabc/fastcert/dns/libdns/googleclouddns"
	"github.com/fastabc/fastcert/dns/libdns/linode"
	"github.com/fastabc/fastcert/dns/libdns/netlify"
	"github.com/fastabc/fastcert/dns/libdns/oraclecloud"
	"github.com/fastabc/fastcert/dns/libdns/route53"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
)

func initAllTestProviders(t *testing.T) {
	t.Helper()
	for _, register := range []func() error{libdnsall.Register, azure.Register, googleclouddns.Register, linode.Register, netlify.Register, oraclecloud.Register, route53.Register} {
		if err := register(); err != nil {
			t.Fatal(err)
		}
	}
}

func runCLI(t *testing.T, args []string, rt cli.Runtime) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rt.Stdout = &stdout
	rt.Stderr = &stderr
	if rt.Version == "" {
		rt.Version = "test"
	}
	code := cli.Execute(context.Background(), args, rt)
	return code, stdout.String(), stderr.String()
}

func TestFastConfFourLayerPrecedenceInterpolationAndRedaction(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()

	// Layer 1: YAML config referencing an interpolated variable from .env.
	cfgPath := filepath.Join(dir, "fastcert.yaml")
	yamlBody := `
email: from-file@example.com
layout: flat
dns:
  provider: cloudflare
  zone: "${DOTENV_ZONE}"
eab:
  kid: file-kid
  hmac_key: file-hmac-secret
`
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Layer 2: .env file using shell `export KEY=VALUE` syntax.
	envPath := filepath.Join(dir, "creds.env")
	dotEnvBody := `
# Shell export format supported natively by fastconf/providers/dotenv
export FASTCERT_EMAIL='from-dotenv@example.com'
export CLOUDFLARE_DNS_API_TOKEN="dotenv-cf-token"
export DOTENV_ZONE=example.com
export ALICLOUD_ACCESS_KEY=ak-from-dotenv
export ALICLOUD_SECRET_KEY=sk-from-dotenv
`
	if err := os.WriteFile(envPath, []byte(dotEnvBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Layer 3: Process environment overrides .env (using t.Setenv).
	t.Setenv("FASTCERT_EMAIL", "from-proc-env@example.com")
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "proc-cf-super-secret")

	// Layer 4: Explicit CLI flag overrides layout, while unset flags keep lower layers.
	code, out, errOut := runCLI(t, []string{
		"config", "dump",
		"--no-dotenv",
		"--config", cfgPath,
		"--env-file", envPath,
		"--layout", "versioned",
		"--format", "json",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("config dump failed (%d): %s", code, errOut)
	}

	if strings.Contains(out, "proc-cf-super-secret") || strings.Contains(out, "sk-from-dotenv") || strings.Contains(out, "file-hmac-secret") {
		t.Fatalf("secrets leaked in redacted config dump:\n%s", out)
	}
	var dumped map[string]any
	if err := json.Unmarshal([]byte(out), &dumped); err != nil {
		t.Fatalf("parse json dump: %v\n%s", err, out)
	}
	if dumped["email"] != "from-proc-env@example.com" {
		t.Fatalf("expected process env email, got %v", dumped["email"])
	}
	if dumped["layout"] != "versioned" {
		t.Fatalf("expected CLI flag layout=versioned, got %v", dumped["layout"])
	}
	dnsMap := dumped["dns"].(map[string]any)
	if dnsMap["zone"] != "example.com" {
		t.Fatalf("expected interpolated zone from .env, got %v", dnsMap["zone"])
	}
	credsMap := dumped["dns_creds"].(map[string]any)
	cfMap := credsMap["cloudflare"].(map[string]any)
	if cfMap["api_token"] != "***REDACTED***" {
		t.Fatalf("expected redacted cloudflare token, got %v", cfMap["api_token"])
	}

	// Unredacted dump confirms process env won over .env and .env populated alidns.
	code, unred, errOut := runCLI(t, []string{
		"config", "dump",
		"--no-dotenv",
		"--config", cfgPath,
		"--env-file", envPath,
		"--format", "json",
		"--unredacted",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("unredacted config dump failed (%d): %s", code, errOut)
	}
	if !strings.Contains(unred, "proc-cf-super-secret") || !strings.Contains(unred, "sk-from-dotenv") {
		t.Fatalf("expected resolved secrets in unredacted dump:\n%s", unred)
	}

	// Explain shows provenance while still redacting secrets.
	code, explainOut, errOut := runCLI(t, []string{
		"config", "explain", "dns_creds.cloudflare.api_token",
		"--no-dotenv",
		"--config", cfgPath,
		"--env-file", envPath,
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("config explain failed (%d): %s", code, errOut)
	}
	if strings.Contains(explainOut, "proc-cf-super-secret") || !strings.Contains(explainOut, "***REDACTED***") {
		t.Fatalf("expected redacted provenance in explain:\n%s", explainOut)
	}
}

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
	store, err := file.Open(filepath.Join(stateRoot, "state"), file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(t.Context(), objstore.Object{
		Key:  objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollSettings, Name: "default"},
		Data: []byte(`{"config_version":"cfg_fixture"}`),
	}); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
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

func TestDNSCommandsCredentialsAndPreflight(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	stateRoot := filepath.Join(dir, "dns")
	envPath := filepath.Join(dir, "cf.env")
	if err := os.WriteFile(envPath, []byte("export CLOUDFLARE_DNS_API_TOKEN=test-cf-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// dns env prints export template
	code, tplOut, errOut := runCLI(t, []string{"dns", "env", "alidns", "--no-dotenv"}, cli.Runtime{})
	if code != 0 || !strings.Contains(tplOut, "export ALICLOUD_ACCESS_KEY=") || !strings.Contains(tplOut, "export FASTCERT_DNS__PROVIDER='alidns'") {
		t.Fatalf("dns env alidns unexpected (%d): out=%s err=%s", code, tplOut, errOut)
	}

	// dns info works with alias ("cf" -> cloudflare) and cloud providers ("route53")
	code, infoOut, errOut := runCLI(t, []string{"dns", "info", "cf", "--no-dotenv"}, cli.Runtime{})
	if code != 0 || !strings.Contains(infoOut, "CLOUDFLARE_DNS_API_TOKEN") {
		t.Fatalf("dns info cf failed (%d): out=%s err=%s", code, infoOut, errOut)
	}
	code, r53Out, errOut := runCLI(t, []string{"dns", "info", "route53", "--no-dotenv"}, cli.Runtime{})
	if code != 0 || !strings.Contains(r53Out, "AWS_ACCESS_KEY_ID") {
		t.Fatalf("dns info route53 failed (%d): out=%s err=%s", code, r53Out, errOut)
	}

	// Save credential from .env into local state store, list, run preflight, then delete.
	code, _, errOut = runCLI(t, []string{
		"dns", "cred", "set", "cf-main",
		"--no-dotenv", "--path", stateRoot, "--env-file", envPath, "--dns", "cloudflare",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("dns cred set failed (%d): %s", code, errOut)
	}
	code, credList, errOut := runCLI(t, []string{
		"dns", "cred", "list", "--no-dotenv", "--path", stateRoot,
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(credList, "cf-main") {
		t.Fatalf("dns cred list failed (%d): out=%s err=%s", code, credList, errOut)
	}
	code, preOut, errOut := runCLI(t, []string{
		"preflight", "--no-dotenv", "--path", stateRoot,
		"-d", "example.com", "-d", "*.example.com",
		"--dns", "cloudflare", "--dns.cred-id", "cf-main",
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(preOut, "dns_credentials") {
		t.Fatalf("preflight failed (%d): out=%s err=%s", code, preOut, errOut)
	}

	// Preflight fails cleanly when DNS credentials are missing.
	code, _, _ = runCLI(t, []string{
		"preflight", "--no-dotenv", "--path", stateRoot,
		"-d", "*.example.com", "--dns", "cloudflare",
	}, cli.Runtime{Getenv: func(string) (string, bool) { return "", false }})
	if code == 0 {
		t.Fatal("expected preflight to fail when cloudflare credentials are missing")
	}

	// Delete stored credential.
	code, _, errOut = runCLI(t, []string{
		"dns", "cred", "rm", "cf-main", "--no-dotenv", "--path", stateRoot,
	}, cli.Runtime{})
	if code != 0 {
		t.Fatalf("dns cred rm failed (%d): %s", code, errOut)
	}

	// Config template export format works.
	code, expTpl, errOut := runCLI(t, []string{"config", "template", "--format", "export", "--no-dotenv"}, cli.Runtime{})
	if code != 0 || !strings.Contains(expTpl, "export FASTCERT_LAYOUT=lego") {
		t.Fatalf("config template export failed (%d): out=%s err=%s", code, expTpl, errOut)
	}
}

func TestShellQuoteSafety(t *testing.T) {
	got := cli.ShellQuote("a'b $HOME `id` \"x\"\ny")
	want := `'a'\''b $HOME ` + "`id`" + ` "x"` + "\ny'"
	if got != want {
		t.Fatalf("ShellQuote mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestGoogleCloudDNSFileCredentialFromDotEnv(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	saFile := filepath.Join(dir, "gcp-sa.json")
	if err := os.WriteFile(saFile, []byte(`{"type":"service_account","project_id":"demo-proj"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "gcp.env")
	dotEnv := "export GOOGLE_CLOUD_PROJECT=demo-proj\nexport GOOGLE_APPLICATION_CREDENTIALS=" + saFile + "\n"
	if err := os.WriteFile(envPath, []byte(dotEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	// Preflight instantiates the googleclouddns provider, which reads saFile via normalizeProviderCreds.
	code, out, errOut := runCLI(t, []string{
		"preflight", "--no-dotenv",
		"--path", filepath.Join(dir, "state"),
		"--env-file", envPath,
		"-d", "*.gcp.example.com",
		"--dns", "googleclouddns",
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(out, "dns_credentials") {
		t.Fatalf("gcp preflight from .env failed (%d): out=%s err=%s", code, out, errOut)
	}
	// Saving via the CLI materializes operator-provided JSON before persisting.
	code, _, _ = runCLI(t, []string{
		"dns", "cred", "set", "gcp-fixture", "--no-dotenv",
		"--path", filepath.Join(dir, "state"), "--env-file", envPath,
		"--dns", "googleclouddns",
	}, cli.Runtime{})
	if code != 0 {
		t.Fatal("failed to save normalized Google Cloud DNS credential")
	}
	store, err := file.Open(filepath.Join(dir, "state", "state"), file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	row, err := store.Get(t.Context(), objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollDNSCreds, Name: "gcp-fixture"})
	_ = store.Close()
	if err != nil {
		t.Fatal(err)
	}
	var saved fastcert.DNSCredentialRecord
	if err := json.Unmarshal(row.Data, &saved); err != nil || saved.Fields["service_account_json"] != `{"type":"service_account","project_id":"demo-proj"}` {
		t.Fatal("saved provider credential is not the canonical JSON content")
	}
	// World-readable service account JSON must be rejected.
	if err := os.Chmod(saFile, 0o644); err == nil {
		if code, _, _ := runCLI(t, []string{
			"preflight", "--no-dotenv",
			"--path", filepath.Join(dir, "state2"),
			"--env-file", envPath,
			"-d", "*.gcp.example.com",
			"--dns", "googleclouddns",
		}, cli.Runtime{}); code == 0 {
			t.Fatal("expected 0644 gcp service-account file to be rejected")
		}
	}
}

func TestManualDNSProviderPreflightAndConfigTemplate(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	code, out, errOut := runCLI(t, []string{
		"preflight", "--no-dotenv",
		"--path", filepath.Join(dir, "state"),
		"-d", "*.manual.example.com",
		"--dns", "manual",
	}, cli.Runtime{Stdin: strings.NewReader("\n")})
	if code != 0 || !strings.Contains(out, "dns_credentials") {
		t.Fatalf("manual preflight failed (%d): out=%s err=%s", code, out, errOut)
	}

	code, yamlTpl, errOut := runCLI(t, []string{"config", "template", "--format", "yaml", "--no-dotenv"}, cli.Runtime{})
	if code != 0 || !strings.Contains(yamlTpl, "layout: lego") {
		t.Fatalf("config template yaml failed (%d): out=%s err=%s", code, yamlTpl, errOut)
	}
}
