package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
)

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
	if code != 0 || !strings.Contains(infoOut, "CLOUDFLARE_DNS_API_TOKEN") || !strings.Contains(infoOut, "DNS Zone:     required (--dns.zone)") {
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
	// Preflight fails cleanly when libdns explicit --dns.zone is omitted.
	code, missingZoneOut, _ := runCLI(t, []string{
		"preflight", "--no-dotenv", "--path", stateRoot,
		"-d", "example.com", "-d", "*.example.com",
		"--dns", "cloudflare", "--dns.cred-id", "cf-main",
	}, cli.Runtime{})
	if code == 0 || !strings.Contains(missingZoneOut, "dns_zone") || !strings.Contains(missingZoneOut, "explicit DNS zone is required") {
		t.Fatalf("expected preflight to fail without --dns.zone (%d): out=%s", code, missingZoneOut)
	}
	code, preOut, errOut := runCLI(t, []string{
		"preflight", "--no-dotenv", "--path", stateRoot,
		"-d", "example.com", "-d", "*.example.com",
		"--dns", "cloudflare", "--dns.cred-id", "cf-main", "--dns.zone", "example.com",
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(preOut, "dns_credentials") || !strings.Contains(preOut, "dns_zone") {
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
		"--dns", "googleclouddns", "--dns.zone", "example.com",
	}, cli.Runtime{})
	if code != 0 || !strings.Contains(out, "dns_credentials") || !strings.Contains(out, "dns_zone") {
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
	saved := readDNSCred(t, filepath.Join(dir, "state", "state"), "gcp-fixture")
	if saved.Fields["service_account_json"] != `{"type":"service_account","project_id":"demo-proj"}` {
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

func TestManualDNSProviderPreflight(t *testing.T) {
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
}
