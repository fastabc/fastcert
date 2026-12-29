package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/libdns/azure"
	"github.com/fastabc/fastcert/dns/libdns/googleclouddns"
	"github.com/fastabc/fastcert/dns/libdns/linode"
	"github.com/fastabc/fastcert/dns/libdns/netlify"
	"github.com/fastabc/fastcert/dns/libdns/oraclecloud"
	"github.com/fastabc/fastcert/dns/libdns/route53"
	"github.com/libdns/libdns"
)

// Hosts can wire a cloud provider directly via Descriptor and New instead
// of using the aggregate registry. They must receive the same zone guidance.
func TestCloudDNSDescriptorsAutoZone(t *testing.T) {
	for _, desc := range []fastcert.DNSProviderDescriptor{
		azure.Descriptor(), googleclouddns.Descriptor(), linode.Descriptor(),
		netlify.Descriptor(), oraclecloud.Descriptor(), route53.Descriptor(),
	} {
		if !desc.RequiresZone || !desc.AutoZone {
			t.Errorf("%s: standalone descriptor omits automatic zone discovery", desc.Name)
		}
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
	if code != 0 || !strings.Contains(infoOut, "CLOUDFLARE_DNS_API_TOKEN") || !strings.Contains(infoOut, "DNS Zone:     auto-discovered (optional --dns.zone override)") {
		t.Fatalf("dns info cf failed (%d): out=%s err=%s", code, infoOut, errOut)
	}
	code, infoJSON, errOut := runCLI(t, []string{"dns", "info", "cf", "--no-dotenv", "--json"}, cli.Runtime{})
	var info struct {
		Descriptor fastcert.DNSProviderDescriptor `json:"descriptor"`
	}
	if err := json.Unmarshal([]byte(infoJSON), &info); code != 0 || err != nil || !info.Descriptor.AutoZone || !info.Descriptor.RequiresZone {
		t.Fatalf("dns info cf JSON lost zone capabilities: code=%d err=%v %s", code, err, errOut)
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
	// Explicit overrides still reject a zone that does not contain the owner.
	code, wrongZoneOut, _ := runCLI(t, []string{
		"preflight", "--no-dotenv", "--path", stateRoot,
		"-d", "example.com", "-d", "*.example.com",
		"--dns", "cloudflare", "--dns.cred-id", "cf-main", "--dns.zone", "wrong.test",
	}, cli.Runtime{})
	if code == 0 || !strings.Contains(wrongZoneOut, "dns_zone") {
		t.Fatalf("expected preflight to reject an unrelated explicit zone (%d): out=%s", code, wrongZoneOut)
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

// Preflight must never make a DNS write; only the injected resolver may be
// used by the real libdns bridge in this isolated consumer fixture.
type preflightDNSDriver struct{ t *testing.T }

func (d preflightDNSDriver) AppendRecords(context.Context, string, []libdns.Record) ([]libdns.Record, error) {
	d.t.Fatal("preflight attempted DNS publication")
	return nil, nil
}
func (d preflightDNSDriver) DeleteRecords(context.Context, string, []libdns.Record) ([]libdns.Record, error) {
	d.t.Fatal("preflight attempted DNS cleanup")
	return nil, nil
}

func TestDNSPreflightZoneDiscovery(t *testing.T) {
	const provider = "fixture-zone"
	const discoveredZone = "service.example.test"
	const explicitZone = "example.test"
	const owner = "_acme-challenge.app.service.example.test."
	for _, tc := range []struct {
		name        string
		auto        bool
		explicit    string
		unavailable bool
		wantZone    string
		wantCalls   int
	}{
		{name: "discovered", auto: true, wantZone: discoveredZone, wantCalls: 1},
		{name: "override", auto: true, explicit: explicitZone, wantZone: explicitZone},
		{name: "discovery-failed", auto: true, unavailable: true, wantCalls: 1},
		{name: "custom-requires-zone"},
		{name: "custom-explicit", explicit: explicitZone, wantZone: explicitZone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			rt := cli.Runtime{
				Getenv: func(string) (string, bool) { return "", false },
				ExtraRegistrar: func(m *fastcert.Manager, _ cli.CLIConfig, _ map[string]string) error {
					desc := fastcert.DNSProviderDescriptor{Name: provider, RequiresZone: true, AutoZone: tc.auto}
					return m.RegisterDNSProvider(desc, func(map[string]string) (fastcert.DNSProvider, error) {
						return clibdns.NewProvider(preflightDNSDriver{t}, clibdns.WithZoneResolver(func(ctx context.Context, fqdn string) (string, error) {
							calls++
							if fqdn != owner || ctx.Err() != nil {
								t.Fatalf("unexpected resolver target: %q, err=%v", fqdn, ctx.Err())
							}
							if tc.unavailable {
								return "", errors.New("fixture resolver unavailable")
							}
							return discoveredZone + ".", nil
						}))
					})
				},
			}
			args := []string{"preflight", "--json", "--no-dotenv", "--path", t.TempDir(), "-d", "app.service.example.test", "--dns", provider}
			if tc.explicit != "" {
				args = append(args, "--dns.zone", tc.explicit)
			}
			code, out, errOut := runCLI(t, args, rt)
			if (code == 0) != (tc.wantZone != "") || calls != tc.wantCalls {
				t.Fatalf("unexpected preflight code=%d calls=%d: %s %s", code, calls, out, errOut)
			}
			var items []fastcert.PreflightItem
			if err := json.Unmarshal([]byte(out), &items); err != nil {
				t.Fatal(err)
			}
			for _, item := range items {
				if item.Check == "dns_zone" {
					if tc.wantZone == "" {
						if item.Status != fastcert.PreflightStatusError {
							t.Fatal("unsafe zone was not rejected")
						}
					} else {
						if item.Status != fastcert.PreflightStatusOK || !strings.Contains(item.Detail, tc.wantZone) {
							t.Fatalf("preflight failed to report zone %s: %+v", tc.wantZone, item)
						}
						want := fastcert.DNSZoneResult{Identifier: "app.service.example.test", Zone: tc.wantZone, EffectiveFQDN: owner}
						if len(item.DNSZones) != 1 || item.DNSZones[0] != want {
							t.Fatal("incorrect structured preflight route", item.DNSZones)
						}
						// Re-run successful cases with human-readable output.
						calls = 0
						args = append([]string{args[0]}, args[2:]...)
						code, text, errOut := runCLI(t, args, rt)
						if code != 0 || calls != tc.wantCalls || !strings.Contains(text, tc.wantZone) {
							t.Fatalf("text preflight omitted selected zone: code=%d calls=%d %s %s", code, calls, text, errOut)
						}
					}
					return
				}
			}
			t.Fatal("preflight omitted its DNS zone check")
		})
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
