package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
)

func TestExplicitConfigSourcesMustBeRegularFiles(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing.yaml")
	for _, tc := range []struct {
		kind, env string
		flags     []string
	}{
		{"config", "", []string{"--config", missing}},
		{"env", "", []string{"--env-file", missing}},
		{"config", "FASTCERT_CONFIG", nil},
		{"env", "FASTCERT_ENV_FILE", nil},
	} {
		t.Run(strings.Join([]string{tc.kind, tc.env}, "/"), func(t *testing.T) {
			for _, path := range []string{missing, root} {
				t.Setenv("FASTCERT_CONFIG", "")
				t.Setenv("FASTCERT_ENV_FILE", "")
				var flags []string
				if tc.env == "" {
					flags = []string{tc.flags[0], path}
				} else {
					t.Setenv(tc.env, path)
				}
				args := append([]string{"config", "dump", "--no-dotenv", "--path", root}, flags...)
				code, _, diag := runCLI(t, args, cli.Runtime{})
				if code == 0 || !strings.Contains(diag, tc.kind+" file") {
					t.Fatalf("invalid explicit file accepted: code=%d, diagnostic=%q", code, diag)
				}
			}
		})
	}
}

func TestFastConfDirectoryDiscoveryDisabled(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("FASTCERT_CONFIG", filepath.Join(root, "missing.yaml"))
	t.Setenv("FASTCERT_ENV_FILE", "")
	t.Setenv("FASTCERT_EMAIL", "")
	discovery := filepath.Join(root, "conf.d", "base")
	if err := os.MkdirAll(discovery, 0o700); err != nil {
		t.Fatal(err)
	}
	// Would fail typed decoding if FastConf's unrelated directory discovery ran.
	if err := os.WriteFile(filepath.Join(discovery, "unrelated.yaml"), []byte("days: not-a-number\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "selected.yaml")
	if err := os.WriteFile(cfg, []byte("days: 17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicit flag wins over FASTCERT_CONFIG, and .env auto-discovery is optional.
	code, out, diag := runCLI(t, []string{"config", "dump", "--config", cfg, "--path", root, "--format", "json"}, cli.Runtime{})
	var data struct{ Days int }
	if err := json.Unmarshal([]byte(out), &data); code != 0 || err != nil || data.Days != 17 {
		t.Fatalf("selected config not isolated: status=%d diagnostic=%q", code, diag)
	}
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

func TestConfigTemplateFormats(t *testing.T) {
	for _, tc := range []struct{ format, want string }{
		{"export", "export FASTCERT_LAYOUT=lego"},
		{"yaml", "layout: lego"},
	} {
		code, out, errOut := runCLI(t, []string{"config", "template", "--format", tc.format, "--no-dotenv"}, cli.Runtime{})
		if code != 0 || !strings.Contains(out, tc.want) {
			t.Fatalf("config template %s failed (%d): out=%s err=%s", tc.format, code, out, errOut)
		}
	}
}
