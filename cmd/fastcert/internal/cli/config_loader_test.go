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
