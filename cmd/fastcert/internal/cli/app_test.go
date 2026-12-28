package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
)

func TestInvalidCommandOperandsFailBeforeStateCreation(t *testing.T) {
	for _, tc := range [][]string{
		{"unexpected", "run", "--ca", "selfsigned", "-d", "test.example.test"},
		{"run", "unexpected", "--ca", "selfsigned", "-d", "test.example.test"},
		{"reset", "fixture", "extra"},
		{"renew", "fixture", "fixture", "--force"},
		{"renew", "--id", "fixture", "another"},
		{"dns", "cred", "rm", "fixture", "extra"},
		{"dns", "cred", "set"},
		{"dns", "cred", "typo"},
		{"config", "template", "unexpected"},
	} {
		t.Run(strings.Join(tc, " "), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state-root")
			args := append([]string{"--no-dotenv", "--path", root}, tc...)
			code, _, diag := runCLI(t, args, cli.Runtime{})
			if code == 0 || !strings.Contains(diag, "fastcert help") && !strings.Contains(diag, "renew") {
				t.Fatal("malformed invocation was not rejected at syntax validation")
			}
			if _, err := os.Stat(root); !os.IsNotExist(err) {
				t.Fatal("malformed invocation created state")
			}
		})
	}
}

func TestHelpAfterGlobalFlags(t *testing.T) {
	for _, args := range [][]string{{"--no-dotenv", "--help", "run"}, {"--no-dotenv", "--help"}} {
		code, out, diag := runCLI(t, args, cli.Runtime{})
		if code != 0 || !strings.Contains(out, "Commands:") {
			t.Fatalf("help not shown after flags: %d, %s", code, diag)
		}
	}
}
