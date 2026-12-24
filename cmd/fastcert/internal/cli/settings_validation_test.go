package cli_test

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
)

// Exercise CLI flag parsing and fastconf assembly, not just conversion helpers.
func TestCLIDNSSettingsBoundaries(t *testing.T) {
	maxSec := min(int64(math.MaxInt), int64(math.MaxInt64)/int64(time.Second))
	for _, flag := range []string{"dns.delay", "dns.timeout", "dns.interval"} {
		for _, tc := range []struct {
			raw   string
			valid bool
		}{{"-1s", false}, {"500ms", false}, {"0s", true}, {fmt.Sprintf("%ds", maxSec), true}, {fmt.Sprintf("%ds", maxSec+1), false}} {
			t.Run(flag+"/"+tc.raw, func(t *testing.T) {
				code, _, diag := runCLI(t, []string{"config", "dump", "--no-dotenv", "--path", t.TempDir(), "--" + flag + "=" + tc.raw}, cli.Runtime{})
				if (code == 0) != tc.valid {
					t.Fatalf("code=%d", code)
				}
				if tc.raw == "-1s" && !strings.Contains(diag, flag) {
					t.Fatalf("missing field: %q", diag)
				}
			})
		}
	}
	if code, _, _ := runCLI(t, []string{"run", "--no-dotenv", "--path", t.TempDir(), "--ca", "unsupported", "-d", "check.test"}, cli.Runtime{}); code == 0 {
		t.Fatal("unsupported CA accepted")
	}
}

func TestCLIExplicitZeroResetsStoredDNSTimings(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, value string
		want        [3]int
	}{
		{"first", "17s", [3]int{17, 17, 17}}, {"reset", "0s", [3]int{120, 2, 15}},
	} {
		args := []string{"run", "--path", dir, "--ca", "selfsigned", "-d", tc.name + ".example.test", "--no-dotenv", "--dns.timeout=" + tc.value, "--dns.interval=" + tc.value, "--dns.delay=" + tc.value}
		if code, _, diag := runCLI(t, args, cli.Runtime{}); code != 0 {
			t.Fatal("self-signed fixture run:", diag)
		}
		store, err := fastcert.NewReadOnlyFileStore(filepath.Join(dir, "state"), nil)
		if err != nil {
			t.Fatal(err)
		}
		m, err := fastcert.New(fastcert.WithStore(store))
		if err != nil {
			t.Fatal(err)
		}
		s, err := m.GetSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got := [3]int{s.PropagationTimeoutSeconds, s.PollingIntervalSeconds, s.PropagationDelaySeconds}
		if got != tc.want {
			t.Fatalf("durations after %s: got %v want %v", tc.value, got, tc.want)
		}
	}
}
