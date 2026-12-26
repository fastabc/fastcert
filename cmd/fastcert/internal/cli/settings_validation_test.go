package cli_test

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/objstore/file"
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
		store, err := file.OpenReadOnly(filepath.Join(dir, "state"), file.ReadOnlyOptions{Owner: fsx.OwnerCurrentUser})
		if err != nil {
			t.Fatal(err)
		}
		m, err := fastcert.New(fastcert.WithStore(store))
		if err != nil {
			_ = store.Close()
			t.Fatal(err)
		}
		s, err := m.GetSettings(t.Context())
		_ = m.Shutdown(t.Context())
		_ = store.Close()
		if err != nil {
			t.Fatal(err)
		}
		got := [3]int{s.PropagationTimeoutSeconds, s.PollingIntervalSeconds, s.PropagationDelaySeconds}
		if got != tc.want {
			t.Fatalf("durations after %s: got %v want %v", tc.value, got, tc.want)
		}
	}
}

// Issue/renew defaults in the CLI schema are not an explicit request to replace
// settings that a previous issuing CLI invocation or embedded host persisted.
func TestCLIPreservesOmittedSettingsAndResetsExplicitFields(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := file.Open(filepath.Join(dir, "state"), file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	before, err := mgr.UpdateSettings(t.Context(), fastcert.Settings{
		NetworkStack:              fastcert.NetworkStackIPv4Only,
		PropagationMode:           fastcert.DNSPropagationDelayOnly,
		PropagationTimeoutSeconds: 91, PollingIntervalSeconds: 7, PropagationDelaySeconds: 23,
		RecursiveNameservers: []string{"192.0.2.53"},
	})
	_ = mgr.Shutdown(t.Context())
	if cerr := store.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil {
		t.Fatal(err)
	}
	get := func() fastcert.Settings {
		t.Helper()
		st, err := file.OpenReadOnly(filepath.Join(dir, "state"), file.ReadOnlyOptions{Owner: fsx.OwnerCurrentUser})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		m, err := fastcert.New(fastcert.WithStore(st))
		if err != nil {
			t.Fatal(err)
		}
		defer m.Shutdown(t.Context())
		s, err := m.GetSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	run := func(cmd, id string, settings ...string) {
		t.Helper()
		args := []string{cmd, "--path", dir, "--config", config, "--no-dotenv", "--quiet"}
		if cmd == "run" {
			args = append(args, "--ca", "selfsigned", "-d", id)
		} else {
			args = append(args, id)
		}
		args = append(args, settings...)
		if code, _, diag := runCLI(t, args, cli.Runtime{}); code != 0 {
			t.Fatal("CLI:", diag)
		}
	}
	run("run", "preserve.test")
	if got := get(); !reflect.DeepEqual(got, before) {
		t.Fatalf("implicit CLI config changed persisted settings: got DNS timing %d/%d/%d stack %s mode %s", got.PropagationTimeoutSeconds, got.PollingIntervalSeconds, got.PropagationDelaySeconds, got.NetworkStack, got.PropagationMode)
	}
	run("renew", "preserve.test", "--force")
	if got := get(); !reflect.DeepEqual(got, before) {
		t.Fatal("implicit renewal changed persisted config or version")
	}
	// Explicit zero and auto reset only the named fields. Empty resolver list
	// is an explicit request to return to the system resolver.
	if err := os.WriteFile(config, []byte(`{"dns":{"resolvers":[]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	run("run", "reset-only.test", "--dns.delay=0s", "--network-stack=auto")
	got := get()
	if got.NetworkStack != fastcert.NetworkStackAuto || got.PropagationMode != fastcert.DNSPropagationDelayOnly ||
		got.PropagationTimeoutSeconds != 91 || got.PollingIntervalSeconds != 7 || got.PropagationDelaySeconds != 15 ||
		len(got.RecursiveNameservers) != 0 || got.ConfigVersion == before.ConfigVersion {
		t.Fatalf("explicit resets failed; timing %d/%d/%d stack %s mode %s resolvers %d", got.PropagationTimeoutSeconds, got.PollingIntervalSeconds, got.PropagationDelaySeconds, got.NetworkStack, got.PropagationMode, len(got.RecursiveNameservers))
	}
}

func TestCLIRenewLeadUsesExplicitConfigLayers(t *testing.T) {
	for _, layer := range []string{"default", "file", "dotenv", "env", "flag"} {
		t.Run(layer, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "fixture.json")
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			start := time.Now().UTC().Add(-300 * 24 * time.Hour)
			initial := cli.Runtime{ExtraOptions: []fastcert.Option{fastcert.WithClock(func() time.Time { return start })}}
			base := []string{"--path", dir, "--config", path, "--no-dotenv", "--json", "--quiet"}
			args := append([]string{"run", "--ca", "selfsigned", "--days", "30", "-d", "renew.test"}, base...)
			if code, _, diag := runCLI(t, args, initial); code != 0 {
				t.Fatal("issue fixture:", diag)
			}
			args = append([]string{"renew", "renew.test"}, base...)
			switch layer {
			case "file":
				if err := os.WriteFile(path, []byte(`{"days":90}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "dotenv":
				envPath := filepath.Join(dir, "fixture.env")
				if err := os.WriteFile(envPath, []byte("FASTCERT_DAYS=90\n"), 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--env-file", envPath)
			case "env":
				t.Setenv("FASTCERT_DAYS", "90")
			case "flag":
				args = append(args, "--days", "90")
			}
			code, out, diag := runCLI(t, args, cli.Runtime{})
			if code != 0 {
				t.Fatal("renew fixture:", diag)
			}
			var result []struct {
				Renewed    bool   `json:"renewed"`
				Skipped    bool   `json:"skipped"`
				Generation uint64 `json:"generation"`
			}
			if err := json.Unmarshal([]byte(out), &result); err != nil || len(result) != 1 {
				t.Fatal("invalid CLI result", err)
			}
			if layer == "default" {
				if !result[0].Skipped || result[0].Generation != 1 {
					t.Fatal("omitted days ignored persisted renewal lead")
				}
			} else if !result[0].Renewed || result[0].Generation != 2 {
				t.Fatal("explicit lead from " + layer + " did not drive renewal")
			}
		})
	}
}

func TestCLIPreflightChecksConfiguredKeyAndProfile(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
		want  bool
	}{
		{"key-alias", []string{"--key-type", "p384"}, true},
		{"bad-key", []string{"--key-type", "fixture-invalid"}, false},
		{"bad-profile", []string{"--profile", "fixture profile"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"preflight", "--ca", "selfsigned", "-d", "preflight.test", "--path", dir, "--no-dotenv"}
			args = append(args, tc.flags...)
			if code, _, _ := runCLI(t, args, cli.Runtime{}); (code == 0) != tc.want {
				t.Fatal("preflight did not apply the configured issue fields")
			}
			if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
				t.Fatal("preflight created state")
			}
		})
	}
}
