package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/dns/libdns/googleclouddns"
)

func TestGoogleCredentialFileScopeAndLayerPrecedence(t *testing.T) {
	const raw = `{"type":"service_account","project_id":"synthetic-test"}`
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	desc := googleclouddns.Descriptor()
	for _, tc := range []struct {
		name            string
		env, saved, cli map[string]string
		fail            bool
	}{
		{"env-local-file", map[string]string{"credentials_json": path}, nil, nil, false},
		{"stored-raw", map[string]string{"credentials_json": path + "-absent"}, map[string]string{"service_account_json": raw}, nil, false},
		{"stored-path-invalid", nil, map[string]string{"service_account_json": path}, nil, true},
		{"cli-override", nil, map[string]string{"service_account_json": path + "-absent"}, map[string]string{"credentials_json": path}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"gcp_project": "synthetic-test"}
			for key, value := range tc.env {
				env[key] = value
			}
			called := false
			f := wrapDNSFactory(desc, func(fields map[string]string) (fastcert.DNSProvider, error) {
				called = true
				if fields["service_account_json"] != raw {
					t.Fatal("provider did not receive canonical JSON")
				}
				return nil, nil
			}, env, tc.cli)
			_, err := f(tc.saved)
			if tc.fail {
				if err == nil || called {
					t.Fatal("stored file path reached provider")
				}
			} else if err != nil || !called {
				t.Fatal("operator input did not resolve to JSON", err)
			}
		})
	}
}
