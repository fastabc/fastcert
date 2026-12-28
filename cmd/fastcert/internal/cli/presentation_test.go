package cli_test

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
)

func TestOrdinaryCLIProjectionAndReadOnlyState(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	store, err := file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	// Seed a synthetic record directly. New writes reject directory URLs with
	// embedded userinfo, but a diagnostic read must still redact existing ones.
	rec := fastcert.CertificateRecord{ID: "safe", ConfigVersion: "config", IssuanceVersion: "issuance", Domains: []string{"safe.example"}, CA: fastcert.CACustom, CustomDirectoryURL: "https://marker-user:marker-pass@ca.example/marker-path?secret=marker-query", EAB: fastcert.EABConfig{KID: "fixture", HMACKey: "marker-eab"}, Deploy: fastcert.DeployConfig{FullchainFile: "/marker-absolute-deploy"}}
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollCerts, Name: rec.ID}, Data: body}); err != nil {
		t.Fatal(err)
	}
	if _, err = m.UpdateSettings(t.Context(), fastcert.Settings{NetworkStack: fastcert.NetworkStackIPv6Only, DefaultEAB: fastcert.EABConfig{KID: "fixture", HMACKey: "marker-default"}}); err != nil {
		t.Fatal(err)
	}
	op := fastcert.Operation{OperationID: "fixture-run", CertID: "safe", State: fastcert.StateIssueFailed, ErrorDetail: "token=marker-detail https://marker-diag-user:marker-diag-pass@ca.example/path?key=marker-diag-query", Order: fastcert.OrderCheckpoint{Location: "https://ca.example/marker-order", KeyPEM: []byte("marker-key"), CSRDER: []byte("marker-csr")}, ReconcileRequired: true, DNSRecords: []fastcert.PendingDNSRecord{{CleanupStatus: "cleanup_pending", CleanupMode: "manual", CleanupAttempts: 2, CleanupClaim: "marker-claim", CleanupError: "marker-cleanup-error", Value: "marker-dns", Metadata: map[string]string{"secret": "marker-metadata"}}}}
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: op.OperationID}, Data: raw}); err != nil {
		t.Fatal(err)
	}
	settingsKey := objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollSettings, Name: "default"}
	before, err := store.Get(t.Context(), settingsKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Shutdown(t.Context())
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"list", "--json"}, {"inspect", "safe", "--json"}, {"inspect", "safe"}, {"dns", "cred", "list", "--json"}} {
		args = append(args, "--path", dir, "--no-dotenv", "--network-stack", "ipv4_only")
		code, out, stderr := runCLI(t, args, cli.Runtime{})
		if code != 0 {
			t.Fatalf("%v status=%d %s", args, code, stderr)
		}
		markers := []string{"marker-user", "marker-pass", "marker-path", "marker-query", "marker-eab", "marker-default", "marker-absolute-deploy", "marker-detail", "marker-diag-user", "marker-diag-pass", "marker-diag-query", "marker-order", "marker-key", "marker-csr", "marker-dns", "marker-metadata", "marker-claim", "marker-cleanup-error"}
		for _, marker := range markers {
			if strings.Contains(out+stderr, marker) {
				t.Fatalf("ordinary CLI output leaked %s", marker)
			}
		}
		if args[0] == "inspect" && (!strings.Contains(out, "fixture-run") || !strings.Contains(out, "manual_required")) {
			t.Fatal("lost safe history")
		}
	}
	store, err = file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m, err = fastcert.New(fastcert.WithStore(store))
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	after, err := store.Get(t.Context(), settingsKey)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if after.Revision != before.Revision || string(after.Data) != string(before.Data) {
		_ = store.Close()
		t.Fatal("read-only command changed settings")
	}
	rec, err = m.GetCertificateRecord(t.Context(), "safe")
	if err != nil || rec.EAB.HMACKey != "marker-eab" {
		_ = store.Close()
		t.Fatal("read projection mutated stored credentials", err)
	}
	// A failed history read must fail the command, not suppress it.
	if _, err = store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: "fixture-run"}, Data: []byte(`{"operation_id":`)}); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	_ = m.Shutdown(t.Context())
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, []string{"inspect", "safe", "--json", "--path", dir, "--no-dotenv"}, cli.Runtime{})
	if code == 0 || out != "" {
		t.Fatal("corrupt history reported success")
	}
}

func TestRenewSkipsBeforeBindingChallengeListener(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	store, err := file.Open(filepath.Join(dir, "state"), file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Populate a synthetic, still-valid adopted record without invoking external CA.
	rec := fastcert.CertificateRecord{ID: "notdue", ConfigVersion: "config", IssuanceVersion: "issuance", Domains: []string{"notdue.example"}, CA: fastcert.CALetsEncrypt, ChallengeType: fastcert.ChallengeHTTP01, Enabled: true, AutoRenew: true, CurrentGeneration: 1, CurrentInfo: fastcert.CertInfo{DNSNames: []string{"notdue.example"}, Present: true, Valid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}, Status: fastcert.StateAdopted}
	data, _ := json.Marshal(rec)
	if _, err = store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollCerts, Name: rec.ID}, Data: data}); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	code, out, stderr := runCLI(t, []string{"renew", "--path", dir, "--http", "--http.port", listener.Addr().String(), "--no-dotenv", "--json"}, cli.Runtime{})
	if code != 0 || !strings.Contains(out, `"skipped": true`) || strings.Contains(stderr, "listening HTTP-01") {
		t.Fatal("not-due renewal attempted to bind already-used listener", code, stderr)
	}
}

func TestCLIInputFailuresDoNotPrintSuppliedSecrets(t *testing.T) {
	initAllTestProviders(t)
	root := t.TempDir()
	const marker = "synthetic-sensitive-marker"
	cfg := filepath.Join(root, "invalid.yaml")
	if err := os.WriteFile(cfg, []byte("days: "+marker+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"preflight", "--dns.cred", marker},
		{"config", "dump", "--days", marker},
		{"config", "dump", "--config", cfg},
	} {
		code, out, stderr := runCLI(t, append(args, "--no-dotenv", "--path", root), cli.Runtime{})
		if code == 0 || strings.Contains(out+stderr, marker) || !strings.Contains(stderr, "error:") {
			t.Fatalf("unexpected failure diagnostic: status %d", code)
		}
	}
}

func TestDNSAliasesRespectSourcePrecedence(t *testing.T) {
	initAllTestProviders(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "settings.yaml")
	if err := os.WriteFile(cfg, []byte("dns_creds:\n  cf:\n    token: synthetic-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "synthetic-env")
	set := func(flags ...string) (int, string, string) {
		args := []string{"dns", "cred", "set", "fixture", "--dns", "cf", "--config", cfg, "--path", dir, "--no-dotenv", "--json"}
		return runCLI(t, append(args, flags...), cli.Runtime{})
	}
	read := func(want string) {
		t.Helper()
		store, err := file.Open(filepath.Join(dir, "state"), file.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		row, err := store.Get(t.Context(), objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollDNSCreds, Name: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		var rec fastcert.DNSCredentialRecord
		if err := json.Unmarshal(row.Data, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Provider != "cloudflare" || len(rec.Fields) != 1 || rec.Fields["api_token"] != want {
			t.Fatal("wrong canonical overlay")
		}
	}
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{nil, "synthetic-env"},
		{[]string{"--dns.cred", "auth_token=synthetic-cli"}, "synthetic-cli"},
	} {
		code, out, e := set(tc.flags...)
		if code != 0 || strings.Contains(out+e, "synthetic-") {
			t.Fatal("credential set failed or exposed input", code, e)
		}
		read(tc.want)
	}
	t.Setenv("CF_API_TOKEN", "synthetic-conflicting")
	code, out, e := set()
	if code == 0 || strings.Contains(out+e, "synthetic-") {
		t.Fatal("conflicting environment aliases accepted or echoed")
	}
	read("synthetic-cli")
}
