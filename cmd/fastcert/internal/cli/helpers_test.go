package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/fastabc/fastkit/fsx"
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

func stateKey(kind, name string) objstore.Key {
	return objstore.Key{Scope: objstore.DefaultScope, Kind: kind, Name: name}
}

// withState opens the writable CLI state store under stateDir for fn and
// closes it afterwards, so the CLI under test can take the writer lock.
func withState(t *testing.T, stateDir string, fn func(*file.Store)) {
	t.Helper()
	store, err := file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = store.Close()
		}
	}()
	fn(store)
	closed = true
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

// putState writes v as a JSON row, or writes raw bytes unchanged.
func putState(t *testing.T, store *file.Store, kind, name string, v any) {
	t.Helper()
	data, ok := v.([]byte)
	if !ok {
		var err error
		if data, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Put(t.Context(), objstore.Object{Key: stateKey(kind, name), Data: data}); err != nil {
		t.Fatal(err)
	}
}

// newStateManager opens a Manager over store; shut it down before closing store.
func newStateManager(t *testing.T, store objstore.Store) *fastcert.Manager {
	t.Helper()
	m, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func readSettings(t *testing.T, stateDir string) fastcert.Settings {
	t.Helper()
	store, err := file.OpenReadOnly(stateDir, file.ReadOnlyOptions{Owner: fsx.OwnerCurrentUser})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := newStateManager(t, store)
	defer m.Shutdown(t.Context())
	s, err := m.GetSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readDNSCred(t *testing.T, stateDir, name string) fastcert.DNSCredentialRecord {
	t.Helper()
	store, err := file.Open(stateDir, file.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row, err := store.Get(t.Context(), stateKey(fastcert.CollDNSCreds, name))
	if err != nil {
		t.Fatal(err)
	}
	var rec fastcert.DNSCredentialRecord
	if err := json.Unmarshal(row.Data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}
