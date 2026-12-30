package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
)

func TestLegoExportRestoresPriorFilesOnDirectorySyncError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	old := map[string]string{"fixture.crt": "old cert", "fixture.key": "old key", "fixture.issuer.crt": "old chain"}
	files := []legoFile{{"fixture.crt", []byte("new cert"), 0o644, 64}, {"fixture.key", []byte("new key"), 0o600, 64}, {"fixture.issuer.crt", nil, 0o644, 64}, {"fixture.json", []byte("{}"), 0o644, 64}}
	for _, f := range files {
		if s, ok := old[f.name]; ok {
			if err := root.WriteFile(f.name, []byte(s), f.mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	fail := errors.New("injected directory sync error")
	calls := 0
	err = replaceLegoFiles(context.Background(), root, files, func(*os.Root) error {
		calls++
		if calls == 1 {
			return fail
		}
		return nil
	})
	if !errors.Is(err, fail) || calls != 2 {
		t.Fatalf("rollback syncs=%d, err=%v", calls, err)
	}
	for name, want := range old {
		got, err := root.ReadFile(name)
		if err != nil || string(got) != want {
			t.Errorf("restore %s: got %q, err %v", name, got, err)
		}
	}
	if _, err := root.Stat("fixture.json"); !os.IsNotExist(err) {
		t.Fatalf("unexpected metadata after rollback: %v", err)
	}
}

func TestLegoSlotOwnershipAndGeneration(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const base = "fixture.test"
	meta := legoCertMeta{CertID: "original", Generation: 2, SHA256Fingerprint: "A1"}
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(base+".json", raw, 0644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id   string
		gen  uint64
		fp   string
		want bool
	}{
		{"original", 2, "a1", true},
		{"original", 3, "B2", true},
		{"original", 1, "A1", false},
		{"original", 2, "B2", false},
		{"other", 3, "A1", false},
	} {
		b := fastcert.CertificateBundle{Generation: tc.gen, Info: fastcert.CertInfo{SHA256Fingerprint: tc.fp}}
		if err := checkLegoSlot(root, base, tc.id, b); (err == nil) != tc.want {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if err := root.Remove(base + ".json"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(base+".crt", []byte("existing operator file"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := checkLegoSlot(root, base, "original", fastcert.CertificateBundle{}); err == nil {
		t.Fatal("unowned existing files must not be replaced")
	}
}

func TestPredictedFilesAndEnvFollowAdoptedTargets(t *testing.T) {
	rec := fastcert.CertificateRecord{
		ID: "fixture", Domains: []string{"next.example.test"}, IPs: []string{"127.0.0.1"},
		CurrentGeneration: 2, CurrentInfo: fastcert.CertInfo{
			Present: true, DNSNames: []string{"current.example.test"}, SHA256Fingerprint: "A1",
		},
	}
	for _, layout := range []string{LayoutLego, LayoutFlat, LayoutVersioned} {
		t.Run(layout, func(t *testing.T) {
			e, err := newCertExporter(layout, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			files := e.PredictFiles(rec)
			if layout != LayoutVersioned && !strings.Contains(files.CertPath, "current.example.test") {
				t.Fatalf("predicted future target: %s", files.CertPath)
			}
			if !filepath.IsAbs(files.CertPath) {
				t.Fatal("invalid export path")
			}
			env := FormatCertExports(rec, files)
			for _, line := range []string{
				"export FASTCERT_PRIMARY='current.example.test'\n",
				"export FASTCERT_DOMAINS='current.example.test'\n",
				"unset FASTCERT_IPS\n",
				"unset FASTCERT_ISSUER_CERT\n",
			} {
				if !strings.Contains(env, line) {
					t.Fatalf("missing %q in %s", line, env)
				}
			}
			if strings.Contains(env, "next.example.test") || strings.Contains(env, "127.0.0.1") {
				t.Fatalf("published env exposes unissued target config: %s", env)
			}
		})
	}
}
