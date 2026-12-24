//go:build unix

package https

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestFilesAutomaticWatcherConfig(t *testing.T) {
	dir := t.TempDir()
	ca := newTestTLSCA(t, dir)
	until := time.Now().Add(time.Hour)
	cert, key := ca.pairForHost(t, dir, 81, testDNS, until)
	origins := testOrigins(t, "https://"+testDNS)
	cfg := Config{Mode: ModeFiles, CertFile: cert, KeyFile: key, CAFile: ca.path, ReloadInterval: "100ms"}
	s, e := Open(t.Context(), cfg, origins)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	hello := &tls.ClientHelloInfo{ServerName: testDNS}
	got, e := s.GetCertificate(hello)
	if e != nil || got.Leaf.SerialNumber.Int64() != 81 {
		t.Fatal("initial pair unavailable", e)
	}
	ca.pairForHost(t, dir, 82, testDNS, until)
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, e = s.GetCertificate(hello)
		if e == nil && got.Leaf.SerialNumber.Int64() == 82 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("files mode failed to poll", e)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e = Validate(Config{DisableReload: true}, "127.0.0.1:8444", origins); e == nil {
		t.Fatal("proxy accepted files option")
	}
	cfg.DisableReload = true
	if e = Validate(cfg, "127.0.0.1:8444", origins); e == nil {
		t.Fatal("disabled watcher accepted unused interval")
	}
	cfg.ReloadInterval = ""
	if e = Validate(cfg, "127.0.0.1:8444", origins); e != nil {
		t.Fatal("disabled watcher config rejected", e)
	}
	static, e := Open(t.Context(), cfg, origins)
	if e != nil {
		t.Fatal(e)
	}
	static.Close()
	if static.Ready() {
		t.Fatal("closed static certificate ready")
	}
}
