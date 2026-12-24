package https

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/iox"
)

// readProtectedFile pins the operator-managed parent directory before opening
// its regular child. Reject link replacements, unsafe Unix permissions and
// nonregular files without blocking on a FIFO. Bound contents independently of
// the stat size in case a trusted publisher changes the file during a read.
func readProtectedFile(path string, limit int64, secret bool) ([]byte, error) {
	bad := errors.New("https: file must be absolute, regular, bounded and operator-managed")
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return nil, bad
	}
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || !safePublicMode(info.Mode()) {
		return nil, bad
	}
	roots, err := fsx.NewRoots([]string{parent})
	if err != nil {
		return nil, bad
	}
	root, err := roots.OpenRoot(parent)
	if err != nil {
		return nil, bad
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(opened, info) || !safePublicMode(opened.Mode()) {
		return nil, bad
	}
	name := filepath.Base(path)
	check := func(i os.FileInfo) bool {
		if !i.Mode().IsRegular() {
			return false
		}
		if secret {
			return privateFileMode(i.Mode())
		}
		return safePublicMode(i.Mode())
	}
	before, err := root.Lstat(name)
	if err != nil || !check(before) {
		return nil, bad
	}
	f, err := root.OpenFile(name, os.O_RDONLY|readNonblock, 0)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(before, actual) || !check(actual) || actual.Size() <= 0 || actual.Size() > limit {
		return nil, bad
	}
	raw, err := iox.ReadAllMax(f, limit)
	if err != nil || len(raw) == 0 {
		if secret {
			clear(raw)
		}
		return nil, bad
	}
	return raw, nil
}

// readPrivateSecret preserves opaque bytes exactly. Private credentials must
// be owner-only on Unix; other systems require equivalent filesystem ACLs.
func readPrivateSecret(path string) ([]byte, error) { return readProtectedFile(path, 64<<10, true) }

func loadTrustRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	} // system roots
	bad := errors.New("https: ca_file must contain trusted CA certificates")
	raw, err := readProtectedFile(path, 1<<20, false)
	if err != nil {
		return nil, bad
	}
	pool := x509.NewCertPool()
	n := 0
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, bad
		}
		b, tail := pem.Decode(rest)
		// pem.Decode skips malformed leading blocks: reject incomplete bundles.
		if b == nil || bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN ")) != 1 || b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
			return nil, bad
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil || !c.IsCA {
			return nil, bad
		}
		pool.AddCert(c)
		n++
		rest = bytes.TrimSpace(tail)
	}
	if n == 0 {
		return nil, bad
	}
	return pool, nil
}

// FileCertificate maps a single PEM generation to an explicit set of names.
// Every host must be in Origins and occur exactly once across the list; SANs
// present in a certificate but not in the list are not implicitly allowed.
type FileCertificate struct {
	Hosts    []string `json:"hosts"`
	CertFile string   `json:"cert_file"`
	KeyFile  string   `json:"key_file"`
	RootDir  string   `json:"root_dir,omitempty"`
}

func fileGroups(c Config, origins Origins) ([]FileCertificate, error) {
	if c.Certificates == nil {
		return []FileCertificate{{Hosts: origins.Hosts(), CertFile: c.CertFile, KeyFile: c.KeyFile, RootDir: c.RootDir}}, nil
	}
	if c.CertFile != "" || c.KeyFile != "" || c.RootDir != "" || len(c.Certificates) == 0 {
		return nil, errors.New("https: use one top-level PEM pair or nonempty tls.certificates mappings, not both")
	}
	groups := make([]FileCertificate, 0, len(c.Certificates))
	seen := make(map[string]struct{}, len(origins.hosts))
	pairs := make(map[[2]string]struct{}, len(c.Certificates))
	for _, group := range c.Certificates {
		pair := [2]string{filepath.Clean(group.CertFile), filepath.Clean(group.KeyFile)}
		if _, duplicate := pairs[pair]; duplicate {
			return nil, errors.New("https: duplicate file certificate pair; group its hosts in one mapping")
		}
		pairs[pair] = struct{}{}
		if len(group.Hosts) == 0 {
			return nil, errors.New("https: each file certificate must specify its hosts")
		}
		names := make([]string, 0, len(group.Hosts))
		for _, name := range group.Hosts {
			host, ok := canonicalHost(name)
			if !ok || !origins.HasHost(host) {
				return nil, errors.New("https: file certificate mapping contains an unknown hostname")
			}
			if _, exists := seen[host]; exists {
				return nil, errors.New("https: duplicate file certificate hostname")
			}
			seen[host] = struct{}{}
			names = append(names, host)
		}
		group.Hosts = names
		groups = append(groups, group)
	}
	if len(seen) != len(origins.hosts) {
		return nil, errors.New("https: file certificate mappings must cover every configured hostname")
	}
	return groups, nil
}

type servingFiles struct {
	origins Origins
	groups  []*tlsstore.ServingFileSource
	byHost  map[string]*tlsstore.ServingFileSource
}

func (s *servingFiles) Close() {
	for _, group := range s.groups {
		group.Stop()
	}
}
func (s *servingFiles) Ready() bool {
	if len(s.groups) == 0 {
		return false
	}
	for _, group := range s.groups {
		if !group.Ready() {
			return false
		}
	}
	return true
}
func (s *servingFiles) ReadyFor(raw string) bool {
	host, ok := canonicalHost(raw)
	source := s.byHost[host]
	return ok && source != nil && source.ReadyFor(host)
}
func (s *servingFiles) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil {
		if host, ok := s.origins.hostForSNI(hello.ServerName); ok {
			if source := s.byHost[host]; source != nil {
				return source.GetCertificate(hello)
			}
		}
	}
	return nil, errors.New("https: TLS hostname has no configured certificate")
}

func makeFiles(c Config, origins Origins) (*servingFiles, error) {
	interval := 5 * time.Second
	if c.ReloadInterval != "" {
		d, err := time.ParseDuration(c.ReloadInterval)
		if err != nil || d < 100*time.Millisecond || d > time.Hour {
			return nil, errors.New("https: tls.reload_interval must be between 100ms and 1h")
		}
		interval = d
	}
	candidates, err := fileGroups(c, origins)
	if err != nil {
		return nil, err
	}
	roots, err := loadTrustRoots(c.CAFile)
	if err != nil {
		return nil, err
	}
	s := &servingFiles{origins: origins, byHost: make(map[string]*tlsstore.ServingFileSource, len(origins.hosts))}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	for _, g := range candidates {
		if !filepath.IsAbs(g.CertFile) || !filepath.IsAbs(g.KeyFile) || g.CertFile == g.KeyFile || (g.RootDir != "" && !filepath.IsAbs(g.RootDir)) {
			return nil, errors.New("https: files mode requires distinct absolute cert_file and key_file paths and an absolute root_dir if set")
		}
		if filepath.Dir(g.KeyFile) != filepath.Dir(g.CertFile) {
			return nil, errors.New("https: tls.cert_file and tls.key_file must share one generation directory")
		}
		// Exactly one watcher and one verified atomic snapshot per mapping,
		// including a shared SAN pair spanning several names.
		pair, err := tlsstore.NewServingFileSource(tlsstore.ServingFileOptions{CertPath: g.CertFile, KeyPath: g.KeyFile, RootDir: g.RootDir, ServerNames: g.Hosts, TrustRoots: roots, Interval: interval,
			OnError: func(error) {
				slog.Warn("HTTPS TLS file reload rejected; retaining previously verified certificate until expiry", "hosts", g.Hosts)
			},
		})
		if err != nil {
			return nil, errors.New("https: TLS files unavailable or invalid for a configured hostname, trust roots or certificate directory")
		}
		s.groups = append(s.groups, pair)
		for _, host := range g.Hosts {
			s.byHost[host] = pair
		}
	}
	success = true
	return s, nil
}
func validateFiles(c Config, origins Origins) error {
	s, err := makeFiles(c, origins)
	if err != nil {
		return err
	}
	s.Close()
	return nil
}
func openFiles(ctx context.Context, c Config, origins Origins) (CertificateSource, error) {
	s, err := makeFiles(c, origins)
	if err != nil {
		return nil, err
	}
	for _, group := range s.groups {
		group.Start(ctx)
	}
	return s, nil
}
