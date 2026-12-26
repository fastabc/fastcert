package https

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/tlsstore"
)

// readProtectedFile pins the operator-managed parent directory before opening
// its regular child. Reject link replacements, unsafe Unix permissions and
// nonregular files without blocking on a FIFO. Bound contents independently of
// the stat size in case a trusted publisher changes the file during a read.
func readProtectedFile(path string, limit int64, secret bool) ([]byte, error) {
	policy := fsx.ReadPolicy{MaxBytes: limit, Permissions: fsx.OperatorManaged, RequireNonEmpty: true}
	if secret {
		policy.Permissions = fsx.OwnerOnly
	}
	raw, err := fsx.ReadProtectedFile(path, policy)
	if err != nil {
		return nil, errors.New("https: file must be absolute, regular, bounded and operator-managed")
	}
	return raw, nil
}

// readPrivateSecret preserves opaque bytes exactly. Private credentials must
// be owner-only on Unix; other systems require equivalent filesystem ACLs.
func readPrivateSecret(path string) ([]byte, error) { return readProtectedFile(path, 64<<10, true) }

func loadTrustRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	bad := errors.New("https: ca_file must contain trusted CA certificates")
	raw, err := readProtectedFile(path, tlsstore.MaxCertificatePEMBytes, false)
	if err != nil {
		return nil, bad
	}
	roots, err := tlsstore.ParseTrustRoots(raw)
	if err != nil {
		return nil, bad
	}
	return roots, nil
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
			if !ok || !origins.AllowsHost(host) {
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
	interval := tlsstore.DefaultServingFileReloadInterval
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
		pair, err := tlsstore.NewServingFileSource(tlsstore.ServingFileOptions{CertPath: g.CertFile, KeyPath: g.KeyFile, RootDir: g.RootDir, ServerNames: g.Hosts, TrustRoots: roots, Interval: interval, DisableReload: c.DisableReload,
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
