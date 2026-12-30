package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
	"github.com/fastabc/fastkit/fsx"
	"github.com/fastabc/fastkit/tlsstore"
)

// legoCertMeta mirrors lego's <domain>.json metadata file with fastcert details.
type legoCertMeta struct {
	Domain            string    `json:"domain"`
	CertID            string    `json:"cert_id"`
	CertURL           string    `json:"certUrl,omitempty"`
	Generation        uint64    `json:"generation"`
	SANs              []string  `json:"sans,omitempty"`
	IPs               []string  `json:"ips,omitempty"`
	KeyType           string    `json:"key_type,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotBefore         time.Time `json:"not_before,omitempty"`
	NotAfter          time.Time `json:"not_after,omitempty"`
	SHA256Fingerprint string    `json:"sha256_fingerprint,omitempty"`
}

func (e *certExporter) exportLego(ctx context.Context, certID, primary string, b fastcert.CertificateBundle) (PublishedFiles, error) {
	if err := ctx.Err(); err != nil {
		return PublishedFiles{}, err
	}
	certDir := filepath.Join(e.outDir, "certificates")
	root, canonicalDir, err := fsx.OpenPrivateRoot(certDir, fsx.PrivateRootOptions{Create: true, Owner: fsx.OwnerCurrentUser})
	if err != nil {
		return PublishedFiles{}, fmt.Errorf("open private certificates dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	base := sanitizeLegoBaseName(primary)
	if base == "" {
		base = sanitizeLegoBaseName(certID)
	}
	if base == "" {
		return PublishedFiles{}, fmt.Errorf("cannot derive filename for %q", primary)
	}

	lock, err := fsx.AcquireLockContext(ctx, filepath.Join(canonicalDir, ".export-"+base+".lock"), 10*time.Millisecond)
	if err != nil {
		return PublishedFiles{}, fmt.Errorf("lock certificates dir: %w", err)
	}
	defer func() { _ = lock.Release() }()
	if err := ctx.Err(); err != nil {
		return PublishedFiles{}, err
	}

	// In lego's flat namespace, "name.issuer.crt" can be both a leaf
	// and the issuer companion of "name". Reserve the suffix for companions,
	// and never overwrite a pre-existing certificate using that legacy name.
	if strings.HasSuffix(base, ".issuer") {
		return PublishedFiles{}, fmt.Errorf("lego layout reserves the .issuer filename suffix; use --layout flat or versioned for %q", primary)
	}
	for _, ext := range []string{".key", ".json"} {
		if _, err := root.Lstat(base + ".issuer" + ext); err == nil {
			return PublishedFiles{}, fmt.Errorf("lego issuer filename conflicts with %q; use --layout flat or versioned", base+".issuer")
		} else if !errors.Is(err, os.ErrNotExist) {
			return PublishedFiles{}, fmt.Errorf("check lego issuer filename: %w", err)
		}
	}

	if err := checkLegoSlot(root, base, certID, b); err != nil {
		return PublishedFiles{}, err
	}

	certPath := filepath.Join(certDir, base+".crt")
	keyPath := filepath.Join(certDir, base+".key")
	issuerPath := filepath.Join(certDir, base+".issuer.crt")
	metaPath := filepath.Join(certDir, base+".json")

	meta := legoCertMeta{
		Domain:            primary,
		CertID:            certID,
		CertURL:           presentation.DisplayURL(b.CertURL),
		Generation:        b.Generation,
		SANs:              b.Info.SANs,
		IPs:               b.Info.IPs,
		KeyType:           b.Info.KeyType,
		Issuer:            b.Info.IssuerDisplayName,
		NotBefore:         b.Info.NotBefore,
		NotAfter:          b.Info.NotAfter,
		SHA256Fingerprint: b.Info.SHA256Fingerprint,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return PublishedFiles{}, err
	}
	metaBytes = append(metaBytes, '\n')

	files := []legoFile{
		{name: base + ".crt", data: b.FullchainPEM, mode: 0o644, limit: tlsstore.MaxCertificatePEMBytes},
		{name: base + ".key", data: b.KeyPEM, mode: 0o600, limit: tlsstore.MaxPrivateKeyPEMBytes},
		{name: base + ".issuer.crt", data: b.ChainPEM, mode: 0o644, limit: tlsstore.MaxCertificatePEMBytes},
		{name: base + ".json", data: metaBytes, mode: 0o644, limit: 1 << 20},
	}
	if err := replaceLegoFiles(ctx, root, files, fsx.SyncRootDir); err != nil {
		return PublishedFiles{}, err
	}
	if len(b.ChainPEM) == 0 {
		issuerPath = ""
	}
	return PublishedFiles{
		Layout:     LayoutLego,
		Dir:        certDir,
		CertPath:   certPath,
		KeyPath:    keyPath,
		IssuerPath: issuerPath,
		MetaPath:   metaPath,
	}, nil
}

// checkLegoSlot is called under the per-basename export lock. A named slot has
// one logical owner, and its visible generation may never move backwards.
func checkLegoSlot(root *os.Root, base, certID string, b fastcert.CertificateBundle) error {
	raw, err := fsx.ReadRegularAt(root, base+".json", fsx.ReadPolicy{
		MaxBytes: 1 << 20, Owner: fsx.OwnerCurrentUser,
	})
	if errors.Is(err, os.ErrNotExist) {
		for _, suffix := range []string{".crt", ".key", ".issuer.crt"} {
			if _, err := root.Lstat(base + suffix); err == nil {
				return errors.New("lego export slot contains files without ownership metadata; use a separate --out directory")
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read lego export metadata: %w", err)
	}
	var previous legoCertMeta
	if err := json.Unmarshal(raw, &previous); err != nil || previous.CertID == "" || previous.Generation == 0 || previous.SHA256Fingerprint == "" {
		return errors.New("lego export slot has invalid ownership metadata; use a separate --out directory")
	}
	if previous.CertID != certID {
		return errors.New("lego export slot belongs to another certificate; use a separate --out directory or --layout versioned")
	}
	if previous.Generation > b.Generation ||
		(previous.Generation == b.Generation && !strings.EqualFold(previous.SHA256Fingerprint, b.Info.SHA256Fingerprint)) {
		return errors.New("lego export slot contains a newer or conflicting certificate generation")
	}
	return nil
}

type legoFile struct {
	name  string
	data  []byte // an absent issuer is a deletion, not an empty file
	mode  os.FileMode
	limit int64
}

func replaceLegoFiles(ctx context.Context, root *os.Root, files []legoFile, syncRoot func(*os.Root) error) error {
	// Check the entire old generation before changing any file. A private,
	// pinned directory and bounded regular-file reads protect rollback data.
	type snapshot struct {
		data   []byte
		exists bool
	}
	old := make([]snapshot, len(files))
	defer func() {
		for _, s := range old {
			clear(s.data)
		}
	}()
	for i, f := range files {
		if int64(len(f.data)) > f.limit {
			return fmt.Errorf("export %s exceeds %d bytes", f.name, f.limit)
		}
		policy := fsx.ReadPolicy{MaxBytes: f.limit, Owner: fsx.OwnerCurrentUser}
		if f.mode == 0o600 {
			policy.Permissions = fsx.OwnerOnly
		}
		prev, err := fsx.ReadRegularAt(root, f.name, policy)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read existing %s: %w", f.name, err)
		}
		old[i] = snapshot{prev, true}
	}
	write := func(f legoFile, data []byte, exists bool) error {
		if !exists {
			err := root.Remove(f.name)
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		_, err := fsx.WriteFileAtomicAt(root, f.name, data, fsx.WriteOptions{Perm: f.mode, SyncFile: true})
		return err
	}
	syncDir := func() error {
		err := syncRoot(root)
		if errors.Is(err, errors.ErrUnsupported) {
			return nil
		}
		return err
	}
	rollback := func(n int, cause error) error {
		if n == 0 {
			return cause
		}
		for i := n - 1; i >= 0; i-- {
			if err := write(files[i], old[i].data, old[i].exists); err != nil {
				cause = errors.Join(cause, fmt.Errorf("restore %s: %w", files[i].name, err))
			}
		}
		return errors.Join(cause, syncDir())
	}
	for i, f := range files {
		if err := ctx.Err(); err != nil {
			return rollback(i, err)
		}
		if err := write(f, f.data, len(f.data) > 0); err != nil {
			return rollback(i, fmt.Errorf("replace %s: %w", f.name, err))
		}
	}
	if err := syncDir(); err != nil {
		return rollback(len(files), fmt.Errorf("sync certificates dir: %w", err))
	}
	return nil
}
