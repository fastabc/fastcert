package publisher

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/fsx"
)

func (p *VersionedPublisher) filesFor(b fastcert.CertificateBundle) (string, []fsx.StagedFileSpec, error) {
	certs, err := tlsstore.VerifyPresentedCertificates(b.FullchainPEM, p.now())
	if err != nil {
		return "", nil, err
	}
	if p.includeKey || len(b.KeyPEM) > 0 {
		if _, err := tlsstore.ParseKeyPairStrict(b.FullchainPEM, b.KeyPEM); err != nil {
			return "", nil, err
		}
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})
	var chain []byte
	for _, c := range certs[1:] {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	full := append(bytes.Clone(leaf), chain...)
	fingerprint := fmt.Sprintf("%X", sha256.Sum256(certs[0].Raw))
	if b.Info.SHA256Fingerprint != "" && !strings.EqualFold(b.Info.SHA256Fingerprint, fingerprint) {
		return "", nil, fastcert.ErrConflict
	}
	if len(b.LeafPEM) > 0 && !sameChain(b.LeafPEM, certs[:1]) || len(b.ChainPEM) > 0 && !sameChain(b.ChainPEM, certs[1:]) {
		return "", nil, fastcert.ErrConflict
	}
	suffix := "public"
	if p.includeKey {
		suffix = "key"
	}
	target := filepath.Join("versions", fmt.Sprintf("%08d-%s-%s", b.Generation, fingerprint, suffix))
	files := []fsx.StagedFileSpec{{Name: "cert.pem", Data: leaf, Perm: 0644}, {Name: "fullchain.pem", Data: full, Perm: 0644}}
	if len(chain) > 0 {
		files = append(files, fsx.StagedFileSpec{Name: "chain.pem", Data: chain, Perm: 0644})
	}
	if p.includeKey {
		files = append(files, fsx.StagedFileSpec{Name: "privkey.pem", Data: b.KeyPEM, Perm: 0600})
	}
	return target, files, nil
}

func sameChain(raw []byte, expected []*x509.Certificate) bool {
	got, err := tlsstore.ParseCertificatePEM(raw)
	if err != nil || len(got) != len(expected) {
		return false
	}
	for i, c := range got {
		if !bytes.Equal(c.Raw, expected[i].Raw) {
			return false
		}
	}
	return true
}

func verifyStaged(root *os.Root, v StagedVersion, validityClock func() time.Time) error {
	infoRoot, e := root.Stat(".")
	if e != nil || v.rootInfo == nil || !os.SameFile(infoRoot, v.rootInfo) {
		return fastcert.ErrConflict
	}
	info, err := root.Lstat(v.target)
	if err != nil || !info.IsDir() || !ownedDirectory(info) || !fsx.PermissionsAllow(info.Mode(), fsx.OperatorManaged) {
		return fastcert.ErrConflict
	}
	dir, err := root.OpenRoot(v.target)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil || len(entries) != len(v.files) {
		return fastcert.ErrConflict
	}
	for _, f := range v.files {
		st, err := dir.Lstat(f.name)
		if err != nil || !st.Mode().IsRegular() || st.Size() != f.size {
			return fastcert.ErrConflict
		}
		policy := fsx.OperatorManaged
		if f.perm == 0600 {
			policy = fsx.OwnerOnly
		}
		raw, err := fsx.ReadRegularAt(dir, f.name, fsx.ReadPolicy{MaxBytes: f.size, Permissions: policy})
		if err != nil {
			return err
		}
		hash := sha256.Sum256(raw)
		if hash != f.hash {
			clear(raw)
			return fastcert.ErrConflict
		}
		// Staged content is immutable by digest, but certificate validity is
		// not immutable in time. Validate it again just before promotion.
		// Prune verifies ownership/content only, even if current has expired.
		if validityClock != nil && f.name == "fullchain.pem" {
			_, err = tlsstore.VerifyPresentedCertificates(raw, validityClock())
		}
		clear(raw)
		if err != nil {
			return err
		}
	}
	return nil
}
