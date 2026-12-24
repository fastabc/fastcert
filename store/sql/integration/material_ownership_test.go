package sqlstore_integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	fc "github.com/fastabc/fastcert"
	sqlstore "github.com/fastabc/fastcert/store/sql"
)

// This in-process issuer signs the public key from the actual CSR. No CA or
// DNS network calls or generated secret bytes are used as test diagnostics.
type ownershipIssuer struct {
	fc.Session
	orders int
	chain  []byte
}

func (s *ownershipIssuer) Open(context.Context, fc.AccountInput, *http.Client) (fc.Session, error) {
	return s, nil
}
func (s *ownershipIssuer) EnsureAccount(context.Context) (string, error) { return "account", nil }
func (s *ownershipIssuer) NewOrder(context.Context, fc.OrderRequest) (fc.Order, error) {
	s.orders++
	return fc.Order{Status: "ready", Location: "order", FinalizeURL: "finalize"}, nil
}
func (s *ownershipIssuer) GetOrder(context.Context, string) (fc.Order, error) {
	return fc.Order{Status: "ready", Location: "order", FinalizeURL: "finalize"}, nil
}
func (s *ownershipIssuer) FinalizeOrder(_ context.Context, _ string, der []byte) (fc.Order, error) {
	csr, e := x509.ParseCertificateRequest(der)
	if e != nil {
		return fc.Order{}, e
	}
	if e = csr.CheckSignature(); e != nil {
		return fc.Order{}, e
	}
	signer, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return fc.Order{}, e
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: csr.DNSNames, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(2), IsCA: true, BasicConstraintsValid: true}
	cert, e := x509.CreateCertificate(rand.Reader, leaf, issuer, csr.PublicKey, signer)
	if e != nil {
		return fc.Order{}, e
	}
	s.chain = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	return fc.Order{Status: "valid", Location: "order", CertificateURL: "certificate"}, nil
}
func (s *ownershipIssuer) DownloadCertificate(context.Context, string) ([]byte, error) {
	return s.chain, nil
}

func TestACMERecoveryMaterialHasOneOwner(t *testing.T) {
	for _, backend := range []string{"memory", "file", "sqlite"} {
		for _, action := range []string{"retry", "reset", "delete"} {
			t.Run(backend+"/"+action, func(t *testing.T) {
				ctx := t.Context()
				dir := t.TempDir()
				mem := fc.NewMemoryStore()
				open := func() fc.Store {
					switch backend {
					case "memory":
						return mem
					case "file":
						s, e := fc.NewFileStore(dir, nil)
						if e != nil {
							t.Fatal(e)
						}
						return s
					default:
						db, e := sql.Open("sqlite", filepath.Join(dir, "ledger.db"))
						if e != nil {
							t.Fatal(e)
						}
						db.SetMaxOpenConns(1)
						t.Cleanup(func() { db.Close() })
						s, e := sqlstore.New(db, nil, sqlstore.WithDialect(sqlstore.DialectSQLite))
						if e != nil {
							t.Fatal(e)
						}
						if e = s.Migrate(ctx); e != nil {
							t.Fatal(e)
						}
						return s
					}
				}
				s := open()
				issuer := new(ownershipIssuer)
				oldFP := ""
				newManager := func(s fc.Store, hook fc.DeployHookFunc) *fc.Manager {
					m, e := fc.New(fc.WithStore(s), fc.WithIssuer(issuer), fc.WithDeployHook(hook))
					if e != nil {
						t.Fatal(e)
					}
					return m
				}
				m := newManager(s, func(_ context.Context, r fc.DeployRequest) (fc.DeployReceipt, error) {
					oldFP = r.Bundle.Info.SHA256Fingerprint // Simulate installed material; the receipt was lost.
					return fc.DeployReceipt{}, errors.New("receipt unavailable")
				})
				rec, e := m.Configure(ctx, fc.CertificateRecord{ID: "owner", CA: fc.CALetsEncrypt, Domains: []string{"owner.example.test"}, Enabled: true})
				if e != nil {
					t.Fatal(e)
				}
				first, e := m.Issue(ctx, rec.ID, fc.IssueOptions{})
				if e == nil || first.State != fc.StateDeployFailed || oldFP == "" {
					t.Fatalf("expected ambiguous deployment: %s %v", first.State, e)
				}
				s = open()
				persisted := func(id string) fc.Operation {
					row, e := s.Get(ctx, fc.CollOperations, id)
					if e != nil {
						t.Fatal(e)
					}
					var op fc.Operation
					if e = json.Unmarshal(row.Data, &op); e != nil {
						t.Fatal(e)
					}
					if len(op.Order.KeyPEM) != 0 || len(op.Order.CSRDERR) != 0 {
						t.Fatal("retired order still owns recovery material")
					}
					return op
				}
				failed := persisted(first.OperationID)
				if !failed.ReconcileRequired || failed.Candidate == nil || len(failed.Candidate.KeyPEM) == 0 || failed.Order.Location != "order" {
					t.Fatal("failed candidate or audit evidence lost")
				}
				m = newManager(s, func(_ context.Context, r fc.DeployRequest) (fc.DeployReceipt, error) {
					if r.Bundle.Info.SHA256Fingerprint != oldFP || r.Generation != first.Generation {
						t.Fatal("changed candidate")
					}
					return fc.DeployReceipt{Generation: r.Generation, OperationID: r.OperationID, SHA256Fingerprint: oldFP}, nil
				})
				if public, e := m.GetRun(ctx, first.OperationID); e != nil || public.Candidate == nil || len(public.Candidate.KeyPEM) != 0 || len(public.Order.KeyPEM) != 0 || len(public.Order.CSRDERR) != 0 {
					t.Fatal("unsafe public run", e)
				}
				var release string
				switch action {
				case "retry":
					next, e := m.Issue(ctx, rec.ID, fc.IssueOptions{})
					if e != nil || next.State != fc.StateAdopted {
						t.Fatal("retry failed", e)
					}
					if op := persisted(next.OperationID); op.Candidate != nil || op.ReconcileRequired {
						t.Fatal("receipt not reconciled")
					}
					b, e := m.GetBundle(ctx, rec.ID, true)
					if e != nil || len(b.KeyPEM) == 0 || b.Info.SHA256Fingerprint != oldFP {
						t.Fatal("adopted bundle lost or changed", e)
					}
					release = next.OperationID
				case "reset":
					if e = m.ResetRun(ctx, rec.ID, first.OperationID); e != nil {
						t.Fatal(e)
					}
					release = "reset"
				case "delete":
					if e = m.DeleteCertificate(ctx, rec.ID, rec.ConfigVersion); e != nil {
						t.Fatal(e)
					}
					release = "delete"
				}
				old := persisted(first.OperationID)
				if old.Candidate != nil || old.CandidateReleasedBy != release || old.Order.Location != "order" || old.ErrorCode != failed.ErrorCode || old.Generation != first.Generation || issuer.orders != 1 {
					t.Fatal("material or evidence changed after transfer")
				}
				if action != "retry" && !old.ReconcileRequired {
					t.Fatal("discarding material acknowledged an unknown external outcome")
				}
			})
		}
	}
}
