package fastcert_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	fc "github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/file"
	"github.com/fastabc/fastkit/objstore/memory"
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
	for _, backend := range []string{"memory", "file"} {
		for _, action := range []string{"retry", "reset", "delete"} {
			t.Run(backend+"/"+action, func(t *testing.T) {
				ctx := t.Context()
				dir := t.TempDir()
				mem := memory.New()
				open := func() (objstore.Store, func()) {
					if backend == "memory" {
						return mem, func() {}
					}
					s, e := file.Open(filepath.Join(dir, "state"), file.Options{})
					if e != nil {
						t.Fatal(e)
					}
					return s, func() { _ = s.Close() }
				}
				s, closeStore := open()
				issuer := new(ownershipIssuer)
				oldFP := ""
				newManager := func(s objstore.Store, hook fc.DeployHookFunc) *fc.Manager {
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
				rec, e := m.UpsertCertificate(ctx, fc.CertificateRecord{ID: "owner", CA: fc.CALetsEncrypt, Domains: []string{"owner.example.test"}, Enabled: true})
				if e != nil {
					closeStore()
					t.Fatal(e)
				}
				first, e := m.Issue(ctx, rec.ID, fc.IssueOptions{})
				if e == nil || first.State != fc.StateDeployFailed || oldFP == "" {
					closeStore()
					t.Fatalf("expected ambiguous deployment: %s %v", first.State, e)
				}
				_ = m.Shutdown(ctx)
				closeStore()
				s, closeStore = open()
				defer closeStore()
				persisted := func(id string) fc.Operation {
					row, e := s.Get(ctx, objstore.Key{Scope: objstore.DefaultScope, Kind: fc.CollOperations, Name: id})
					if e != nil {
						t.Fatal(e)
					}
					var op fc.Operation
					if e = json.Unmarshal(row.Data, &op); e != nil {
						t.Fatal(e)
					}
					if len(op.Order.KeyPEM) != 0 || len(op.Order.CSRDER) != 0 {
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
				if public, e := m.GetOperation(ctx, first.OperationID); e != nil || public.Candidate == nil || len(public.Candidate.KeyPEM) != 0 || len(public.Order.KeyPEM) != 0 || len(public.Order.CSRDER) != 0 {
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
					if e = m.ResetOperation(ctx, rec.ID, first.OperationID); e != nil {
						t.Fatal(e)
					}
					release = "reset"
				case "delete":
					if e = m.DeleteCertificateIfVersion(ctx, rec.ID, rec.ConfigVersion); e != nil {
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

type countedTransport struct {
	http.RoundTripper
	closes *atomic.Int32
}

func (t countedTransport) CloseIdleConnections() {
	t.closes.Add(1)
	if c, ok := t.RoundTripper.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

type lifetimeIssuer struct {
	ownershipIssuer
	openErr, reject bool
	closes          atomic.Int32
}

func (i *lifetimeIssuer) Open(ctx context.Context, in fc.AccountInput, client *http.Client) (fc.Session, error) {
	client.Transport = countedTransport{client.Transport, &i.closes}
	req, err := http.NewRequestWithContext(ctx, "GET", in.DirectoryURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	cerr := resp.Body.Close()
	if err != nil || cerr != nil {
		return nil, errors.Join(err, cerr)
	}
	if i.openErr {
		return nil, errors.New("synthetic open failure")
	}
	return i, nil
}
func (i *lifetimeIssuer) NewOrder(ctx context.Context, req fc.OrderRequest) (fc.Order, error) {
	if i.reject {
		return fc.Order{}, &fc.CAProblem{Kind: "rejectedIdentifier", Status: 400}
	}
	return i.ownershipIssuer.NewOrder(ctx, req)
}

// Every issuance owns its guarded transport; simultaneous sessions never close
// another session's connections. Observe the actual socket, not just a defer.
func TestIssueClosesOwnedIdleConnection(t *testing.T) {
	for _, mode := range []string{"open failure", "order rejected", "adopted", "another concurrent adoption"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			closed := make(chan struct{}, 2)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fixture") }))
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					closed <- struct{}{}
				}
			}
			srv.Start()
			defer srv.Close()
			issuer := &lifetimeIssuer{openErr: mode == "open failure", reject: mode == "order rejected"}
			m, err := fc.New(fc.WithIssuer(issuer), fc.WithAllowLoopbackCA(true), fc.WithAllowPlainHTTPCA(true))
			if err != nil {
				t.Fatal(err)
			}
			rec, err := m.UpsertCertificate(t.Context(), fc.CertificateRecord{ID: "x", CA: fc.CACustom, CustomDirectoryURL: srv.URL + "/dir", Enabled: true, Domains: []string{"test.example"}})
			if err != nil {
				t.Fatal(err)
			}
			op, err := m.Issue(t.Context(), rec.ID, fc.IssueOptions{})
			if issuer.openErr || issuer.reject {
				if err == nil {
					t.Fatal("expected synthetic error")
				}
			} else if err != nil || op.State != fc.StateAdopted {
				t.Fatalf("state=%s err=%v", op.State, err)
			}
			if n := issuer.closes.Load(); n != 1 {
				t.Fatalf("CloseIdleConnections calls %d want 1", n)
			}
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Fatal("idle socket outlived issuance")
			}
		})
	}
}
