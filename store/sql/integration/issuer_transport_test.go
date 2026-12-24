package sqlstore_integration_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	fc "github.com/fastabc/fastcert"
)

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
			rec, err := m.Configure(t.Context(), fc.CertificateRecord{ID: "x", CA: fc.CACustom, CustomDirectoryURL: srv.URL + "/dir", Enabled: true, Domains: []string{"test.example"}})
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
