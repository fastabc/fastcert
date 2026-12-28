package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

// A host middleware may expose Unwrap instead of implementing every optional HTTP interface.
type unwrapWriter struct{ http.ResponseWriter }

func (w unwrapWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestEventStreamTransportLifecycle(t *testing.T) {
	store := memory.New()
	m, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	put := func(state string) {
		t.Helper()
		b, err := json.Marshal(fastcert.Operation{OperationID: "run", CertID: "cert", State: state})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: "run"}, Data: b}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/certificates/cert/operations/run/events"
	t.Run("host middleware", func(t *testing.T) {
		put(fastcert.StateAdopted)
		w := httptest.NewRecorder()
		h.ServeHTTP(unwrapWriter{w}, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != 200 || !w.Flushed || !strings.Contains(w.Body.String(), "event: adopted") {
			t.Fatalf("wrapped stream: %d %q", w.Code, w.Body.String())
		}
	})
	put(fastcert.StateIssuing)
	t.Run("HEAD of active operation does not subscribe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodHead, path, nil))
		if ctx.Err() != nil || w.Code != 200 || w.Body.Len() != 0 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") {
			t.Fatalf("HEAD: err=%v status=%d body=%q", ctx.Err(), w.Code, w.Body.String())
		}
		if miss := request(h, http.MethodHead, "/certificates/other/operations/run/events", "", ""); miss.Code != 404 {
			t.Fatalf("unscoped HEAD = %d", miss.Code)
		}
	})
	t.Run("closed broker does not poll forever", func(t *testing.T) {
		if err := m.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
		if ctx.Err() != nil || w.Code != 200 || !strings.Contains(w.Body.String(), "event: issuing") {
			t.Fatalf("closed reader: err=%v status=%d body=%q", ctx.Err(), w.Code, w.Body.String())
		}
	})
}

type certificateReadFailure struct{ objstore.Store }

func (s certificateReadFailure) Get(ctx context.Context, key objstore.Key) (objstore.Object, error) {
	if key.Kind == fastcert.CollCerts {
		return objstore.Object{}, errors.New("fixture ledger unavailable")
	}
	return s.Store.Get(ctx, key)
}

func TestRunHistoryDistinguishesMissingCertificateFromReadFailure(t *testing.T) {
	// Deleting a certificate keeps its historic audit trail. A missing parent
	// and a temporarily unreadable parent must not produce the same answer.
	store := memory.New()
	data, err := json.Marshal(fastcert.Operation{OperationID: "old", CertID: "cert", State: fastcert.StateAdopted})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollOperations, Name: "old"}, Data: data}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		store objstore.Store
		want  int
	}{
		{"removed", store, http.StatusOK}, {"read unavailable", certificateReadFailure{store}, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := fastcert.New(fastcert.WithStore(tc.store))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Shutdown(context.Background())
			w := request(httpapi.NewHandler(httpapi.Config{Manager: m}), http.MethodGet, "/certificates/cert/operations", "", "")
			if w.Code != tc.want {
				t.Fatalf("unexpected %d: %s", w.Code, w.Body.String())
			}
			if tc.want == http.StatusOK {
				var runs []struct {
					ID      string `json:"operation_id"`
					Current *bool  `json:"is_current_operation"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &runs); err != nil || len(runs) != 1 || runs[0].ID != "old" || runs[0].Current == nil || *runs[0].Current {
					t.Fatalf("historical rows: %v, %s", err, w.Body.String())
				}
			}
		})
	}
}
