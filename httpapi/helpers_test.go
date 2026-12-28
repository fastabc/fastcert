package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
)

// request serves one in-process request. etag, when set, becomes If-Match;
// headers are additional key/value pairs.
func request(h http.Handler, method, path, body, etag string, headers ...string) *httptest.ResponseRecorder {
	if len(headers)%2 != 0 {
		panic("request: headers must be key/value pairs")
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if etag != "" {
		r.Header.Set("If-Match", etag)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// issueAccepted starts an asynchronous issue and returns the accepted operation ID.
func issueAccepted(t *testing.T, h http.Handler, certID string) string {
	t.Helper()
	w := request(h, http.MethodPost, "/certificates/"+certID+"/issue", "", "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("issue %s: %d %s", certID, w.Code, w.Body.String())
	}
	var accepted struct {
		ID string `json:"operation_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &accepted); err != nil || accepted.ID == "" {
		t.Fatalf("issue %s: operation id missing: %v", certID, err)
	}
	return accepted.ID
}

func waitOperation(t *testing.T, m *fastcert.Manager, id, state string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		op, err := m.GetOperation(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if op.State == state {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("operation did not reach %s", state)
}

// putObject seeds raw durable state directly in the default scope.
func putObject(t *testing.T, store objstore.Store, kind, name string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(t.Context(), objstore.Object{Key: objstore.Key{Scope: objstore.DefaultScope, Kind: kind, Name: name}, Data: raw}); err != nil {
		t.Fatal(err)
	}
}
