package httpapi_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestConditionalWritesThroughRealHTTP(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(method, path, body, etag string) (int, string, string) {
		r, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return 0, "", ""
		}
		if etag != "" {
			r.Header.Set("If-Match", etag)
		}
		resp, err := srv.Client().Do(r)
		if err != nil {
			t.Error(err)
			return 0, "", ""
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Error(err)
		}
		return resp.StatusCode, resp.Header.Get("ETag"), string(data)
	}
	const spec = `{"id":"item","domains":["item.test"],"ca":"selfsigned","enabled":true}`
	code, v, body := call("POST", "/certificates", spec, "")
	if code != 201 || v == "" || !strings.Contains(body, `"version":`) {
		t.Fatal("create/version", code)
	}
	if code, _, _ := call("POST", "/certificates", spec, ""); code != 409 {
		t.Fatal("duplicate replaced object", code)
	}
	for _, tc := range []struct {
		tag    string
		status int
	}{{"", 428}, {"*", 400}, {`W/"stale"`, 400}, {`"a","b"`, 400}, {`"stale"`, 412}} {
		if code, _, _ := call("PUT", "/certificates/item", `{"name":"changed"}`, tc.tag); code != tc.status {
			t.Fatal(tc.tag, code)
		}
	}
	var wg sync.WaitGroup
	out := make(chan int, 2)
	for _, name := range []string{"a", "b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, _ := call("PUT", "/certificates/item", `{"name":"`+name+`"}`, v)
			out <- status
		}()
	}
	wg.Wait()
	close(out)
	counts := map[int]int{}
	for status := range out {
		counts[status]++
	}
	if counts[200] != 1 || counts[412] != 1 {
		t.Fatal("parallel conditional write", counts)
	}
	_, current, _ := call("GET", "/certificates/item", "", "")
	if current == v {
		t.Fatal("version did not advance")
	}
	if code, _, _ := call("DELETE", "/certificates/item", "", current); code != 204 {
		t.Fatal("delete", code)
	}
	if code, _, _ := call("PUT", "/certificates/item", `{"name":"resurrect"}`, current); code != 404 {
		t.Fatal("deleted object recreated", code)
	}
	_, recreated, _ := call("POST", "/certificates", spec, "")
	if recreated == current || recreated == v {
		t.Fatal("recreated ID reused previous version")
	}
	if code, _, _ := call("DELETE", "/certificates/item", "", current); code != 412 {
		t.Fatal("old version removed recreated object", code)
	}
	// Settings version independent of cert runtime; read/modify uses original version.
	_, sv, _ := call("GET", "/settings", "", "")
	if sv == "" {
		t.Fatal("initial settings lack version")
	}
	code, snew, _ := call("PUT", "/settings", `{"default_email":"new@example.test"}`, sv)
	if code != 200 || snew == sv {
		t.Fatal("settings did not update", code)
	}
	if code, _, _ := call("PUT", "/settings", `{"default_email":"other@example.test"}`, sv); code != 412 {
		t.Fatal("stale settings overwrite", code)
	}
	if got, _ := m.GetSettings(t.Context()); got.DefaultEmail != "new@example.test" {
		t.Fatal("stale settings persisted")
	}
}

func TestStrictBodyAndHiddenHostSpec(t *testing.T) {
	m, _ := fastcert.New()
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	original := fastcert.CertificateRecord{ID: "host", CA: fastcert.CACustom, Domains: []string{"host.test"}, CustomDirectoryURL: "https://ca.test/directory?token=fixture-query", Deploy: fastcert.DeployConfig{KeyFile: "/fixture-private-dir/key.pem"}, EAB: fastcert.EABConfig{KID: "fixture", HMACKey: "fixture-key"}, Enabled: true}
	rec, err := m.UpsertCertificate(t.Context(), original)
	if err != nil {
		t.Fatal(err)
	}
	w := request(h, "GET", "/certificates/host", "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "fixture-query") || strings.Contains(w.Body.String(), "fixture-private-dir") || strings.Contains(w.Body.String(), "fixture-key") {
		t.Fatal("unsafe read view")
	}
	tag := w.Header().Get("ETag")
	for _, body := range []string{`null`, `{} {}`, `{"name":"a","NAME":"b"}`, `{"name":"a","na\u006de":"b"}`, `{"current_generation":42}`, `{"deploy":{"key_file":"/untrusted"}}`, `{"id":"another"}`, `{"eab":{"action":"clear","ACTION":"keep"}}`} {
		if bad := request(h, "PUT", "/certificates/host", body, tag); bad.Code != 400 {
			t.Fatalf("invalid input accepted: status=%d body=%s", bad.Code, bad.Body.String())
		}
	}
	if over := request(h, "PUT", "/certificates/host", `{"name":"`+strings.Repeat("x", 128<<10)+`"}`, tag); over.Code != 413 {
		t.Fatal("request limit", over.Code)
	}
	if good := request(h, "PUT", "/certificates/host", `{"name":"changed"}`, tag); good.Code != 200 {
		t.Fatal(good.Code, good.Body.String())
	}
	actual, err := m.GetCertificateRecord(t.Context(), rec.ID)
	if err != nil || actual.CustomDirectoryURL != original.CustomDirectoryURL || actual.Deploy != original.Deploy || actual.EAB != original.EAB {
		t.Fatal("metadata edit discarded hidden host spec", err)
	}
	for _, path := range []string{"/certificates/preflight", "/dns/credentials"} {
		if bad := request(h, "POST", path, `{"created_at":"x","fields":{"token":"never"}}`, ""); bad.Code != 400 {
			t.Fatal(path, bad.Code)
		}
	}
}

func TestResetBoundToLatestFailedOperation(t *testing.T) {
	m, err := fastcert.New(fastcert.WithDeployHook(func(context.Context, fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		return fastcert.DeployReceipt{}, fastcert.ErrConflict
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "broken", CA: fastcert.CASelfSigned, Domains: []string{"broken.test"}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	issue := func() string {
		id := issueAccepted(t, h, "broken")
		waitOperation(t, m, id, fastcert.StateDeployFailed)
		return id
	}
	reset := func(id string) *httptest.ResponseRecorder {
		return request(h, "POST", "/certificates/broken/reset", `{"operation_id":"`+id+`"}`, "")
	}
	first := issue()
	if w := reset(first); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	second := issue()
	if second == first {
		t.Fatal("reused reset operation")
	}
	if w := reset(first); w.Code != 409 {
		t.Fatal("historic reset succeeded", w.Code)
	}
	current, err := m.GetOperation(t.Context(), second)
	if err != nil || current.State != fastcert.StateDeployFailed {
		t.Fatal("historic reset changed current operation", err)
	}
	oldStream := request(h, "GET", "/certificates/broken/operations/"+first+"/events", "", "")
	if !strings.Contains(oldStream.Body.String(), "event: superseded") || strings.Contains(oldStream.Body.String(), "event: deploy_failed") {
		t.Fatal("old terminal replay not authoritative")
	}
}
