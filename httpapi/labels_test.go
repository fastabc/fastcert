package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestCertificateLabelContract(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	const path = "/certificates/app"
	create := request(h, "POST", "/certificates", `{"id":"app","domains":["app.example.test"],"ca":"selfsigned","labels":{"tenant":"default","empty":""},"eab":{"action":"replace","kid":"id","hmac_key":"private-marker"}}`, "")
	version := create.Header().Get("ETag")
	if create.Code != 201 || version == "" || !strings.Contains(create.Body.String(), `"tenant":"default"`) || strings.Contains(create.Body.String(), "private-marker") {
		t.Fatal("label create", create.Code)
	}
	if w := request(h, "POST", "/certificates", `{"id":"other","domains":["other.example.test"],"ca":"selfsigned"}`, ""); w.Code != 201 {
		t.Fatal("unlabelled create", w.Code)
	}
	list := func(query string, count int) {
		t.Helper()
		w := request(h, "GET", "/certificates"+query, "", "")
		var rows []struct {
			ID     string            `json:"id"`
			Labels map[string]string `json:"labels"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || rows == nil || len(rows) != count || strings.Contains(w.Body.String(), "private-marker") {
			t.Fatal("label filter", query, w.Code)
		}
		if count == 1 && (rows[0].ID != "app" || rows[0].Labels["tenant"] != "default") {
			t.Fatal("wrong label projection")
		}
	}
	list("", 2)
	list("?label=tenant:default", 1)
	list("?label=tenant:Default", 0)
	list("?label=empty:", 1)
	list("?label=missing:", 0)
	for _, q := range []string{"label", "label=tenant", "label=:default", "label=tenant:a&label=tenant:b", "label=%zz", "label=token:x"} {
		if w := request(h, "GET", "/certificates?"+q, "", ""); w.Code != 400 {
			t.Error("invalid label filter", q, w.Code)
		}
	}
	deny := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(*http.Request, string) error { return fastcert.ErrForbidden }})
	if w := request(deny, "GET", "/certificates?label=tenant:default", "", ""); w.Code != 403 {
		t.Fatal("filter bypassed authorization")
	}
	for _, body := range []string{`{"labels":{"sEcReT":"private-marker"}}`, `{"labels":null}`, `{"labels":{"tenant":null}}`, `{"labels":{"tenant":"a","tenant":"b"}}`} {
		if w := request(h, "PUT", path, body, version); w.Code != 400 || strings.Contains(w.Body.String(), "private-marker") {
			t.Fatal("invalid labels", w.Code)
		}
	}
	if w := request(h, "PUT", path, `{"labels":{}}`, ""); w.Code != 428 {
		t.Fatal("missing precondition", w.Code)
	}
	rename := request(h, "PUT", path, `{"name":"new"}`, version)
	if rename.Code != 200 || !strings.Contains(rename.Body.String(), `"tenant":"default"`) {
		t.Fatal("omitted labels lost", rename.Code)
	}
	update := request(h, "PUT", path, `{"labels":{"role":"control-https"}}`, rename.Header().Get("ETag"))
	if update.Code != 200 || update.Header().Get("ETag") == rename.Header().Get("ETag") {
		t.Fatal("label update", update.Code)
	}
	if w := request(h, "PUT", path, `{"labels":{}}`, rename.Header().Get("ETag")); w.Code != 412 {
		t.Fatal("accepted stale edit", w.Code)
	}
	get := request(h, "GET", path, "", "")
	if get.Code != 200 || !strings.Contains(get.Body.String(), `"labels":{"role":"control-https"}`) || strings.Contains(get.Body.String(), "private-marker") {
		t.Fatal("label replacement", get.Code)
	}
	clear := request(h, "PUT", path, `{"labels":{}}`, get.Header().Get("ETag"))
	if clear.Code != 200 || strings.Contains(clear.Body.String(), `"labels"`) {
		t.Fatal("label clear", clear.Code)
	}
}
