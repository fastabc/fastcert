package httpapi_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestWriteOnlyEAB(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	call := func(method, path, body string, status int) string {
		t.Helper()
		var etag string
		if method == "PUT" {
			var version string
			if path == "/settings" {
				settings, err := m.GetSettings(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				version = settings.ConfigVersion
			} else {
				rec, err := m.GetCertificateRecord(t.Context(), "item")
				if err != nil {
					t.Fatal(err)
				}
				version = rec.ConfigVersion
			}
			etag = `"` + version + `"`
		}
		w := request(h, method, path, body, etag)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		res := w.Body.String()
		if strings.Contains(res, "fixture-one") || strings.Contains(res, "fixture-two") || strings.Contains(res, "hmac_key") {
			t.Fatal("write-only field in response")
		}
		return res
	}
	for _, settings := range []bool{false, true} {
		path, create, key, spec, status := "/certificates/item", "/certificates", "eab", `"id":"item","domains":["acme.example"]`, 201
		if settings {
			path = "/settings"
			create = path
			key = "default_eab"
			spec = `"default_email":"cert@example.test"`
			status = 200
		}
		build := func(edit string) string {
			if edit == "" {
				return "{" + spec + "}"
			}
			return "{" + spec + ",\"" + key + "\":" + edit + "}"
		}
		read := func() fastcert.EABConfig {
			if settings {
				s, err := m.GetSettings(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				return s.DefaultEAB
			}
			r, err := m.GetCertificateRecord(t.Context(), "item")
			if err != nil {
				t.Fatal(err)
			}
			return r.EAB
		}
		method := "POST"
		if settings {
			method = "PUT"
		}
		call(method, create, build(`{"action":"replace","kid":"test","hmac_key":"fixture-one"}`), status)
		res := call("GET", path, "", 200)
		if !strings.Contains(res, `"configured":true`) {
			t.Fatal("missing configured marker")
		}
		if !settings {
			call("GET", "/certificates", "", 200)
		}
		call("PUT", path, build(""), 200)
		call("PUT", path, build(`{"action":"keep"}`), 200)
		call("PUT", path, build(`{"action":"replace","kid":"test"}`), 400)
		call("PUT", path, build(`{"action":"replace","kid":"test","hmac_key":"********"}`), 400)
		call("PUT", path, build(`{"action":"clear","hmac_key":"fixture-two"}`), 400)
		if read().HMACKey != "fixture-one" {
			t.Fatal("credential lost")
		}
		call("PUT", path, build(`{"action":"replace","kid":"rotated","hmac_key":"fixture-two"}`), 200)
		if v := read(); v.KID != "rotated" || v.HMACKey != "fixture-two" {
			t.Fatal("rotation not stored")
		}
		call("PUT", path, build(`{"action":"clear"}`), 200)
		if read() != (fastcert.EABConfig{}) {
			t.Fatal("credential not cleared")
		}
	}
}

func TestCertificateCreationScopesEABGrantToRequestedID(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		switch action {
		case httpapi.ActionCertificatesWrite:
			return nil // Permission to create ordinary certificates on the collection.
		case httpapi.ActionCertificatesEABWrite:
			if r.PathValue("id") == "permitted" {
				return nil
			}
		}
		return fastcert.ErrForbidden
	}})
	for _, tc := range []struct {
		id     string
		status int
	}{{"permitted", http.StatusCreated}, {"other", http.StatusForbidden}} {
		payload := fmt.Sprintf(`{"id":%q,"domains":["acme.example"],"eab":{"action":"replace","kid":"fixture","hmac_key":"fixture-hmac"}}`, tc.id)
		if w := request(h, http.MethodPost, "/certificates", payload, ""); w.Code != tc.status {
			t.Fatalf("create %s: got %d want %d", tc.id, w.Code, tc.status)
		}
	}
}

func TestEABMutationHasIndependentAuthority(t *testing.T) {
	allow := false
	audited := 0
	m, err := fastcert.New(fastcert.WithAuditHook(func(_ context.Context, event fastcert.AuditEvent) error {
		audited++
		if event.Action != httpapi.ActionSettingsEABWrite || event.Metadata["change"] != "replace" || len(event.Metadata) != 1 {
			t.Fatalf("unexpected audit metadata: %+v", event)
		}
		return fmt.Errorf("audit unavailable")
	}))
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(_ *http.Request, action string) error {
		if action == httpapi.ActionSettingsEABWrite && !allow {
			return fastcert.ErrForbidden
		}
		return nil
	}})
	put := func(body string) int {
		current, err := m.GetSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return request(h, "PUT", "/settings", body, `"`+current.ConfigVersion+`"`).Code
	}
	if put(`{"default_email":"a@b.test"}`) != 200 {
		t.Fatal("normal fields need no secret capability")
	}
	payload := `{"default_eab":{"action":"replace","kid":"offline","hmac_key":"fixture-secret"}}`
	if put(payload) != 403 || audited != 0 {
		t.Fatal("base write cannot rotate EAB")
	}
	allow = true
	if put(payload) != 403 || audited != 1 {
		t.Fatal("audit failure must stop rotation")
	}
	res, err := m.GetSettings(t.Context())
	if err != nil || res.DefaultEAB.HMACKey != "" {
		t.Fatal("unauthorized credential persisted", err)
	}
}
