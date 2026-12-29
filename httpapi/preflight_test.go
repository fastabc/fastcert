package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func TestNativePreflightAndPartialRenew(t *testing.T) {
	m, err := fastcert.New(fastcert.WithDeployHook(func(_ context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		if req.CertID == "bad" {
			return fastcert.DeployReceipt{}, fmt.Errorf("opaque fixture driver error")
		}
		return fastcert.DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	for _, tc := range []struct {
		body string
		ok   bool
	}{{`{"ca":"selfsigned","enabled":true,"ips":["192.0.2.10"]}`, true}, {`{"ca":"selfsigned","enabled":true,"domains":["*.example.test"],"ips":["192.0.2.10"]}`, true}, {`{"ca":"selfsigned","enabled":true}`, false}, {`{"ca":"letsencrypt","challenge_type":"dns-01","ips":["192.0.2.10"],"enabled":true}`, false}} {
		w := request(h, "POST", "/certificates/preflight", tc.body, "")
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var items []fastcert.PreflightItem
		if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 {
			t.Fatal("empty preflight")
		}
		ok := true
		for _, item := range items {
			if item.Status == "error" {
				ok = false
			}
		}
		if ok != tc.ok {
			t.Fatal("preflight mismatch", w.Body.String())
		}
	}
	for _, id := range []string{"good", "bad"} {
		if _, err = m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: id, CA: fastcert.CASelfSigned, Domains: []string{id + ".test"}, Enabled: true, AutoRenew: true}); err != nil {
			t.Fatal(err)
		}
	}
	w := request(h, "POST", "/certificates/renew-due", "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"renewed":1`) || !strings.Contains(w.Body.String(), `"partial_failure":true`) || strings.Contains(w.Body.String(), "opaque fixture driver error") {
		t.Fatal("partial renewal response", w.Code, w.Body.String())
	}
}

func TestPreflightNamedRecordUsesIndependentReadRoute(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())
	if _, err := m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "fixture", Domains: []string{"fixture.example"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var reads int
	handler := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
		switch action {
		case "certificates.preflight":
			return nil
		case "certificates.eab.write":
			if r.PathValue("id") == "fixture" && r.Header.Get("Test-EAB") == "1" {
				return nil
			}
			return fastcert.ErrForbidden
		case "certificates.read":
			reads++
			id := r.PathValue("id")
			if r.Header.Get("Test-Read") != "1" || r.Method != http.MethodGet || r.Pattern != "GET /certificates/{id}" ||
				r.URL.Path != "/certificates/"+id || r.RequestURI != "/cert-api/certificates/"+id+"?tenant=fixture" || r.Body != http.NoBody || r.ContentLength != 0 {
				return fastcert.ErrForbidden
			}
			return nil
		default:
			return fastcert.ErrForbidden
		}
	}})
	call := func(h http.Handler, id string, allow bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/cert-api/certificates/preflight?tenant=fixture", strings.NewReader(`{"id":"`+id+`","domains":["fixture.example"],"ca":"selfsigned","enabled":true}`))
		if allow {
			req.Header.Set("Test-Read", "1")
		}
		w := httptest.NewRecorder()
		http.StripPrefix("/cert-api", h).ServeHTTP(w, req)
		return w
	}
	for _, id := range []string{"fixture", "missing"} {
		if w := call(handler, id, false); w.Code != 403 {
			t.Fatalf("independent read denied for %s: %d", id, w.Code)
		}
	}
	if w := call(handler, "fixture", true); w.Code != 200 {
		t.Fatalf("exact scoped read preflight: %d %s", w.Code, w.Body)
	}
	if reads != 3 {
		t.Fatalf("read checks: %d", reads)
	}
	for _, allowed := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/cert-api/certificates/preflight?tenant=fixture", strings.NewReader(`{"id":"fixture","domains":["fixture.example"],"ca":"selfsigned","enabled":true,"eab":{"action":"replace","kid":"fixture","hmac_key":"local-only"}}`))
		req.Header.Set("Test-Read", "1")
		expected := http.StatusForbidden
		if allowed {
			req.Header.Set("Test-EAB", "1")
			expected = http.StatusOK
		}
		w := httptest.NewRecorder()
		http.StripPrefix("/cert-api", handler).ServeHTTP(w, req)
		if w.Code != expected {
			t.Fatalf("separate EAB scope check: got %d want %d", w.Code, expected)
		}
	}
	// Existing outer-router deployment can grant the entire preflight route.
	if w := call(httpapi.NewHandler(httpapi.Config{Manager: m}), "fixture", false); w.Code != 200 {
		t.Fatalf("outer route preflight: %d", w.Code)
	}
}

type apiAutoZone struct {
	dryDNS
	prepared int
}

func (*apiAutoZone) ExactCleanup() bool { return false }
func (p *apiAutoZone) PrepareTarget(ctx context.Context, target fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	if err := ctx.Err(); err != nil {
		return fastcert.DNSTarget{}, err
	}
	p.prepared++
	if target.Zone == "" {
		target.Zone = "example.test"
	}
	return target, nil
}

func TestNativeDNSAutoZoneProjection(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	p := &apiAutoZone{}
	if err := m.RegisterDNSProvider(fastcert.DNSProviderDescriptor{
		Name: "auto", RequiresZone: true, AutoZone: true,
	}, func(map[string]string) (fastcert.DNSProvider, error) { return p, nil }); err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	w := request(h, "GET", "/dns/providers", "", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"requires_zone":true`) || !strings.Contains(w.Body.String(), `"auto_zone":true`) {
		t.Fatalf("provider capabilities missing: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(h, "POST", "/certificates/preflight", `{"domains":["*.example.test"],"ca":"letsencrypt","challenge_type":"dns-01","dns_provider":"auto"}`, "")
	if w.Code != http.StatusOK {
		t.Fatalf("preflight failed: status=%d body=%s", w.Code, w.Body.String())
	}
	var items []fastcert.PreflightItem
	if err := json.Unmarshal(w.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, item := range items {
		if item.Check != "dns_zone" {
			continue
		}
		count++
		if item.Status != fastcert.PreflightStatusOK || len(item.DNSZones) != 1 ||
			item.DNSZones[0] != (fastcert.DNSZoneResult{Identifier: "*.example.test", Zone: "example.test", EffectiveFQDN: "_acme-challenge.example.test."}) {
			t.Fatalf("incorrect zone contract: %+v", item)
		}
	}
	if count != 1 || p.prepared != 1 || strings.Contains(w.Body.String(), "preflight.check") || strings.Contains(w.Body.String(), "key_auth") {
		t.Fatalf("preflight projection repeated or contains internal challenge material: count=%d prepared=%d", count, p.prepared)
	}
}
