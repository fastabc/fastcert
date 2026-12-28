package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastcert/publisher"
)

func request(h http.Handler, method, path, body, etag string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if etag != "" {
		r.Header.Set("If-Match", etag)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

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

func TestResetBoundToLatestFailedRun(t *testing.T) {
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
		w := request(h, "POST", "/certificates/broken/issue", "", "")
		if w.Code != 202 {
			t.Fatal(w.Code, w.Body.String())
		}
		var body struct {
			ID string `json:"operation_id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		waitRun(t, m, body.ID, fastcert.StateDeployFailed)
		return body.ID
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
		t.Fatal("reused reset run")
	}
	if w := reset(first); w.Code != 409 {
		t.Fatal("historic reset succeeded", w.Code)
	}
	current, err := m.GetOperation(t.Context(), second)
	if err != nil || current.State != fastcert.StateDeployFailed {
		t.Fatal("historic reset changed current run", err)
	}
	oldStream := request(h, "GET", "/certificates/broken/operations/"+first+"/events", "", "")
	if !strings.Contains(oldStream.Body.String(), "event: superseded") || strings.Contains(oldStream.Body.String(), "event: deploy_failed") {
		t.Fatal("old terminal replay not authoritative")
	}
}

func TestNamedPublishActualFilesAndProof(t *testing.T) {
	audit := []string{}
	m, err := fastcert.New(fastcert.WithAuditHook(func(_ context.Context, e fastcert.AuditEvent) error {
		audit = append(audit, e.Outcome)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.UpsertCertificate(t.Context(), fastcert.CertificateRecord{ID: "leaf", Domains: []string{"leaf.test"}, CA: fastcert.CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Issue(t.Context(), "leaf", fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	rec, err := m.GetCertificateRecord(t.Context(), "leaf")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pubdir := filepath.Join(root, "public")
	keydir := filepath.Join(root, "key")
	for _, dir := range []string{pubdir, keydir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writes := map[string]int{}
	target := func(id, dir string, key bool) httpapi.PublishTarget {
		p, err := publisher.NewVersionedPublisher([]string{dir}, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		return httpapi.PublishTarget{ID: id, Name: id, Node: "local", Layout: "versioned", IncludeKey: key, Authorize: func(*http.Request, string) error {
			if id == "denied" {
				return fastcert.ErrForbidden
			}
			return nil
		}, Publish: func(ctx context.Context, certID string, b fastcert.CertificateBundle) (httpapi.FilePublishReceipt, error) {
			if (len(b.KeyPEM) > 0) != key {
				return httpapi.FilePublishReceipt{}, fastcert.ErrForbidden
			}
			writes[id]++
			if _, err := p.Publish(ctx, dir, certID, b); err != nil {
				return httpapi.FilePublishReceipt{}, err
			}
			files := []string{certID + "/current/fullchain.pem"}
			if key {
				files = append(files, certID+"/current/privkey.pem")
			}
			return httpapi.FilePublishReceipt{Generation: b.Generation, SHA256Fingerprint: b.Info.SHA256Fingerprint, Files: files}, nil
		}}
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m, PublishTargets: []httpapi.PublishTarget{target("public", pubdir, false), target("key", keydir, true), target("denied", keydir, false)}, AuthHook: func(r *http.Request, action string) error {
		if r.Header.Get("Deny") == action {
			return fastcert.ErrForbidden
		}
		return nil
	}, StepUpHook: func(r *http.Request, _ string) error {
		if r.Header.Get("Test-Proof") == "ok" {
			return nil
		}
		return fastcert.ErrForbidden
	}})
	list := request(h, "GET", "/certificates/leaf/publish-targets", "", "")
	if list.Code != 200 || strings.Contains(list.Body.String(), "denied") || !strings.Contains(list.Body.String(), `"include_key":true`) {
		t.Fatal("target projection", list.Code)
	}
	call := func(id string, generation uint64, proof, deny, extra string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"target_id":%q,"expected_generation":%d,"expected_fingerprint":%q%s}`, id, generation, rec.CurrentInfo.SHA256Fingerprint, extra)
		r := httptest.NewRequest("POST", "/certificates/leaf/publish", strings.NewReader(body))
		r.Header.Set("Test-Proof", proof)
		r.Header.Set("Deny", deny)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		id, proof, deny, extra string
		gen                    uint64
		status                 int
	}{{"missing", "", "", "", rec.CurrentGeneration, 404}, {"denied", "", "", "", rec.CurrentGeneration, 403}, {"key", "", "", "", rec.CurrentGeneration, 403}, {"key", "ok", "certificates.publish_key", "", rec.CurrentGeneration, 403}, {"public", "", "", "", rec.CurrentGeneration + 1, 409}, {"public", "", "", `,"path":"/other"`, rec.CurrentGeneration, 400}} {
		if w := call(tc.id, tc.gen, tc.proof, tc.deny, tc.extra); w.Code != tc.status {
			t.Fatal(tc.id, w.Code, w.Body.String())
		}
	}
	if len(writes) != 0 {
		t.Fatal("denied publication mutated files")
	}
	for _, id := range []string{"public", "key", "key"} {
		w := call(id, rec.CurrentGeneration, "ok", "", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), rec.CurrentInfo.SHA256Fingerprint) || strings.Contains(w.Body.String(), root) || strings.Contains(w.Body.String(), "PRIVATE KEY") {
			t.Fatal("publication receipt", w.Code, w.Body.String())
		}
	}
	for _, dir := range []string{pubdir, keydir} {
		pem, err := os.ReadFile(filepath.Join(dir, "leaf/current/fullchain.pem"))
		if err != nil {
			t.Fatal(err)
		}
		info, err := fastcert.InspectPEMBytes(pem, time.Now())
		if err != nil || info.SHA256Fingerprint != rec.CurrentInfo.SHA256Fingerprint {
			t.Fatal("wrong actual fingerprint", err)
		}
	}
	if _, err := os.Stat(filepath.Join(pubdir, "leaf/current/privkey.pem")); !os.IsNotExist(err) {
		t.Fatal("public target exposed key")
	}
	stat, err := os.Stat(filepath.Join(keydir, "leaf/current/privkey.pem"))
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("key mode", err)
	}
	if len(audit) == 0 || audit[len(audit)-1] != "succeeded" {
		t.Fatal("missing outcome audit")
	}
}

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

func TestDNSRegistryDrivesNativeCredentialContract(t *testing.T) {
	m, _ := fastcert.New()
	desc := fastcert.DNSProviderDescriptor{Name: "fixture-provider", DisplayName: "Custom Provider", Aliases: []string{"fixture-alias"}, Fields: []fastcert.DNSCredentialField{
		{Key: "api_token", Label: "Access Token", Type: "secret", Required: true, Aliases: []string{"token"}, Description: "A synthetic token"},
		{Key: "ttl", Label: "TTL", Type: "integer", Required: true, Default: "600"},
		{Key: "enabled", Label: "Enabled", Type: "boolean", Default: "true"},
		{Key: "timeout", Label: "Timeout", Type: "duration", Default: "30s"},
	}}
	var factoryInput map[string]string
	if err := m.RegisterDNSProvider(desc, func(fields map[string]string) (fastcert.DNSProvider, error) {
		factoryInput = fields
		return dryDNS{}, nil
	}); err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	w := request(h, "GET", "/dns/providers", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var descriptors []fastcert.DNSProviderDescriptor
	if err := json.Unmarshal(w.Body.Bytes(), &descriptors); err != nil || len(descriptors) != 1 {
		t.Fatal("descriptor list", err)
	}
	fs := descriptors[0].Fields
	if !descriptors[0].SchemaKnown || !descriptors[0].Available || len(fs) != 4 || fs[0].Type != "secret" || !fs[0].Secret || !fs[0].Required || fs[0].Default != "" || fs[0].Description == "" || fs[1].Default != "600" {
		t.Fatal("descriptor contract drift")
	}
	for _, body := range []string{`{"id":"custom","provider":"fixture-provider","fields":{"ttl":"600"}}`, `{"id":"custom","provider":"fixture-provider","fields":{"api_token":"write-only","ttl":"six hundred"}}`, `{"id":"custom","provider":"fixture-provider","fields":{"api_token":null}}`, `{"id":"custom","provider":"fixture-provider","fields":{"api_token":"write-only","unknown":"x"}}`} {
		if bad := request(h, "POST", "/dns/credentials", body, ""); bad.Code != 400 {
			t.Fatal("invalid form accepted", bad.Code)
		}
	}
	create := `{"id":"custom","name":"Local","provider":"fixture-alias","fields":{"token":"write-only-fixture"}}`
	w = request(h, "POST", "/dns/credentials", create, "")
	if w.Code != 201 || strings.Contains(w.Body.String(), "write-only-fixture") {
		t.Fatal("native dynamic create", w.Code, w.Body.String())
	}
	tag := w.Header().Get("ETag")
	if tag == "" {
		t.Fatal("credential version missing")
	}
	var saved fastcert.RedactedDNSCredential
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.Provider != "fixture-provider" || len(saved.FieldNames) != 4 || saved.Version == "" {
		t.Fatal("canonical configured fields", err)
	}
	if dup := request(h, "POST", "/dns/credentials", create, ""); dup.Code != 409 {
		t.Fatal("duplicate credential", dup.Code)
	}
	if bad := request(h, "PUT", "/dns/credentials/custom", `{"fields":{"api_token":""}}`, tag); bad.Code != 400 {
		t.Fatal("cleared required credential", bad.Code)
	}
	if bad := request(h, "PUT", "/dns/credentials/custom", `{"fields":{"ttl":"300"}}`, ""); bad.Code != 428 {
		t.Fatal("missing version", bad.Code)
	}
	w = request(h, "PUT", "/dns/credentials/custom", `{"name":"Edited","fields":{"ttl":"300"}}`, tag)
	if w.Code != 200 || strings.Contains(w.Body.String(), "write-only-fixture") {
		t.Fatal("conditional hidden field preservation", w.Code, w.Body.String())
	}
	currentTag := w.Header().Get("ETag")
	if stale := request(h, "PUT", "/dns/credentials/custom", `{"fields":{"ttl":"900"}}`, tag); stale.Code != 412 {
		t.Fatal("stale credential edit", stale.Code)
	}
	// Real preflight resolves the same descriptor/factory and verifies omitted
	// secret actually remains available to it, without a network call.
	pre := request(h, "POST", "/certificates/preflight", `{"domains":["fixture.test"],"ca":"letsencrypt","challenge_type":"dns-01","dns_provider":"fixture-provider","dns_credential_id":"custom","enabled":true}`, "")
	if pre.Code != 200 || factoryInput["api_token"] != "write-only-fixture" || factoryInput["ttl"] != "300" || factoryInput["enabled"] != "true" || factoryInput["timeout"] != "30s" || strings.Contains(pre.Body.String(), "write-only-fixture") {
		t.Fatal("stored form did not resolve to canonical offline factory", pre.Code)
	}
	// Metadata read never returns values.
	list := request(h, "GET", "/dns/credentials", "", "")
	if list.Code != 200 || strings.Contains(list.Body.String(), "write-only-fixture") || !strings.Contains(list.Body.String(), "api_token") {
		t.Fatal("unsafe credential read")
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", ""); w.Code != 428 {
		t.Fatal("unconditional DNS delete", w.Code)
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", tag); w.Code != 412 {
		t.Fatal("stale DNS delete", w.Code)
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", currentTag); w.Code != 204 {
		t.Fatal("DNS delete", w.Code)
	}
	if w := request(h, "POST", "/dns/credentials", create, ""); w.Code != 201 || w.Header().Get("ETag") == currentTag {
		t.Fatal("DNS recreate", w.Code)
	}
	if w := request(h, "DELETE", "/dns/credentials/custom", "", currentTag); w.Code != 412 {
		t.Fatal("stale delete after DNS recreate", w.Code)
	}
}

func TestStepUpChallengeIsNotOrdinaryDenial(t *testing.T) {
	m, _ := fastcert.New()
	h := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, _ string) error {
		if r.Header.Get("Test-Deny") == "yes" {
			return fastcert.ErrForbidden
		}
		return nil
	}, StepUpHook: func(r *http.Request, _ string) error {
		switch r.Header.Get("Test-Proof") {
		case "":
			return httpapi.ErrStepUpRequired
		case "totp":
			return httpapi.ErrStepUpTOTPRequired
		default:
			return fastcert.ErrForbidden
		}
	}})
	for _, tc := range []struct {
		deny, proof string
		wantCode    string
	}{
		{"", "", `"code":"STEP_UP_REQUIRED"`},
		{"", "totp", `"code":"STEP_UP_TOTP_REQUIRED"`},
		{"yes", "", ""},
		{"", "wrong", ""},
	} {
		r := httptest.NewRequest("POST", "/certificates/fixture/export-key", nil)
		r.Header.Set("Test-Deny", tc.deny)
		r.Header.Set("Test-Proof", tc.proof)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("expected 403, got %d %s", w.Code, w.Body.String())
		}
		if tc.wantCode == "" && strings.Contains(w.Body.String(), `"code":`) {
			t.Fatalf("unexpected challenge code: %s", w.Body.String())
		}
		if tc.wantCode != "" && !strings.Contains(w.Body.String(), tc.wantCode) {
			t.Fatalf("expected %s, got %s", tc.wantCode, w.Body.String())
		}
	}
}

// Test-only factory deliberately cannot modify any DNS records.
type dryDNS struct{}

func (dryDNS) Present(context.Context, fastcert.DNSTarget) error { return fastcert.ErrDNSUnavailable }
func (dryDNS) CleanUp(context.Context, fastcert.DNSTarget) error { return fastcert.ErrDNSUnavailable }
