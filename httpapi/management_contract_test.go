package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastkit/objstore/memory"
)

type testableDNS struct {
	dryDNS
	testErr error
}

func (d *testableDNS) Test(context.Context) error { return d.testErr }
func (*testableDNS) ExactCleanup() bool           { return false }
func (*testableDNS) PrepareTarget(_ context.Context, target fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	if target.Zone == "" {
		target.Zone = "example.test"
	}
	return target, nil
}

func TestOperationsOverviewAndDiscoveryContract(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	m, err := fastcert.New(fastcert.WithStore(store))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())

	if err := m.RegisterDNSProvider(fastcert.DNSProviderDescriptor{
		Name: "cf-fixture", DisplayName: "Cloudflare Fixture", RequiresZone: true, AutoZone: true,
		Fields: []fastcert.DNSCredentialField{{Key: "token", Label: "Token", Secret: true, Required: true}},
	}, func(map[string]string) (fastcert.DNSProvider, error) { return &testableDNS{}, nil }); err != nil {
		t.Fatal(err)
	}

	// Seed an ACME account directly in store to test read-only redaction.
	_, keyPEM, err := fastcert.GeneratePrivateKey(fastcert.KeyTypeEC256)
	if err != nil {
		t.Fatal(err)
	}
	putObject(t, store, fastcert.CollAccounts, "acct-1", map[string]any{
		"key":           "acct-1",
		"directory_url": fastcert.LetsEncryptStagingURL,
		"email":         "tls@example.test",
		"eab_kid":       "kid-fixture",
		"account_id":    "https://acme-staging-v02.api.letsencrypt.org/acme/acct/12345",
		"key_pem":       keyPEM,
	})

	h := httpapi.NewHandler(httpapi.Config{Manager: m})

	// 1. Capabilities
	capW := request(h, http.MethodGet, "/capabilities", "", "")
	if capW.Code != http.StatusOK {
		t.Fatalf("capabilities: %d %s", capW.Code, capW.Body.String())
	}
	var caps struct {
		SupportedCAs []string        `json:"supported_cas"`
		Features     map[string]bool `json:"features"`
	}
	if err := json.Unmarshal(capW.Body.Bytes(), &caps); err != nil {
		t.Fatal(err)
	}
	if !caps.Features["operations"] || !caps.Features["batch"] || !caps.Features["events"] || !caps.Features["dns_test"] {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	// 2. ACME accounts never leak private key material
	acctW := request(h, http.MethodGet, "/acme/accounts", "", "")
	if acctW.Code != http.StatusOK || strings.Contains(acctW.Body.String(), "PRIVATE KEY") {
		t.Fatalf("acme accounts: %d %s", acctW.Code, acctW.Body.String())
	}
	var accts []struct {
		CA         string `json:"ca"`
		Status     string `json:"status"`
		KeyType    string `json:"key_type"`
		Thumbprint string `json:"thumbprint"`
	}
	if err := json.Unmarshal(acctW.Body.Bytes(), &accts); err != nil || len(accts) != 1 {
		t.Fatalf("decode acme accounts: %v %s", err, acctW.Body.String())
	}
	if accts[0].CA != fastcert.CALetsEncryptStaging || accts[0].Status != "registered" || accts[0].KeyType != fastcert.KeyTypeEC256 || accts[0].Thumbprint == "" {
		t.Fatalf("unexpected account summary: %+v", accts[0])
	}

	// 3. Create certificates, issue one, delete it, verify global /operations preserves history
	for _, spec := range []string{
		`{"id":"alpha","name":"Alpha Site","domains":["alpha.example.test"],"ca":"selfsigned","enabled":true,"auto_renew":true,"labels":{"env":"prod"}}`,
		`{"id":"beta","name":"Beta Staging","domains":["beta.example.test"],"ca":"letsencrypt-staging","enabled":false,"labels":{"env":"stage"}}`,
	} {
		if w := request(h, http.MethodPost, "/certificates", spec, ""); w.Code != http.StatusCreated {
			t.Fatalf("create cert: %d %s", w.Code, w.Body.String())
		}
	}
	beta, err := m.GetCertificateRecord(ctx, "beta")
	if err != nil || beta.CA != fastcert.CALetsEncryptStaging {
		t.Fatalf("expected letsencrypt_staging normalization, got %q (%v)", beta.CA, err)
	}
	op, err := m.Issue(ctx, "alpha", fastcert.IssueOptions{Trigger: "manual", Purpose: "issue"})
	if err != nil {
		t.Fatal(err)
	}

	// 4. Overview
	ovW := request(h, http.MethodGet, "/overview", "", "")
	if ovW.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", ovW.Code, ovW.Body.String())
	}
	var ov struct {
		Total            int   `json:"total"`
		Valid            int   `json:"valid"`
		Disabled         int   `json:"disabled"`
		NextExpiring     []any `json:"next_expiring"`
		RecentOperations []struct {
			OperationID string `json:"operation_id"`
			CertName    string `json:"cert_name"`
		} `json:"recent_operations"`
	}
	if err := json.Unmarshal(ovW.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Total != 2 || ov.Disabled != 1 || len(ov.NextExpiring) != 1 || len(ov.RecentOperations) != 0 {
		t.Fatalf("unexpected overview: %+v (%s)", ov, ovW.Body.String())
	}

	// The list grant alone must never reveal runs. A host may grant exactly
	// the canonical certificate/run request, independently of /overview.
	for _, grant := range []bool{false, true} {
		scoped := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
			if action != httpapi.ActionCertificatesOperations {
				return nil
			}
			if grant && r.Method == http.MethodGet && r.PathValue("id") == "alpha" &&
				r.PathValue("operationId") == op.OperationID &&
				r.URL.Path == "/certificates/alpha/operations/"+op.OperationID {
				return nil
			}
			return fastcert.ErrForbidden
		}})
		w := request(scoped, http.MethodGet, "/overview", "", "")
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &ov) != nil {
			t.Fatalf("scoped overview grant=%v: %d %s", grant, w.Code, w.Body.String())
		}
		if grant {
			if len(ov.RecentOperations) != 1 || ov.RecentOperations[0].OperationID != op.OperationID || ov.RecentOperations[0].CertName != "Alpha Site" {
				t.Fatalf("authorized overview: %+v", ov)
			}
		} else if len(ov.RecentOperations) != 0 {
			t.Fatalf("list-only overview exposed operations: %+v", ov)
		}
	}

	// 5. Global operations & deleted cert retention
	opsW := request(h, http.MethodGet, "/operations?cert_name=Alpha&status=adopted&limit=10", "", "")
	if opsW.Code != http.StatusOK {
		t.Fatalf("global operations: %d %s", opsW.Code, opsW.Body.String())
	}
	var opsPage struct {
		Items []struct {
			OperationID string `json:"operation_id"`
			CertName    string `json:"cert_name"`
			Steps       []struct {
				Stage  string `json:"stage"`
				Status string `json:"status"`
			} `json:"steps"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(opsW.Body.Bytes(), &opsPage); err != nil || opsPage.Total != 1 || len(opsPage.Items) != 1 || opsPage.Items[0].OperationID != op.OperationID || len(opsPage.Items[0].Steps) == 0 {
		t.Fatalf("unexpected operations page: %v %s", err, opsW.Body.String())
	}
	for _, tc := range []struct {
		query string
		n     int
	}{
		{"purpose=issue&trigger=manual", 1},
		{"purpose=manual", 0},
		{"trigger=issue", 0},
	} {
		w := request(h, http.MethodGet, "/operations?"+tc.query, "", "")
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != tc.n {
			t.Errorf("independent operation filter %s: %d %s", tc.query, w.Code, w.Body.String())
		}
	}
	opByID := request(h, http.MethodGet, "/operations/"+op.OperationID, "", "")
	if opByID.Code != http.StatusOK || !strings.Contains(opByID.Body.String(), `"cert_name":"Alpha Site"`) {
		t.Fatalf("get operation by id: %d %s", opByID.Code, opByID.Body.String())
	}
}

func TestInventoryAndDNSManagementContract(t *testing.T) {
	ctx := t.Context()
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Shutdown(context.Background())

	if err := m.RegisterDNSProvider(fastcert.DNSProviderDescriptor{
		Name: "cf-fixture", DisplayName: "Cloudflare Fixture", RequiresZone: true, AutoZone: true,
		Fields: []fastcert.DNSCredentialField{{Key: "token", Label: "Token", Secret: true, Required: true}},
	}, func(map[string]string) (fastcert.DNSProvider, error) { return &testableDNS{}, nil }); err != nil {
		t.Fatal(err)
	}

	h := httpapi.NewHandler(httpapi.Config{Manager: m})

	// 1. DNS credential create, test, discover-zone, referencing count, and 409 CREDENTIAL_IN_USE
	credW := request(h, http.MethodPost, "/dns/credentials", `{"id":"cred-cf","name":"CF Prod","provider":"cf-fixture","fields":{"token":"secret-tok"}}`, "")
	if credW.Code != http.StatusCreated {
		t.Fatalf("create cred: %d %s", credW.Code, credW.Body.String())
	}
	credETag := credW.Header().Get("ETag")

	testW := request(h, http.MethodPost, "/dns/credentials/cred-cf/test", `{"domain":"app.example.test"}`, "")
	if testW.Code != http.StatusOK || !strings.Contains(testW.Body.String(), `"ok":true`) || !strings.Contains(testW.Body.String(), `"zone":"example.test"`) {
		t.Fatalf("test dns cred: %d %s", testW.Code, testW.Body.String())
	}

	discW := request(h, http.MethodPost, "/dns/discover-zone", `{"credential_id":"cred-cf","domains":["*.example.test"]}`, "")
	if discW.Code != http.StatusOK || !strings.Contains(discW.Body.String(), `"zone":"example.test"`) {
		t.Fatalf("discover zone: %d %s", discW.Code, discW.Body.String())
	}

	for _, body := range []string{
		`{"id":"c1","name":"Zeta","domains":["zeta.example.test"],"ca":"selfsigned","enabled":true,"auto_renew":true,"labels":{"tier":"edge"}}`,
		`{"id":"c2","name":"Alpha","domains":["alpha.example.test"],"ca":"letsencrypt","challenge_type":"dns-01","dns_credential_id":"cred-cf","enabled":true,"labels":{"tier":"core"}}`,
		`{"id":"c3","name":"Mid","domains":["mid.example.test"],"ca":"selfsigned","enabled":true,"auto_renew":true}`,
	} {
		if w := request(h, http.MethodPost, "/certificates", body, ""); w.Code != http.StatusCreated {
			t.Fatalf("create cert: %d %s", w.Code, w.Body.String())
		}
	}

	// Verify referencing_cert_count = 1 and 409 CREDENTIAL_IN_USE on delete
	listCreds := request(h, http.MethodGet, "/dns/credentials", "", "")
	if listCreds.Code != http.StatusOK || !strings.Contains(listCreds.Body.String(), `"referencing_cert_count":1`) {
		t.Fatalf("expected referencing_cert_count=1: %s", listCreds.Body.String())
	}
	delInUse := request(h, http.MethodDelete, "/dns/credentials/cred-cf", "", credETag)
	if delInUse.Code != http.StatusConflict || !strings.Contains(delInUse.Body.String(), `"code":"CREDENTIAL_IN_USE"`) || !strings.Contains(delInUse.Body.String(), `"referencing_cert_count":1`) {
		t.Fatalf("expected 409 CREDENTIAL_IN_USE, got %d %s", delInUse.Code, delInUse.Body.String())
	}

	// 2. Paginated / sorted / filtered GET /certificates with etag
	page1 := request(h, http.MethodGet, "/certificates?sort=name&order=asc&limit=2", "", "")
	if page1.Code != http.StatusOK {
		t.Fatalf("paginated certs: %d %s", page1.Code, page1.Body.String())
	}
	var p1 struct {
		Items []struct {
			ID   string `json:"id"`
			ETag string `json:"etag"`
		} `json:"items"`
		Total      int    `json:"total"`
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal(page1.Body.Bytes(), &p1); err != nil || p1.Total != 3 || len(p1.Items) != 2 || p1.Items[0].ID != "c2" || p1.Items[0].ETag == "" || p1.NextCursor == "" {
		t.Fatalf("unexpected page1: %+v (%s)", p1, page1.Body.String())
	}
	page2 := request(h, http.MethodGet, "/certificates?sort=name&order=asc&limit=2&cursor="+p1.NextCursor, "", "")
	if page2.Code != http.StatusOK || !strings.Contains(page2.Body.String(), `"id":"c1"`) {
		t.Fatalf("unexpected page2: %d %s", page2.Code, page2.Body.String())
	}
	tagFiltered := request(h, http.MethodGet, "/certificates?tag=tier=edge&q=zeta", "", "")
	if tagFiltered.Code != http.StatusOK || !strings.Contains(tagFiltered.Body.String(), `"id":"c1"`) || strings.Contains(tagFiltered.Body.String(), `"id":"c2"`) {
		t.Fatalf("tag/q filter: %d %s", tagFiltered.Code, tagFiltered.Body.String())
	}

	// 3. Renew-due dry-run preview
	dryW := request(h, http.MethodPost, "/certificates/renew-due", `{"dry_run":true}`, "")
	if dryW.Code != http.StatusOK || !strings.Contains(dryW.Body.String(), `"dry_run":true`) || !strings.Contains(dryW.Body.String(), `"due":2`) {
		t.Fatalf("renew-due dry-run: %d %s", dryW.Code, dryW.Body.String())
	}

	// 4. Batch disable / enable / delete
	// A host grants the batch entry point, but not the second object's
	// canonical write/delete/issue route. Authorization must precede all writes.
	for _, tc := range []struct{ action, method, grant, suffix string }{
		{"disable", http.MethodPut, httpapi.ActionCertificatesWrite, ""},
		{"delete", http.MethodDelete, httpapi.ActionCertificatesDelete, ""},
		{"renew", http.MethodPost, httpapi.ActionCertificatesIssue, "/issue"},
	} {
		denied := httpapi.NewHandler(httpapi.Config{Manager: m, AuthHook: func(r *http.Request, action string) error {
			if r.PathValue("id") == "c3" && r.Method == tc.method && action == tc.grant && r.URL.Path == "/certificates/c3"+tc.suffix {
				return fastcert.ErrForbidden
			}
			return nil
		}})
		blocked := request(denied, http.MethodPost, "/certificates/batch", `{"action":"`+tc.action+`","ids":["c1","c3"]}`, "")
		rec, err := m.GetCertificateRecord(ctx, "c1")
		if blocked.Code != http.StatusForbidden || err != nil || !rec.Enabled || rec.LastOperationID != "" {
			t.Fatalf("batch %s not denied before mutation: HTTP %d, cert=%+v err=%v", tc.action, blocked.Code, rec, err)
		}
	}
	batchW := request(h, http.MethodPost, "/certificates/batch", `{"action":"disable","ids":["c1","c3"]}`, "")
	if batchW.Code != http.StatusOK || !strings.Contains(batchW.Body.String(), `"succeeded":2`) {
		t.Fatalf("batch disable: %d %s", batchW.Code, batchW.Body.String())
	}
	c1, err := m.GetCertificateRecord(ctx, "c1")
	if err != nil || c1.Enabled {
		t.Fatalf("expected c1 disabled: %+v err=%v", c1, err)
	}

	// 5. Preflight structured diagnostic codes
	preW := request(h, http.MethodPost, "/certificates/preflight", `{"domains":["*.example.test"],"ca":"letsencrypt","challenge_type":"http-01"}`, "")
	if preW.Code != http.StatusOK || !strings.Contains(preW.Body.String(), `"code":"CONFIG_WILDCARD_REQUIRES_DNS01"`) || !strings.Contains(preW.Body.String(), `"severity":"error"`) {
		t.Fatalf("preflight diagnostic code: %d %s", preW.Code, preW.Body.String())
	}

	// 6. Control-plane SSE /events
	srv := httptest.NewServer(h)
	defer srv.Close()
	sseCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	scan := bufio.NewScanner(resp.Body)
	waitEvent := func(want string) {
		t.Helper()
		for scan.Scan() {
			if scan.Text() == "event: "+want {
				return
			}
		}
		t.Fatalf("did not receive SSE event %q: %v", want, scan.Err())
	}
	waitEvent("cert.connected")
	if _, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "sse-cert", Domains: []string{"sse.example.test"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	waitEvent("cert.updated")
}
