package httpapi_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastcert/publisher"
)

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
		return request(h, "POST", "/certificates/leaf/publish", body, "", "Test-Proof", proof, "Deny", deny)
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
