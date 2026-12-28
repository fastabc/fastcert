package fastcert_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
)

func TestCertificateLabels(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	rec := fastcert.CertificateRecord{ID: "labels", CA: fastcert.CASelfSigned, Domains: []string{"app.example.test"}, Enabled: true}
	for _, key := range []string{"", strings.Repeat("a", 64), "tenant:", "group name", "é", "KeYId", "SECRET_ID", "token2", "password", "private.key", "eab_kid", "api-key", "accessKey", "client_secret", "HMAC"} {
		rec.Labels = map[string]string{key: "private-marker"}
		if _, err := m.UpsertCertificate(ctx, rec); !errors.Is(err, fastcert.ErrValidation) || strings.Contains(err.Error(), "private-marker") {
			t.Errorf("expected safe validation error for key %q", key)
		}
	}
	for _, value := range []string{strings.Repeat("a", 129), "two words", "\t", "\n", "\x7f", "é"} {
		rec.Labels = map[string]string{"tenant": value}
		if _, err := m.UpsertCertificate(ctx, rec); !errors.Is(err, fastcert.ErrValidation) {
			t.Error("accepted invalid label value")
		}
	}
	items, err := m.Preflight(ctx, rec)
	if err != nil || items[len(items)-1].Status != fastcert.PreflightStatusError {
		t.Fatal("preflight did not check labels", err)
	}
	rec.Labels = map[string]string{strings.Repeat("x", 63): strings.Repeat("a", 128), "mesh_dist": ""}
	for i := range 14 {
		rec.Labels[fmt.Sprintf("group.%d", i)] = "one"
	}
	saved, err := m.UpsertCertificate(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Labels["extra"] = "one"
	if _, err := m.UpsertCertificate(ctx, rec); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatal("accepted more than 16 labels")
	}
	got, err := m.GetCertificateRecord(ctx, rec.ID)
	if err != nil || len(got.Labels) != 16 || !maps.Equal(got.Labels, saved.Labels) {
		t.Fatal("labels did not round-trip independently", err)
	}
}

func TestDeployLabelsAndTrigger(t *testing.T) {
	ctx := t.Context()
	var m *fastcert.Manager
	var err error
	var triggers []string
	var fail bool
	var failedFingerprint string
	tenant := "alpha"
	m, err = fastcert.New(fastcert.WithDeployHook(func(ctx context.Context, req fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		triggers = append(triggers, req.Trigger)
		if req.IsRollback != (req.Trigger == "rollback") || req.Labels["tenant"] != tenant {
			t.Fatal("wrong deployment metadata")
		}
		req.Labels["tenant"] = "hook-edit"
		defer clear(req.Bundle.KeyPEM) // a host can discard its key after deploying or failing
		rec, err := m.GetCertificateRecord(ctx, req.CertID)
		if err != nil {
			t.Fatal(err)
		}
		rec.Labels["tenant"] = "changed"
		if _, err := m.UpsertCertificate(ctx, rec); !errors.Is(err, fastcert.ErrConflict) {
			t.Fatal("allowed routing change during deployment", err)
		}
		if fail {
			failedFingerprint = req.Bundle.Info.SHA256Fingerprint
			return fastcert.DeployReceipt{}, errors.New("unconfirmed")
		}
		if failedFingerprint != "" && failedFingerprint != req.Bundle.Info.SHA256Fingerprint {
			t.Fatal("retry did not reuse candidate")
		}
		return fastcert.DeployReceipt{OperationID: req.OperationID, Generation: req.Generation, SHA256Fingerprint: req.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := m.UpsertCertificate(ctx, fastcert.CertificateRecord{ID: "app", Domains: []string{"app.example.test"}, CA: fastcert.CASelfSigned, Enabled: true, Labels: map[string]string{"tenant": tenant}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{Trigger: "rollback", Purpose: "rollback"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{Force: true, Trigger: "scheduler"}); err != nil {
		t.Fatal(err)
	}
	tenant = "beta"
	rec.Labels["tenant"] = tenant
	edited, err := m.UpdateCertificateIfVersion(ctx, rec, nil, rec.ConfigVersion)
	if err != nil || edited.IssuanceVersion != rec.IssuanceVersion || edited.ConfigVersion == rec.ConfigVersion {
		t.Fatal("label edit must only advance configuration version", err)
	}
	rolled, err := m.RollbackBundleVersion(ctx, rec.ID, 1, fastcert.RollbackOptions{ExpectedConfigVersion: edited.ConfigVersion})
	if err != nil || rolled.Labels["tenant"] != tenant {
		t.Fatal("rollback lost current labels", err)
	}
	fail = true
	if _, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{}); err == nil {
		t.Fatal("expected deploy failure")
	}
	rolled.Labels["tenant"] = "elsewhere"
	if _, err := m.UpsertCertificate(ctx, rolled); !errors.Is(err, fastcert.ErrCandidateNeedsReview) {
		t.Fatal("unconfirmed deployment allowed rerouting", err)
	}
	fail = false
	if _, err := m.Issue(ctx, rec.ID, fastcert.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(triggers, ","); got != "issue,renew,rollback,renew,renew" {
		t.Fatalf("unexpected deploy sequence %q", got)
	}
}
