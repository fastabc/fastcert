package fastcert

import (
	"context"
	"testing"
)

type incompleteProof struct{}

func (incompleteProof) Check(context.Context, []string, []string) ([]DomainProofCheckItem, error) {
	return []DomainProofCheckItem{{Identifier: "one.test", Verified: true}}, nil
}
func TestDomainProofMustCoverEveryTarget(t *testing.T) {
	ctx := t.Context()
	var deployed bool
	m, _ := New(WithDomainProof(incompleteProof{}), WithDeployHook(func(context.Context, DeployRequest) (DeployReceipt, error) {
		deployed = true
		return DeployReceipt{}, nil
	}))
	rec, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "proof", Domains: []string{"one.test", "two.test"}, CA: CASelfSigned, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	items, err := m.Preflight(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	denied := false
	for _, item := range items {
		if item.Check == "domain_proof" && item.Status == "error" {
			denied = true
		}
	}
	if !denied {
		t.Fatal("preflight accepted incomplete proof")
	}
	op, err := m.Issue(ctx, rec.ID, IssueOptions{})
	if err == nil || op.State != StateIssueFailed || deployed {
		t.Fatal("issue accepted incomplete proof", err)
	}
}
