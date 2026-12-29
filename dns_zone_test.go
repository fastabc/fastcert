package fastcert

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type zoneFixture struct {
	prepare func(context.Context, DNSTarget) (DNSTarget, error)
	present func(context.Context, DNSTarget) error
	clean   func(context.Context, DNSTarget) error
}

func (z zoneFixture) PrepareTarget(ctx context.Context, target DNSTarget) (DNSTarget, error) {
	return z.prepare(ctx, target)
}
func (zoneFixture) ExactCleanup() bool { return true }
func (z zoneFixture) Present(ctx context.Context, target DNSTarget) error {
	return z.present(ctx, target)
}
func (z zoneFixture) CleanUp(ctx context.Context, target DNSTarget) error {
	return z.clean(ctx, target)
}

func dnsZoneCheck(t *testing.T, m *Manager, ctx context.Context, rec CertificateRecord) PreflightItem {
	t.Helper()
	items, err := m.Preflight(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	var found []PreflightItem
	for _, item := range items {
		if item.Check == "dns_zone" {
			found = append(found, item)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected one dns_zone item, got %d", len(found))
	}
	return found[0]
}

func registerZoneFixture(t *testing.T, m *Manager, name string, auto bool, z zoneFixture) {
	t.Helper()
	if err := m.RegisterDNSProvider(DNSProviderDescriptor{Name: name, RequiresZone: true, AutoZone: auto},
		func(map[string]string) (DNSProvider, error) { return z, nil }); err != nil {
		t.Fatal(err)
	}
}

func TestDNSAutoZonePreflightRoutes(t *testing.T) {
	ctx := t.Context()
	m, _ := New()
	var attempts int
	p := zoneFixture{prepare: func(callCtx context.Context, target DNSTarget) (DNSTarget, error) {
		attempts++
		if _, ok := callCtx.Deadline(); !ok {
			t.Fatal("DNS discovery has no deadline")
		}
		if target.Zone != "" {
			return target, nil
		}
		for _, zone := range []string{"sub.example.test", "auth.example.test", "example.test", "other.test"} {
			if target.EffectiveFQDN == zone+"." || strings.HasSuffix(target.EffectiveFQDN, "."+zone+".") {
				target.Zone = zone
				return target, nil
			}
		}
		return DNSTarget{}, errors.New("opaque provider secret=marker")
	}}
	registerZoneFixture(t, m, "automatic", true, p)
	registerZoneFixture(t, m, "manual", false, p)
	rec := CertificateRecord{CA: CALetsEncrypt, Domains: []string{"*.sub.example.test", "example.test", "other.test"},
		Enabled: true, ChallengeType: ChallengeDNS01, DNSProvider: "automatic"}
	want := []DNSZoneResult{
		{Identifier: "*.sub.example.test", Zone: "sub.example.test", EffectiveFQDN: "_acme-challenge.sub.example.test."},
		{Identifier: "example.test", Zone: "example.test", EffectiveFQDN: "_acme-challenge.example.test."},
		{Identifier: "other.test", Zone: "other.test", EffectiveFQDN: "_acme-challenge.other.test."},
	}
	it := dnsZoneCheck(t, m, ctx, rec)
	if it.Status != PreflightStatusOK || !slices.Equal(it.DNSZones, want) || !strings.Contains(it.Detail, "DNS write permissions not checked") || !strings.Contains(it.Detail, "sub.example.test") {
		t.Fatalf("auto zone projection mismatch: %+v", it)
	}
	jsonBytes, err := json.Marshal(it)
	if err != nil || strings.Contains(string(jsonBytes), "key_auth") || strings.Contains(string(jsonBytes), "value") {
		t.Fatal("unexpected TXT/secret fields in projection", err)
	}
	rec.Domains = append(rec.Domains, "unknown.invalid")
	it = dnsZoneCheck(t, m, ctx, rec)
	if it.Status != PreflightStatusError || !slices.Equal(it.DNSZones, want) || strings.Contains(it.Detail, "marker") {
		t.Fatalf("partial auto zone projection mismatch: %+v", it)
	}
	rec.Domains = []string{"*.sub.example.test"}
	rec.DNSZone = "example.test"
	it = dnsZoneCheck(t, m, ctx, rec)
	if it.Status != PreflightStatusOK || len(it.DNSZones) != 1 || it.DNSZones[0].Zone != "example.test" {
		t.Fatalf("explicit parent override not honored: %+v", it)
	}
	rec.DNSZone, rec.DNSCNAMETarget = "", "_acme-challenge.entry.auth.example.test"
	it = dnsZoneCheck(t, m, ctx, rec)
	if it.Status != PreflightStatusOK || len(it.DNSZones) != 1 || it.DNSZones[0].Zone != "auth.example.test" || it.DNSZones[0].EffectiveFQDN != rec.DNSCNAMETarget+"." {
		t.Fatalf("delegated target not used for discovery: %+v", it)
	}
	before := attempts
	rec.DNSProvider = "manual"
	it = dnsZoneCheck(t, m, ctx, rec)
	if it.Status != PreflightStatusError || attempts != before || len(it.DNSZones) != 0 {
		t.Fatal("explicit-only descriptor attempted auto discovery")
	}
	descriptors := m.DNSProviderDescriptors()
	if len(descriptors) != 2 || !descriptors[0].RequiresZone || !descriptors[0].AutoZone || descriptors[1].AutoZone {
		t.Fatal("auto zone capability lost in registry snapshot")
	}
	if err := m.RegisterDNSProviderDescriptor(DNSProviderDescriptor{Name: "invalid", AutoZone: true}); !errors.Is(err, ErrValidation) {
		t.Fatal("inconsistent descriptor accepted", err)
	}
}

func TestDNSAutoZonePreflightDeadlineAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := New()
		var attempts int
		p := zoneFixture{prepare: func(ctx context.Context, target DNSTarget) (DNSTarget, error) {
			attempts++
			select {
			case <-time.After(15 * time.Second):
				target.Zone = "example.test"
				return target, nil
			case <-ctx.Done():
				return DNSTarget{}, ctx.Err()
			}
		}}
		registerZoneFixture(t, m, "bounded", true, p)
		rec := CertificateRecord{CA: CALetsEncrypt, Domains: []string{"a.example.test", "b.example.test", "c.example.test"}, ChallengeType: ChallengeDNS01, DNSProvider: "bounded"}
		begin := time.Now()
		item := dnsZoneCheck(t, m, t.Context(), rec)
		if item.Status != PreflightStatusError || len(item.DNSZones) != 1 || !strings.Contains(item.Detail, "timed out") || attempts != 2 || time.Since(begin) != 20*time.Second {
			t.Fatalf("preflight did not share timeout budget: %+v attempts=%d elapsed=%s", item, attempts, time.Since(begin))
		}
		canceled, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		if _, err := m.Preflight(canceled, rec); !errors.Is(err, context.Canceled) {
			t.Fatalf("caller cancellation did not propagate: %v", err)
		}
	})
}

func TestDNSPreparedTargetCannotRebind(t *testing.T) {
	tgt := BuildDNSTarget("app.example.test", "token.thumb", "example.test", "", 60)
	for _, tc := range []struct {
		name   string
		mutate func(*DNSTarget)
	}{
		{"explicit zone", func(t *DNSTarget) { t.Zone = "test" }},
		{"effective owner", func(t *DNSTarget) { t.EffectiveFQDN = "different.example.test." }},
		{"TXT value", func(t *DNSTarget) { t.Value = DNS01Value("other.thumb") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := zoneFixture{prepare: func(_ context.Context, target DNSTarget) (DNSTarget, error) { tc.mutate(&target); return target, nil }}
			_, _, err := prepareDNSRecord(t.Context(), resolvedDNSProvider{provider: p, name: "rebind"}, "", tgt)
			if !errors.Is(err, ErrValidation) {
				t.Fatal("rebound target accepted", err)
			}
		})
	}
}

func TestDNSAutoZoneCheckpointAndRecordedRecovery(t *testing.T) {
	ctx := t.Context()
	m, _ := New()
	var run flight
	run.manager = m
	const zone = "auth.example.test"
	const owner = "_acme-challenge.app.auth.example.test."
	var discover, cleanupCalls int
	f := zoneFixture{
		prepare: func(ctx context.Context, target DNSTarget) (DNSTarget, error) {
			if target.Zone == "" {
				discover++
				var op Operation
				if err := getJSON(ctx, m.ledger(), CollOperations, run.op.OperationID, &op); err != nil || len(op.DNSRecords) != 0 {
					t.Fatal("discovery did not precede record checkpoint", err)
				}
				target.Zone = zone
			}
			return target, nil
		},
		present: func(ctx context.Context, target DNSTarget) error {
			var op Operation
			if err := getJSON(ctx, m.ledger(), CollOperations, run.op.OperationID, &op); err != nil {
				t.Fatal(err)
			}
			if len(op.DNSRecords) != 1 {
				t.Fatal("record checkpoint missing before Present")
			}
			rec := op.DNSRecords[0]
			if target.Zone != zone || target.EffectiveFQDN != owner || rec.Zone != zone || rec.EffectiveFQDN != owner || rec.Value != target.Value || rec.CleanupMode != dnsCleanupExact {
				t.Fatal("wrong effective route in persisted checkpoint")
			}
			return errors.New("synthetic publication interrupted")
		},
		clean: func(ctx context.Context, target DNSTarget) error {
			cleanupCalls++
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("cleanup unbounded")
			}
			if target.Zone != zone || target.EffectiveFQDN != owner || target.Value != DNS01Value("token.thumb") || target.KeyAuth != "" || target.Token != "" {
				t.Fatal("cleanup did not use recorded explicit route")
			}
			return nil
		},
	}
	registerZoneFixture(t, m, "auto", true, f)
	if _, err := m.UpsertCertificate(ctx, CertificateRecord{ID: "zone", CA: CALetsEncrypt, Domains: []string{"app.example.test"}, Enabled: true, ChallengeType: ChallengeDNS01, DNSProvider: "auto", DNSCNAMETarget: owner}); err != nil {
		t.Fatal(err)
	}
	callCtx, done, err := run.beginIssue(ctx, "zone", IssueOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	run.op.State = StateIssuing
	pending := []pendingAuth{{auth: Authorization{Identifier: "app.example.test", Type: "dns"}, ch: Challenge{KeyAuthorization: "token.thumb"}}}
	// Model interruption after durable record checkpoint and possible provider
	// publication. Do not call the in-process cleanup; Recover must replay it.
	if _, err := run.prepareDNS01Challenges(callCtx, pending, ""); err == nil {
		t.Fatal("fixture publication unexpectedly succeeded")
	}
	_ = run.failIssue(callCtx, "dns_interrupted", errors.New("fixture stopped"))
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	var op Operation
	if err := getJSON(ctx, m.ledger(), CollOperations, run.op.OperationID, &op); err != nil {
		t.Fatal(err)
	}
	if discover != 1 || cleanupCalls != 1 || len(op.DNSRecords) != 1 || op.DNSRecords[0].CleanupStatus != "cleaned" {
		t.Fatalf("recovered route incorrectly: discovery=%d cleanup=%d records=%+v", discover, cleanupCalls, op.DNSRecords)
	}
}

type fixedZoneFixture struct {
	zoneFixture
	zone string
}

func (f fixedZoneFixture) DefaultZone() string { return f.zone }

func TestDNSExplicitHostDefaultAndDelegatedApex(t *testing.T) {
	ctx := t.Context()
	const apex = "_acme-challenge.example.test"
	var visits []string
	p := fixedZoneFixture{zone: apex, zoneFixture: zoneFixture{prepare: func(_ context.Context, target DNSTarget) (DNSTarget, error) {
		if target.Zone == "" {
			t.Fatal("explicit-only provider asked to discover")
		}
		visits = append(visits, target.Zone)
		return target, nil
	}}}
	m, _ := New()
	if err := m.RegisterDNSProvider(DNSProviderDescriptor{Name: "fixed", RequiresZone: true}, func(map[string]string) (DNSProvider, error) { return p, nil }); err != nil {
		t.Fatal(err)
	}
	rec := CertificateRecord{CA: CALetsEncrypt, Domains: []string{"example.test"}, ChallengeType: ChallengeDNS01, DNSProvider: "fixed"}
	for _, tc := range []struct{ requested, want string }{{"", apex}, {"EXAMPLE.TEST.", "example.test"}} {
		rec.DNSZone = tc.requested
		check := dnsZoneCheck(t, m, ctx, rec)
		if check.Status != PreflightStatusOK || len(check.DNSZones) != 1 || check.DNSZones[0].Zone != tc.want {
			t.Fatalf("preflight route: %+v", check)
		}
		target := BuildDNSTarget(rec.Domains[0], "token.thumb", rec.DNSZone, "", 60)
		r, sent, err := prepareDNSRecord(ctx, resolvedDNSProvider{provider: p, name: "fixed", requiresZone: true}, "", target)
		if err != nil {
			t.Fatal(err)
		}
		recorded, ok := r.exactTarget()
		if !ok || sent.Zone != tc.want || recorded.Zone != tc.want || recorded.EffectiveFQDN != apex+"." {
			t.Fatalf("route changed across checkpoint: sent=%q recorded=%q valid=%v", sent.Zone, recorded.Zone, ok)
		}
	}
	before := len(visits)
	for _, zone := range []string{".", ".example.test", "example.test..", "*.example.test"} {
		rec.DNSZone = zone
		check := dnsZoneCheck(t, m, ctx, rec)
		if check.Status != PreflightStatusError {
			t.Fatalf("malformed explicit zone %q accepted", zone)
		}
		target := BuildDNSTarget(rec.Domains[0], "token.thumb", zone, "", 60)
		if _, _, err := prepareDNSRecord(ctx, resolvedDNSProvider{provider: p, name: "fixed", requiresZone: true}, "", target); !errors.Is(err, ErrValidation) {
			t.Fatalf("malformed explicit zone %q not rejected before issuance: %v", zone, err)
		}
	}
	if before != len(visits) {
		t.Fatal("malformed explicit zone reached provider")
	}
}

func TestDNSZonePreflightHonorsDomainProofBeforeProvider(t *testing.T) {
	m, _ := New(WithDomainProof(incompleteProof{}))
	if err := m.RegisterDNSProvider(DNSProviderDescriptor{Name: "auto", RequiresZone: true, AutoZone: true}, func(map[string]string) (DNSProvider, error) {
		t.Fatal("provider consulted before host approved every identifier")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	items, err := m.Preflight(t.Context(), CertificateRecord{CA: CALetsEncrypt, Domains: []string{"one.test", "two.test"}, ChallengeType: ChallengeDNS01, DNSProvider: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(items, func(it PreflightItem) bool { return it.Check == "domain_proof" && it.Status == PreflightStatusError }) {
		t.Fatal("missing proof error", items)
	}
}
