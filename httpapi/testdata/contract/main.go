// Local-only fixture for FastUI native adapter verification, without CA or cloud services.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fastabc/fastcert/publisher"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
)

func main() {
	var renewalDeploys atomic.Int32
	m, err := fastcert.New(fastcert.WithIssuer(offlineIssuer{}), fastcert.WithDeployHook(func(ctx context.Context, r fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		if r.CertID == "contract-renew" && renewalDeploys.Add(1) == 2 {
			select {
			case <-time.After(2 * time.Second):
				return fastcert.DeployReceipt{}, fmt.Errorf("fixture renewal deployment refused")
			case <-ctx.Done():
				return fastcert.DeployReceipt{}, ctx.Err()
			}
		}
		if r.CertID == "contract-failed" {
			return fastcert.DeployReceipt{}, fmt.Errorf("fixture refused")
		}
		return fastcert.DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		log.Fatal(err)
	}
	if err = m.RegisterDNSProviderFactory("offline", func(map[string]string) (fastcert.DNSProvider, error) { return offlineDNS{}, nil }); err != nil {
		log.Fatal(err)
	}
	if err = m.RegisterDNSProviderDescriptor(fastcert.DNSProviderDescriptor{Name: "offline", DisplayName: "Offline fixture", Fields: []fastcert.DNSCredentialField{
		{Key: "token", Label: "Token", EnvFallback: "OFFLINE_DNS_TOKEN", Secret: true, Required: true, Aliases: []string{"api_token"}, Description: "Offline synthetic credential"},
		{Key: "ttl", Label: "TTL", Type: "integer", Default: "600", Required: true, Description: "Record TTL in seconds"},
		{Key: "enabled", Label: "Enabled", Type: "boolean", Default: "true"},
		{Key: "timeout", Label: "Timeout", Type: "duration", Default: "30s"},
		{Key: "region", Label: "Region", Type: "string", Placeholder: "example-zone"},
	}}); err != nil {
		log.Fatal(err)
	}
	if err = m.RegisterDNSProvider(fastcert.DNSProviderDescriptor{
		Name:         "offline-zoned",
		DisplayName:  "Offline zoned fixture",
		RequiresZone: true,
		Fields: []fastcert.DNSCredentialField{
			{Key: "token", Label: "Token", Secret: true, Required: true, Description: "Offline zoned synthetic credential"},
		},
	}, func(map[string]string) (fastcert.DNSProvider, error) { return offlineZonedDNS{}, nil }); err != nil {
		log.Fatal(err)
	}
	if err = m.RegisterDNSProvider(fastcert.DNSProviderDescriptor{
		Name:         "offline-auto-zoned",
		DisplayName:  "Offline auto-zoned fixture",
		RequiresZone: true,
		AutoZone:     true,
		Fields: []fastcert.DNSCredentialField{
			{Key: "token", Label: "Token", Secret: true, Required: true, Description: "Offline zoned synthetic credential"},
		},
	}, func(map[string]string) (fastcert.DNSProvider, error) { return offlineZonedDNS{auto: true}, nil }); err != nil {
		log.Fatal(err)
	}
	if err = m.RegisterDNSProvider(fastcert.DNSProviderDescriptor{
		Name: "offline-fixed-zone", DisplayName: "Offline host-fixed zone fixture", RequiresZone: true,
		Fields: []fastcert.DNSCredentialField{{Key: "token", Label: "Token", Secret: true, Required: true}},
	}, func(map[string]string) (fastcert.DNSProvider, error) {
		return offlineZonedDNS{fixed: "example.test"}, nil
	}); err != nil {
		log.Fatal(err)
	}
	_, err = m.UpsertCertificate(context.Background(), fastcert.CertificateRecord{ID: "contract-failed", CA: fastcert.CASelfSigned, Domains: []string{"failed.example"}, Enabled: true})
	if err != nil {
		log.Fatal(err)
	}
	if _, err = m.UpsertCertificate(context.Background(), fastcert.CertificateRecord{ID: "contract-renew", Name: "Contract Renewal", Domains: []string{"renew.example"}, CA: fastcert.CASelfSigned, Enabled: true}); err != nil {
		log.Fatal(err)
	}
	if _, err = m.Issue(context.Background(), "contract-renew", fastcert.IssueOptions{}); err != nil {
		log.Fatal(err)
	}
	root := os.Getenv("FASTCERT_CONTRACT_PUBLISH_ROOT")
	if root == "" {
		root, err = os.MkdirTemp("", "fastcert-contract-")
		if err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(root)
	}
	var targets []httpapi.PublishTarget
	for _, id := range []string{"fixture-public", "fixture-key", "fixture-denied"} {
		dir := filepath.Join(root, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(dir)
		key := id == "fixture-key"
		pub, err := publisher.NewVersionedPublisher([]string{dir}, key, nil)
		if err != nil {
			log.Fatal(err)
		}
		targets = append(targets, httpapi.PublishTarget{ID: id, Name: id, Node: "fixture-node", Layout: "versioned", IncludeKey: key,
			Authorize: func(*http.Request, string) error {
				if id == "fixture-denied" {
					return fastcert.ErrForbidden
				}
				return nil
			},
			Publish: func(ctx context.Context, certID string, b fastcert.CertificateBundle) (httpapi.FilePublishReceipt, error) {
				if !key && len(b.KeyPEM) != 0 {
					return httpapi.FilePublishReceipt{}, fastcert.ErrForbidden
				}
				_, err := pub.Publish(ctx, dir, certID, b)
				if err != nil {
					return httpapi.FilePublishReceipt{}, err
				}
				files := []string{certID + "/current/cert.pem", certID + "/current/fullchain.pem"}
				if len(b.ChainPEM) > 0 {
					files = append(files, certID+"/current/chain.pem")
				}
				if key {
					files = append(files, certID+"/current/privkey.pem")
				}
				return httpapi.FilePublishReceipt{Generation: b.Generation, SHA256Fingerprint: b.Info.SHA256Fingerprint, Files: files}, nil
			},
		})
	}
	cfg := httpapi.Config{Manager: m, PublishTargets: targets, AuthHook: func(r *http.Request, action string) error {
		if action == "certificates.runs" && r.Header.Get("X-FastCert-Fixture-List-Only") == "1" {
			return fastcert.ErrForbidden
		}
		return nil
	}, StepUpHook: func(r *http.Request, _ string) error {
		if r.Header.Get("X-FastUI-Step-Up") == "" {
			return httpapi.ErrStepUpRequired
		}
		if r.Header.Get("X-FastUI-Step-Up") != "fixture-step-up" {
			return fastcert.ErrForbidden
		}
		return nil
	}}
	explicit := httpapi.NewHandler(cfg)
	cfg.AuthHook = nil
	outer := httpapi.NewHandler(cfg)
	srv := httptest.NewServer(http.StripPrefix("/api/v1/certs", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-FastCert-Fixture-Outer-Auth") != "1" {
			explicit.ServeHTTP(w, r)
			return
		}
		// Test-only outer-router admission. Explicit full tester grant for
		// runs/mutations; a list-only caller can only read certificate metadata.
		if r.Header.Get("X-FastCert-Fixture-List-Only") == "1" &&
			(r.Method != http.MethodGet || strings.Contains(r.URL.Path, "/operations")) {
			http.Error(w, "fixture forbidden", http.StatusForbidden)
			return
		}
		outer.ServeHTTP(w, r)
	})))
	defer srv.Close()
	fmt.Println(srv.URL)
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// Offline provider only allows construction and never issues a network request.
type offlineDNS struct{}

func (offlineDNS) Present(context.Context, fastcert.DNSTarget) error {
	return fastcert.ErrDNSUnavailable
}
func (offlineDNS) CleanUp(context.Context, fastcert.DNSTarget) error {
	return fastcert.ErrDNSUnavailable
}

type offlineZonedDNS struct {
	offlineDNS
	fixed string
	auto  bool
}

func (d offlineZonedDNS) DefaultZone() string { return d.fixed }

func (offlineZonedDNS) ExactCleanup() bool { return false }

func (d offlineZonedDNS) PrepareTarget(ctx context.Context, target fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	if err := ctx.Err(); err != nil {
		return fastcert.DNSTarget{}, err
	}
	zone := strings.ToLower(strings.TrimSpace(target.Zone))
	if zone == "" && d.auto {
		for _, candidate := range []string{"sub.example.test", "auth.example.test", "example.test", "other.test"} {
			if target.EffectiveFQDN == candidate+"." || strings.HasSuffix(target.EffectiveFQDN, "."+candidate+".") {
				zone = candidate
				break
			}
		}
		if zone == "" {
			return fastcert.DNSTarget{}, &fastcert.DiagnosticError{Detail: "libdns: no managed DNS zone matches challenge owner", Err: fastcert.ErrValidation}
		}
	}
	if zone == "" {
		return fastcert.DNSTarget{}, &fastcert.DiagnosticError{Detail: "libdns: explicit DNS zone is required", Err: fastcert.ErrValidation}
	}
	if !strings.HasSuffix(zone, ".") {
		zone += "."
	}
	fqdn := strings.ToLower(strings.TrimSpace(target.EffectiveFQDN))
	if fqdn == "" {
		fqdn = strings.ToLower(strings.TrimSpace(target.FQDN))
	}
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	if fqdn != zone && !strings.HasSuffix(fqdn, "."+zone) {
		return fastcert.DNSTarget{}, &fastcert.DiagnosticError{Detail: "libdns: challenge owner is outside configured DNS zone", Err: fastcert.ErrValidation}
	}
	target.Zone = strings.TrimSuffix(zone, ".")
	return target, nil
}

// Preflight can verify the issuer is wired; accidental issue attempts stay offline.
type offlineIssuer struct{}

func (offlineIssuer) Open(context.Context, fastcert.AccountInput, *http.Client) (fastcert.Session, error) {
	return nil, fmt.Errorf("fixture issuer is offline")
}
