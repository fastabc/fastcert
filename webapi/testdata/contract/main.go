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

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/webapi"
)

func main() {
	m, err := fastcert.New(fastcert.WithDeployHook(func(ctx context.Context, r fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		if r.CertID == "contract-failed" {
			return fastcert.DeployReceipt{}, fmt.Errorf("fixture refused")
		}
		return fastcert.DeployReceipt{OperationID: r.OperationID, Generation: r.Generation, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}, nil
	}))
	if err != nil {
		log.Fatal(err)
	}
	if err = m.RegisterDNSDescriptor(fastcert.DNSProviderDescriptor{Name: "offline", DisplayName: "Offline fixture", Fields: []fastcert.DNSCredentialField{{Key: "token", Label: "Token", Secret: true, Required: true}}}); err != nil {
		log.Fatal(err)
	}
	_, err = m.Configure(context.Background(), fastcert.CertificateRecord{ID: "contract-failed", CA: fastcert.CASelfSigned, Domains: []string{"failed.example"}, Enabled: true})
	if err != nil {
		log.Fatal(err)
	}
	srv := httptest.NewServer(http.StripPrefix("/api/v1/certs", webapi.NewHandler(webapi.Config{Manager: m})))
	defer srv.Close()
	fmt.Println(srv.URL)
	_, _ = io.Copy(io.Discard, os.Stdin)
}
