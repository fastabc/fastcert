// Package oraclecloud isolates the Oracle Cloud Infrastructure (OCI) SDK-backed
// DNS libdns provider in its own Go module so lightweight builds stay small.
package oraclecloud

import (
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/oraclecloud"
)

// Descriptor describes the Oracle Cloud Infrastructure DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return fastcert.DNSProviderDescriptor{
		Name:        "oraclecloud",
		DisplayName: "Oracle Cloud DNS",
		Aliases:     []string{"oci", "oci_dns", "oracle_cloud"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth", Label: "Auth Mode"},
			{Key: "config_file", Label: "OCI Config File"},
			{Key: "config_profile", Label: "OCI Config Profile"},
			{Key: "private_key", Label: "Private Key PEM", Secret: true},
			{Key: "private_key_path", Label: "Private Key Path"},
			{Key: "private_key_passphrase", Label: "Private Key Passphrase", Secret: true},
			{Key: "tenancy_ocid", Label: "Tenancy OCID"},
			{Key: "user_ocid", Label: "User OCID"},
			{Key: "fingerprint", Label: "Key Fingerprint"},
			{Key: "region", Label: "Region"},
			{Key: "scope", Label: "Scope (GLOBAL/PRIVATE)"},
			{Key: "view_id", Label: "Private View ID"},
			{Key: "compartment_id", Label: "Compartment ID"},
		},
	}
}

// New constructs an Oracle Cloud DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	return clibdns.NewProvider(&oraclecloud.Provider{
		Auth:                 cred(creds, "auth"),
		ConfigFile:           cred(creds, "config_file"),
		ConfigProfile:        cred(creds, "config_profile"),
		PrivateKey:           cred(creds, "private_key"),
		PrivateKeyPath:       cred(creds, "private_key_path"),
		PrivateKeyPassphrase: cred(creds, "private_key_passphrase"),
		TenancyOCID:          cred(creds, "tenancy_ocid"),
		UserOCID:             cred(creds, "user_ocid"),
		Fingerprint:          cred(creds, "fingerprint"),
		Region:               cred(creds, "region"),
		Scope:                cred(creds, "scope"),
		ViewID:               cred(creds, "view_id"),
		CompartmentID:        cred(creds, "compartment_id"),
	})
}

// Register adds Oracle Cloud DNS to the dns/libdns registry.
func Register() {
	clibdns.Register(Descriptor(), New)
}

func cred(creds map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(creds[k]); v != "" {
			return v
		}
	}
	return ""
}
