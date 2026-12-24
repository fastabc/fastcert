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
			{Key: "auth", Label: "Auth Mode", EnvFallback: "OCI_AUTH"},
			{Key: "config_file", Label: "OCI Config File", EnvFallback: "OCI_CONFIG_FILE"},
			{Key: "config_profile", Label: "OCI Config Profile", EnvFallback: "OCI_CONFIG_PROFILE"},
			{Key: "private_key", Label: "Private Key PEM", Secret: true, EnvFallback: "OCI_PRIVKEY"},
			{Key: "private_key_path", Label: "Private Key Path", EnvFallback: "OCI_PRIVKEY_FILE"},
			{Key: "private_key_passphrase", Label: "Private Key Passphrase", Secret: true, EnvFallback: "OCI_PRIVKEY_PASS"},
			{Key: "tenancy_ocid", Label: "Tenancy OCID", EnvFallback: "OCI_TENANCY_OCID"},
			{Key: "user_ocid", Label: "User OCID", EnvFallback: "OCI_USER_OCID"},
			{Key: "fingerprint", Label: "Key Fingerprint", EnvFallback: "OCI_PUBKEY_FINGERPRINT"},
			{Key: "region", Label: "Region", EnvFallback: "OCI_REGION"},
			{Key: "scope", Label: "Scope (GLOBAL/PRIVATE)", EnvFallback: "OCI_SCOPE"},
			{Key: "view_id", Label: "Private View ID", EnvFallback: "OCI_VIEW_ID"},
			{Key: "compartment_id", Label: "Compartment ID", EnvFallback: "OCI_COMPARTMENT_OCID"},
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
func Register() error {
	return clibdns.Register(Descriptor(), New)
}

func cred(creds map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(creds[k]); v != "" {
			return v
		}
	}
	return ""
}
