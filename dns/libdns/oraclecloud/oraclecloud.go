// Package oraclecloud isolates the Oracle Cloud Infrastructure (OCI) SDK-backed
// DNS libdns provider in its own Go module so lightweight builds stay small.
package oraclecloud

import (
	"fmt"
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/oraclecloud"
)

// Descriptor describes the Oracle Cloud Infrastructure DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return clibdns.Describe(fastcert.DNSProviderDescriptor{
		Name:        "oraclecloud",
		DisplayName: "Oracle Cloud DNS",
		Aliases:     []string{"oci", "oci_dns", "oracle_cloud"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth", Label: "Auth Mode", Description: "auto, api_key, user_principal, config_file, environment, or instance_principal.", EnvFallback: "OCI_AUTH"},
			{Key: "config_file", Label: "OCI Config File", EnvFallback: "OCI_CONFIG_FILE"},
			{Key: "config_profile", Label: "OCI Config Profile", EnvFallback: "OCI_CONFIG_PROFILE"},
			{Key: "private_key", Label: "Private Key PEM", Secret: true, EnvFallback: "OCI_PRIVKEY"},
			{Key: "private_key_path", Label: "Private Key Path", EnvFallback: "OCI_PRIVKEY_FILE"},
			{Key: "private_key_passphrase", Label: "Private Key Passphrase", Secret: true, EnvFallback: "OCI_PRIVKEY_PASS"},
			{Key: "tenancy_ocid", Label: "Tenancy OCID", EnvFallback: "OCI_TENANCY_OCID"},
			{Key: "user_ocid", Label: "User OCID", EnvFallback: "OCI_USER_OCID"},
			{Key: "fingerprint", Label: "Key Fingerprint", EnvFallback: "OCI_PUBKEY_FINGERPRINT"},
			{Key: "region", Label: "Region", EnvFallback: "OCI_REGION"},
			{Key: "scope", Label: "Scope (GLOBAL/PRIVATE)", Description: "Leave empty for the provider default.", EnvFallback: "OCI_SCOPE"},
			{Key: "view_id", Label: "Private View ID", EnvFallback: "OCI_VIEW_ID"},
			{Key: "compartment_id", Label: "Compartment ID", EnvFallback: "OCI_COMPARTMENT_OCID"},
		},
	})
}

// New constructs an Oracle Cloud DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	desc := Descriptor()
	creds, err := fastcert.NormalizeDNSCredentials(&desc, creds)
	if err != nil {
		return nil, err
	}
	auth := strings.ToLower(clibdns.Credential(creds, "auth"))
	switch auth {
	case "", "auto", "api_key", "user_principal", "config_file", "environment", "instance_principal":
	default:
		return nil, fmt.Errorf("%w: unsupported DNS credential field auth", fastcert.ErrValidation)
	}
	scope := strings.ToUpper(clibdns.Credential(creds, "scope"))
	switch scope {
	case "", "GLOBAL", "PRIVATE":
	default:
		return nil, fmt.Errorf("%w: unsupported DNS credential field scope", fastcert.ErrValidation)
	}
	return clibdns.NewProvider(&oraclecloud.Provider{
		Auth:                 auth,
		ConfigFile:           clibdns.Credential(creds, "config_file"),
		ConfigProfile:        clibdns.Credential(creds, "config_profile"),
		PrivateKey:           clibdns.Credential(creds, "private_key"),
		PrivateKeyPath:       clibdns.Credential(creds, "private_key_path"),
		PrivateKeyPassphrase: clibdns.Credential(creds, "private_key_passphrase"),
		TenancyOCID:          clibdns.Credential(creds, "tenancy_ocid"),
		UserOCID:             clibdns.Credential(creds, "user_ocid"),
		Fingerprint:          clibdns.Credential(creds, "fingerprint"),
		Region:               clibdns.Credential(creds, "region"),
		Scope:                scope,
		ViewID:               clibdns.Credential(creds, "view_id"),
		CompartmentID:        clibdns.Credential(creds, "compartment_id"),
	})
}

// Register adds Oracle Cloud DNS to the dns/libdns registry.
func Register() error {
	return clibdns.Register(Descriptor(), New)
}
