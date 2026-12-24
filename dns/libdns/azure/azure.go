// Package azure isolates the Azure SDK-backed DNS libdns provider in its own
// Go module so lightweight builds never pull Azure SDK dependencies.
package azure

import (
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/azure"
)

// Descriptor describes the Azure DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return fastcert.DNSProviderDescriptor{
		Name:        "azure",
		DisplayName: "Azure DNS",
		Aliases:     []string{"azure_dns", "azuredns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "subscription_id", Aliases: []string{"subscriptionId"}, Label: "Subscription ID", Required: true, EnvFallback: "AZURE_SUBSCRIPTION_ID"},
			{Key: "resource_group_name", Aliases: []string{"resourceGroupName"}, Label: "Resource Group Name", Required: true, EnvFallback: "AZURE_RESOURCE_GROUP"},
			{Key: "tenant_id", Aliases: []string{"tenantId"}, Label: "Tenant ID", EnvFallback: "AZURE_TENANT_ID"},
			{Key: "client_id", Aliases: []string{"clientId"}, Label: "Client ID", EnvFallback: "AZURE_CLIENT_ID"},
			{Key: "client_secret", Aliases: []string{"clientSecret"}, Label: "Client Secret", Secret: true, EnvFallback: "AZURE_CLIENT_SECRET"},
		},
	}
}

// New constructs an Azure DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	return clibdns.NewProvider(&azure.Provider{
		SubscriptionId:    cred(creds, "subscription_id", "subscriptionId"),
		ResourceGroupName: cred(creds, "resource_group_name", "resourceGroupName"),
		TenantId:          cred(creds, "tenant_id", "tenantId"),
		ClientId:          cred(creds, "client_id", "clientId"),
		ClientSecret:      cred(creds, "client_secret", "clientSecret"),
	})
}

// Register adds Azure DNS to the dns/libdns registry.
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
