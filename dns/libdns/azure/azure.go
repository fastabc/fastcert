// Package azure isolates the Azure SDK-backed DNS libdns provider in its own
// Go module so lightweight builds never pull Azure SDK dependencies.
package azure

import (
	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/azure"
)

// Descriptor describes the Azure DNS credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return clibdns.Describe(fastcert.DNSProviderDescriptor{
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
	})
}

// New constructs an Azure DNS fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	desc := Descriptor()
	creds, err := fastcert.NormalizeDNSCredentials(&desc, creds)
	if err != nil {
		return nil, err
	}
	return clibdns.NewProvider(&azure.Provider{
		SubscriptionId:    clibdns.Credential(creds, "subscription_id"),
		ResourceGroupName: clibdns.Credential(creds, "resource_group_name"),
		TenantId:          clibdns.Credential(creds, "tenant_id"),
		ClientId:          clibdns.Credential(creds, "client_id"),
		ClientSecret:      clibdns.Credential(creds, "client_secret"),
	})
}

// Register adds Azure DNS to the dns/libdns registry.
func Register() error {
	return clibdns.Register(Descriptor(), New)
}
