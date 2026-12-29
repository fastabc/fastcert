// Package route53 isolates the AWS SDK v2-backed Route 53 libdns provider
// in its own Go module so lightweight builds never pull AWS dependencies.
package route53

import (
	"fmt"
	"strconv"
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/route53"
)

// Descriptor describes the Route 53 credential schema.
func Descriptor() fastcert.DNSProviderDescriptor {
	return clibdns.Describe(fastcert.DNSProviderDescriptor{
		Name:        "route53",
		DisplayName: "AWS Route 53",
		Aliases:     []string{"aws_route53"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Aliases: []string{"accessKeyID", "accessKeyId"}, Label: "Access Key ID", EnvFallback: "AWS_ACCESS_KEY_ID"},
			{Key: "secret_access_key", Aliases: []string{"secretAccessKey"}, Label: "Secret Access Key", Secret: true, EnvFallback: "AWS_SECRET_ACCESS_KEY"},
			{Key: "session_token", Aliases: []string{"token"}, Label: "Session Token", Secret: true, EnvFallback: "AWS_SESSION_TOKEN"},
			{Key: "region", Label: "Region", EnvFallback: "AWS_REGION"},
			{Key: "profile", Label: "AWS Profile", EnvFallback: "AWS_PROFILE"},
			{Key: "max_retries", Type: "integer", Description: "Optional SDK retry count.", Label: "Maximum Retries", EnvFallback: "AWS_MAX_RETRIES"},
			{Key: "route53_max_wait", Type: "duration", Description: "Optional Go duration, for example 30s.", Label: "Maximum Wait", EnvFallback: "AWS_ROUTE53_MAX_WAIT"},
			{Key: "wait_for_route53_sync", Type: "boolean", Label: "Wait for Sync", EnvFallback: "AWS_WAIT_FOR_ROUTE53_SYNC"},
			{Key: "skip_route53_sync_on_delete", Type: "boolean", Label: "Skip Sync on Delete", EnvFallback: "AWS_SKIP_ROUTE53_SYNC_ON_DELETE"},
			{Key: "hosted_zone_id", Aliases: []string{"zone_id"}, Label: "Hosted Zone ID", EnvFallback: "AWS_HOSTED_ZONE_ID"},
		},
	})
}

// New constructs a Route 53 fastcert.DNSProvider from credential fields.
func New(creds map[string]string) (fastcert.DNSProvider, error) {
	desc := Descriptor()
	creds, err := fastcert.NormalizeDNSCredentials(&desc, creds)
	if err != nil {
		return nil, err
	}
	var maxRetries int
	if value := creds["max_retries"]; value != "" {
		// The shared descriptor accepts an int64; the upstream SDK uses int.
		maxRetries, err = strconv.Atoi(value)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid value for DNS credential field max_retries", fastcert.ErrValidation)
		}
	}
	var maxWait time.Duration
	if value := creds["route53_max_wait"]; value != "" {
		maxWait, err = time.ParseDuration(value)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid value for DNS credential field route53_max_wait", fastcert.ErrValidation)
		}
	}
	return clibdns.NewProvider(&route53.Provider{
		Region:                  clibdns.Credential(creds, "region"),
		Profile:                 clibdns.Credential(creds, "profile"),
		AccessKeyId:             clibdns.Credential(creds, "access_key_id"),
		SecretAccessKey:         clibdns.Credential(creds, "secret_access_key"),
		SessionToken:            clibdns.Credential(creds, "session_token"),
		MaxRetries:              maxRetries,
		Route53MaxWait:          maxWait,
		WaitForRoute53Sync:      clibdns.ParseBool(clibdns.Credential(creds, "wait_for_route53_sync")),
		SkipRoute53SyncOnDelete: clibdns.ParseBool(clibdns.Credential(creds, "skip_route53_sync_on_delete")),
		HostedZoneID:            clibdns.Credential(creds, "hosted_zone_id"),
	})
}

// Register adds Route 53 to the dns/libdns registry.
func Register() error {
	return clibdns.Register(Descriptor(), New)
}
