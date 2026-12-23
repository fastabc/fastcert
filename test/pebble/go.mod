module github.com/fastabc/fastcert/test/pebble

go 1.26.0

require (
	github.com/fastabc/fastcert v0.0.0
	github.com/fastabc/fastcert/dns/libdns v0.0.0
	github.com/fastabc/fastcert/dns/prop v0.0.0
	github.com/fastabc/fastcert/issuer/xacme v0.0.0
	github.com/fastabc/fastkit v0.1.0-alpha.1
	github.com/letsencrypt/pebble/v2 v2.10.3
	github.com/libdns/libdns v1.1.1
	github.com/miekg/dns v1.1.73
)

require (
	github.com/digitalocean/godo v1.148.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.8 // indirect
	github.com/google/go-querystring v1.1.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.7 // indirect
	github.com/letsencrypt/challtestsrv v1.4.2 // indirect
	github.com/libdns/alidns v1.0.7 // indirect
	github.com/libdns/cloudflare v0.2.2 // indirect
	github.com/libdns/digitalocean v0.0.0-20250606071607-dfa7af5c2e31 // indirect
	github.com/libdns/duckdns v0.3.0 // indirect
	github.com/libdns/godaddy v1.1.0 // indirect
	github.com/libdns/hetzner v1.0.0 // indirect
	github.com/libdns/tencentcloud v1.4.3 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.23.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.6.0 // indirect
)

replace github.com/fastabc/fastcert => ../..

replace github.com/fastabc/fastcert/dns/libdns => ../../dns/libdns

replace github.com/fastabc/fastcert/dns/prop => ../../dns/prop

replace github.com/fastabc/fastcert/issuer/xacme => ../../issuer/xacme
