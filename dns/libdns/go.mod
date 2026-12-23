module github.com/fastabc/fastcert/dns/libdns

go 1.25.0

require (
	github.com/fastabc/fastcert v0.0.0
	github.com/libdns/alidns v1.0.7
	github.com/libdns/cloudflare v0.2.2
	github.com/libdns/digitalocean v0.0.0-20250606071607-dfa7af5c2e31
	github.com/libdns/duckdns v0.3.0
	github.com/libdns/godaddy v1.1.0
	github.com/libdns/hetzner v1.0.0
	github.com/libdns/libdns v1.1.1
	github.com/libdns/tencentcloud v1.4.3
)

require (
	github.com/digitalocean/godo v1.148.0 // indirect
	github.com/fastabc/fastkit v0.1.0-alpha.1 // indirect
	github.com/google/go-querystring v1.1.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.7 // indirect
	github.com/miekg/dns v1.1.40 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/oauth2 v0.23.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/time v0.6.0 // indirect
)

replace github.com/fastabc/fastcert => ../..
