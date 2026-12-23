module github.com/fastabc/fastcert/dns/prop

go 1.25.0

require (
	github.com/fastabc/fastcert v0.0.0
	github.com/fastabc/fastkit v0.1.0-alpha.1
	github.com/miekg/dns v1.1.73
)

require (
	golang.org/x/net v0.57.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

replace github.com/fastabc/fastcert => ../..
