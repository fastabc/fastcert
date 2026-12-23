module github.com/fastabc/fastcert/issuer/lego

go 1.26.0

require (
	github.com/fastabc/fastcert v0.0.0
	github.com/fastabc/fastkit v0.1.0-alpha.1
	github.com/go-acme/lego/v5 v5.10.3
)

require github.com/go-jose/go-jose/v4 v4.1.9 // indirect

replace github.com/fastabc/fastcert => ../..
