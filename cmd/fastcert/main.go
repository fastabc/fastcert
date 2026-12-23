package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	libdnsall "github.com/fastabc/fastcert/dns/libdns/all"
)

var version = "dev"

func main() {
	libdnsall.Register()
	registerCloudProviders()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := cli.Execute(ctx, os.Args[1:], cli.Runtime{
		Version: version,
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
	})
	os.Exit(code)
}
