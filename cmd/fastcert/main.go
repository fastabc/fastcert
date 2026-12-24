package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	libdnsall "github.com/fastabc/fastcert/dns/libdns/all"
)

var version = "dev"

func registerProviders() error {
	if err := libdnsall.Register(); err != nil {
		return err
	}
	return registerCloudProviders()
}

func main() {
	if err := registerProviders(); err != nil {
		fmt.Fprintf(os.Stderr, "cannot initialize DNS provider registry: %v\n", err)
		os.Exit(1)
	}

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
