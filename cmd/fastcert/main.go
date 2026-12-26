package main

import (
	"context"
	"fmt"
	"os"

	"github.com/fastabc/fastcert/cmd/fastcert/internal/cli"
	libdnsall "github.com/fastabc/fastcert/dns/libdns/all"
	"github.com/fastabc/fastkit/buildinfo"
	"github.com/fastabc/fastkit/lifecycle"
)

var version = ""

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

	ctx, stop := lifecycle.SignalContext(context.Background())
	defer stop()

	ver := buildinfo.Resolve("github.com/fastabc/fastcert/cmd/fastcert", version, "", "").Version
	code := cli.Execute(ctx, os.Args[1:], cli.Runtime{
		Version: ver,
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
	})
	os.Exit(code)
}
