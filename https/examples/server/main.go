// Command server demonstrates embedding the HTTPS runtime without any host
// framework. It serves static diagnostic responses, not an authenticated API.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	certHTTPS "github.com/fastabc/fastcert/https"
)

type config struct {
	Listen        string           `json:"listen"`
	PublicOrigins []string         `json:"public_origins"`
	TLS           certHTTPS.Config `json:"tls"`
}

func main() {
	path := flag.String("config", "", "JSON configuration file")
	check := flag.Bool("check", false, "validate locally without serving or issuing")
	flag.Parse()
	if err := run(*path, *check); err != nil {
		log.Fatal(err)
	}
}

func run(path string, check bool) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("configuration file unavailable")
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	var cfg config
	if err := dec.Decode(&cfg); err != nil {
		return errors.New("invalid configuration")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing configuration data")
	}
	origins, err := certHTTPS.NewOrigins(cfg.PublicOrigins)
	if err != nil {
		return err
	}
	if err := certHTTPS.Validate(cfg.TLS, cfg.Listen, origins); err != nil {
		return err
	}
	if check {
		fmt.Printf("valid TLS mode: %s; origins=%d\n", cfg.TLS.EffectiveMode(), len(origins.Values()))
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	return serve(ctx, cfg, origins, listener)
}

func serve(ctx context.Context, cfg config, origins certHTTPS.Origins, listener net.Listener) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	source, err := certHTTPS.Open(context.WithoutCancel(ctx), cfg.TLS, origins)
	if err != nil {
		return err
	}
	if source != nil {
		defer source.Close()
	}

	// The HTTPS runtime checks configured Host/SNI; the application owns
	// request Origin, authorization and business readiness. This example deliberately has only a static health response.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	serve, err := certHTTPS.ConfigureServer(server, cfg.TLS, origins, source, certHTTPS.WithLivenessProbe("/livez"))
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(drain) != nil {
			_ = server.Close()
		}
	}()
	err = serve(listener)
	stop()
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
