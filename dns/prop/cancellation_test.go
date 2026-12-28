package prop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/miekg/dns"
)

func TestExchangeCancellationInterruptsPendingRead(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if err := pc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p := New(WithQueryTimeout(30 * time.Second))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := p.exchangeDNS(ctx, new(dns.Msg).SetQuestion("example.test.", dns.TypeTXT), pc.LocalAddr().String(), "udp4")
		result <- err
	}()
	// Wait until the actual query has reached the local, deliberately silent
	// endpoint. Cancel then, rather than racing the socket's initial dial.
	if _, _, err := pc.ReadFrom(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("exchange error = %v, want canceled context", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("exchange remained blocked in socket read after cancellation")
	}
}

func TestWaitRejectsInvalidOptions(t *testing.T) {
	p := New(WithAllowLoopbackResolvers(true), func(p *Propagator) {
		p.exchange = func(context.Context, *dns.Msg, string, string) (*dns.Msg, error) {
			t.Fatal("invalid options reached the resolver")
			return nil, errors.New("unexpected query")
		}
	})
	target := fastcert.BuildDNSTarget("app.example.test", "test.thumb", "example.test", "", 60)
	for _, opts := range []fastcert.DNSPropagationOptions{
		{NetworkStack: fastcert.NetworkStack("unrecognized")},
		{PropagationMode: fastcert.DNSPropagationMode("unrecognized")},
	} {
		opts.RecursiveNameservers = []string{"127.0.0.1"}
		if err := p.Wait(t.Context(), target, opts); !errors.Is(err, fastcert.ErrValidation) {
			t.Fatalf("invalid options returned %v", err)
		}
	}
}

func TestWaitHonorsCancellationDuringLastObservation(t *testing.T) {
	target := fastcert.BuildDNSTarget("app.example.test", "test.thumb", "example.test", "", 60)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := New(WithAllowLoopbackResolvers(true), func(p *Propagator) {
		p.exchange = fakeExchange(func(q dns.Question, _ string) ([]string, error) {
			switch q.Qtype {
			case dns.TypeNS:
				return []string{"example.test. 60 IN NS ns1.example.test."}, nil
			case dns.TypeA:
				return []string{"ns1.example.test. 60 IN A 127.0.0.1"}, nil
			case dns.TypeTXT:
				return []string{fmt.Sprintf("%s 60 IN TXT %q", target.EffectiveFQDN, target.Value)}, nil
			}
			return nil, fmt.Errorf("unexpected query: %v", q)
		})
	})
	err := p.Wait(ctx, target, fastcert.DNSPropagationOptions{
		NetworkStack: fastcert.NetworkStackIPv4Only, RecursiveNameservers: []string{"127.0.0.1"},
		Timeout: time.Second,
		Report: func(c fastcert.DNSCheck) {
			if c.Status == fastcert.DNSCheckStatusMatch {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled propagation returned %v", err)
	}
}
