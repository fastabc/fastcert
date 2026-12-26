package prop_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/dns/prop"
	"github.com/miekg/dns"
)

func TestPropagatorAuthoritativeMatch(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_, port, _ := net.SplitHostPort(addr)
	_ = port

	target := fastcert.BuildDNSTarget("app.example.test", "tok123.thumb", "example.test", "", 60)
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeSOA:
				if rr, err := dns.NewRR("example.test. 60 IN SOA ns1.example.test. hostmaster.example.test. 1 60 60 60 60"); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeNS:
				if rr, err := dns.NewRR("example.test. 60 IN NS ns1.example.test."); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeA:
				if rr, err := dns.NewRR("ns1.example.test. 60 IN A 127.0.0.1"); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeTXT:
				if q.Name == target.EffectiveFQDN {
					if rr, err := dns.NewRR(q.Name + ` 60 IN TXT "` + target.Value + `"`); err == nil {
						m.Answer = append(m.Answer, rr)
					}
				}
			}
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	p := prop.New(prop.WithAllowLoopbackResolvers(true), prop.WithQueryTimeout(time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var sawMatch bool
	err = p.Wait(ctx, target, fastcert.DNSPropagationOptions{
		PropagationMode:      fastcert.DNSPropagationAuthoritativeOnly,
		RecursiveNameservers: []string{addr},
		Timeout:              3 * time.Second,
		PollingInterval:      100 * time.Millisecond,
		Report: func(c fastcert.DNSCheck) {
			if c.Status == "match" {
				sawMatch = true
			}
		},
	})
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if !sawMatch {
		t.Fatal("expected match observation callback")
	}
}

func TestDelayOnlyDoesNotShortenRequiredWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := prop.New()
		target := fastcert.DNSTarget{}
		start := time.Now()
		err := p.Wait(t.Context(), target, fastcert.DNSPropagationOptions{
			PropagationMode: fastcert.DNSPropagationDelayOnly, PropagationDelay: 2 * time.Second, Timeout: time.Second,
		})
		if err == nil {
			t.Fatalf("incomplete wait was accepted after %v", time.Since(start))
		}
		// A feasible delay completes fully; delay-only mode never sends a query.
		start = time.Now()
		err = p.Wait(t.Context(), target, fastcert.DNSPropagationOptions{
			// An IPv6 resolver cannot be used with IPv4-only, but delay-only needs neither.
			NetworkStack: fastcert.NetworkStackIPv4Only, RecursiveNameservers: []string{"2001:db8::53"},
			PropagationMode: fastcert.DNSPropagationDelayOnly, PropagationDelay: time.Second, Timeout: 2 * time.Second,
		})
		if err != nil || time.Since(start) != time.Second {
			t.Fatal("valid delay failed", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err = p.Wait(ctx, target, fastcert.DNSPropagationOptions{
			PropagationMode: fastcert.DNSPropagationDelayOnly, PropagationDelay: time.Second, Timeout: 2 * time.Second,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatal("delay ignored cancellation", err)
		}
	})
}

func TestPropagatorReusesKnownZoneAndCachesNS(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()

	target := fastcert.BuildDNSTarget("app.example.test", "tok456.thumb", "example.test", "", 60)
	var soaCount, nsCount, aCount, txtCount atomic.Int32
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		for _, q := range r.Question {
			switch q.Qtype {
			case dns.TypeSOA:
				soaCount.Add(1)
			case dns.TypeNS:
				nsCount.Add(1)
				if rr, err := dns.NewRR("example.test. 60 IN NS ns1.example.test."); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeA:
				aCount.Add(1)
				if rr, err := dns.NewRR("ns1.example.test. 60 IN A 127.0.0.1"); err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeTXT:
				n := txtCount.Add(1)
				if n >= 2 && q.Name == target.EffectiveFQDN {
					if rr, err := dns.NewRR(q.Name + ` 60 IN TXT "` + target.Value + `"`); err == nil {
						m.Answer = append(m.Answer, rr)
					}
				} else {
					m.Rcode = dns.RcodeNameError
				}
			}
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	p := prop.New(prop.WithAllowLoopbackResolvers(true), prop.WithQueryTimeout(time.Second))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := p.Wait(ctx, target, fastcert.DNSPropagationOptions{
		PropagationMode:      fastcert.DNSPropagationAuthoritativeOnly,
		RecursiveNameservers: []string{addr},
		Timeout:              3 * time.Second,
		PollingInterval:      30 * time.Millisecond,
	}); err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if soaCount.Load() != 0 {
		t.Fatalf("expected 0 SOA queries when target.Zone is known, got %d", soaCount.Load())
	}
	if nsCount.Load() != 1 || aCount.Load() != 1 {
		t.Fatalf("expected NS and A to be cached across polling rounds (1 each), got NS=%d A=%d", nsCount.Load(), aCount.Load())
	}
	if txtCount.Load() < 2 {
		t.Fatalf("expected at least 2 TXT queries, got %d", txtCount.Load())
	}
}

func TestPropagatorRejectsBlockedCustomResolvers(t *testing.T) {
	p := prop.New() // allowLocalNS=false
	target := fastcert.BuildDNSTarget("app.example.test", "tok.thumb", "example.test", "", 60)
	for _, blocked := range [][]string{
		{"127.0.0.1:53"},
		{"[::1]:53"},
		{"169.254.169.254:53"},
		{"1.1.1.1:8053"},
	} {
		err := p.Wait(t.Context(), target, fastcert.DNSPropagationOptions{
			RecursiveNameservers: blocked,
			Timeout:              time.Second,
		})
		if !errors.Is(err, fastcert.ErrValidation) {
			t.Fatalf("expected ErrValidation for blocked custom resolver %v, got %v", blocked, err)
		}
	}
}
