package libdns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testSOA(z string) *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: z, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.example.test.", Mbox: "admin.example.test."}
}

func testResponse(owner string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(owner, dns.TypeSOA)
	rsp := new(dns.Msg).SetReply(q)
	rsp.RecursionAvailable = true
	return rsp
}

func TestResponseZoneEvidence(t *testing.T) {
	const owner = "_acme-challenge.app.sub.example.test."
	tests := []struct {
		name string
		edit func(*dns.Msg)
		want string
		fail bool
	}{
		{"negative nearest delegated", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA("sub.example.test.")} }, "sub.example.test.", false},
		{"nxdomain nearest delegated", func(r *dns.Msg) { r.Rcode = dns.RcodeNameError; r.Ns = []dns.RR{testSOA("sub.example.test.")} }, "sub.example.test.", false},
		{"exact owner apex", func(r *dns.Msg) { r.Answer = []dns.RR{testSOA(owner)} }, owner, false},
		{"parent positive not exact", func(r *dns.Msg) { r.Answer = []dns.RR{testSOA("sub.example.test.")} }, "", true},
		{"foreign negative owner", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA("other.example.test.")} }, "", true},
		{"label suffix mismatch", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA("ub.example.test.")} }, "", true},
		{"conflicting ancestors", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA("sub.example.test."), testSOA("example.test.")} }, "", true},
		{"root zone", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA(".")} }, "", true},
		{"multilabel ICANN suffix", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA("co.uk.")} }, "", true},
		{"tld zone", func(r *dns.Msg) { r.Ns = []dns.RR{testSOA("test.")} }, "", true},
		{"cname never followed", func(r *dns.Msg) {
			r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "other.example.test."}}
			r.Ns = []dns.RR{testSOA("example.test.")}
		}, "", true},
		{"transient failure", func(r *dns.Msg) { r.Rcode = dns.RcodeServerFailure }, "", true},
		{"referral", func(r *dns.Msg) {
			r.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "sub.example.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns.example.test."}}
		}, "", true},
		{"negative SOA with matching NS", func(r *dns.Msg) {
			r.Ns = []dns.RR{testSOA("sub.example.test."), &dns.NS{Hdr: dns.RR_Header{Name: "sub.example.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET}}}
		}, "sub.example.test.", false},
		{"negative SOA contradicts closer NS", func(r *dns.Msg) {
			r.Ns = []dns.RR{testSOA("example.test."), &dns.NS{Hdr: dns.RR_Header{Name: "sub.example.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET}}}
		}, "", true},
		{"nxdomain without proof", func(r *dns.Msg) { r.Rcode = dns.RcodeNameError }, "", true},
		{"truncated", func(r *dns.Msg) { r.Truncated = true; r.Ns = []dns.RR{testSOA("example.test.")} }, "", true},
		{"wrong question", func(r *dns.Msg) { r.Question[0].Name = "example.test." }, "", true},
		{"not recursive or authoritative", func(r *dns.Msg) { r.RecursionAvailable = false }, "", true},
		{"empty noerror walk", func(*dns.Msg) {}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rsp := testResponse(owner)
			tt.edit(rsp)
			zone, err := responseZone(rsp, owner)
			if zone != tt.want || (err != nil) != tt.fail {
				t.Fatalf("zone=%q err=%v, want=%q fail=%t", zone, err, tt.want, tt.fail)
			}
		})
	}
}

func TestAutoZoneRejectsBareICANNSuffixWithoutGuessing(t *testing.T) {
	for _, name := range []string{"co.uk.", "test.", "."} {
		if validAutoZone(name) {
			t.Errorf("accepted suffix %q", name)
		}
	}
	for _, name := range []string{"example.co.uk.", "delegated.example.co.uk.", "sub.local.test."} {
		if !validAutoZone(name) {
			t.Errorf("rejected real or private zone %q", name)
		}
	}
	rsp := testResponse("_acme-challenge.app.example.co.uk.")
	rsp.Ns = []dns.RR{testSOA("co.uk.")}
	if _, err := responseZone(rsp, "_acme-challenge.app.example.co.uk."); err == nil {
		t.Fatal("accepted bare ICANN suffix from recursive SOA")
	}
	rsp.Ns = []dns.RR{testSOA("example.co.uk.")}
	if got, err := responseZone(rsp, "_acme-challenge.app.example.co.uk."); err != nil || got != "example.co.uk." {
		t.Fatalf("zone=%q err=%v", got, err)
	}
}

func withZoneServer(t *testing.T, fn dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &dns.Server{PacketConn: pc, Handler: fn, NotifyStartedFunc: func() { close(started) }}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-started:
		t.Cleanup(func() {
			if err := server.Shutdown(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	case err := <-done:
		t.Fatalf("DNS server start: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("DNS server not ready")
	}
	return pc.LocalAddr().String()
}

func TestDiscoverZoneWalksNearestAndStopsOnAmbiguity(t *testing.T) {
	for _, ambiguous := range []bool{false, true} {
		t.Run(map[bool]string{false: "nearest", true: "ambiguous"}[ambiguous], func(t *testing.T) {
			seen := make(chan string, 4)
			server := withZoneServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
				name := q.Question[0].Name
				seen <- name
				rsp := new(dns.Msg).SetReply(q)
				rsp.RecursionAvailable = true
				switch name {
				case "_acme-challenge.app.sub.example.test.":
					if ambiguous {
						rsp.Rcode = dns.RcodeServerFailure
					}
				case "app.sub.example.test.":
					rsp.Ns = []dns.RR{testSOA("sub.example.test.")}
				}
				_ = w.WriteMsg(rsp)
			})
			zone, err := discoverZone(t.Context(), "_acme-challenge.app.sub.example.test.", []string{server})
			if ambiguous {
				if err == nil || zone != "" || len(seen) != 1 {
					t.Fatalf("ambiguous owner must stop, zone=%q err=%v queries=%d", zone, err, len(seen))
				}
			} else {
				if err != nil || zone != "sub.example.test." || len(seen) != 2 {
					t.Fatalf("expected nearest delegated zone, got=%q err=%v queries=%d", zone, err, len(seen))
				}
			}
		})
	}
}

func TestDiscoverZoneRetriesTruncatedUDPOverTCP(t *testing.T) {
	const owner = "_acme-challenge.app.example.test."
	var tcp net.Listener
	var udp net.PacketConn
	// Only use a loopback ephemeral port available for both DNS transports.
	for attempt := 0; attempt < 8; attempt++ {
		var err error
		tcp, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udp, err = net.ListenPacket("udp4", tcp.Addr().String())
		if err == nil {
			break
		}
		_ = tcp.Close()
		if attempt == 7 {
			t.Fatal(err)
		}
	}
	var traces = make(chan string, 2)
	for _, server := range []*dns.Server{{PacketConn: udp}, {Listener: tcp}} {
		started := make(chan struct{})
		server.NotifyStartedFunc = func() { close(started) }
		server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			response := new(dns.Msg).SetReply(q)
			response.RecursionAvailable = true
			if w.LocalAddr().Network() == "udp" {
				traces <- "udp"
				response.Truncated = true
				response.Ns = []dns.RR{testSOA("other.test.")}
			} else {
				traces <- "tcp"
				response.Ns = []dns.RR{testSOA("example.test.")}
			}
			_ = w.WriteMsg(response)
		})
		done := make(chan error, 1)
		go func() { done <- server.ActivateAndServe() }()
		select {
		case <-started:
			t.Cleanup(func() {
				if err := server.Shutdown(); err != nil {
					t.Error(err)
				}
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
		case err := <-done:
			t.Fatalf("start DNS server: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("DNS server not ready")
		}
	}
	got, err := discoverZone(t.Context(), owner, []string{tcp.Addr().String()})
	if err != nil || got != "example.test." || len(traces) != 2 {
		t.Fatalf("zone=%q err=%v exchanges=%d", got, err, len(traces))
	}
	if <-traces != "udp" || <-traces != "tcp" {
		t.Fatal("expected UDP then TCP")
	}
}

func TestDiscoverZoneCancellationClosesActiveSocket(t *testing.T) {
	started := make(chan struct{}, 1)
	server := withZoneServer(t, func(dns.ResponseWriter, *dns.Msg) { started <- struct{}{} })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := discoverZone(ctx, "_acme-challenge.example.test.", []string{server})
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("query did not start")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context cancellation, got %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("cancellation did not interrupt the live query")
	}
}

func TestTrustedResolverEndpoints(t *testing.T) {
	got := trustedResolverEndpoints([]string{"invalid", "0.0.0.0", "224.1.2.3", "127.0.0.1", "192.0.2.1", "127.0.0.1", "fe80::1", "::", "::ffff:0.0.0.0", "169.254.169.253", "2001:db8::1"})
	want := []string{"127.0.0.1:53", "192.0.2.1:53", "169.254.169.253:53", "[2001:db8::1]:53"}
	if len(got) != len(want) {
		t.Fatalf("resolver endpoints = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("resolver endpoints = %v, want %v", got, want)
		}
	}
}

func TestDiscoverZoneFallsBackOnlyForUnavailableResolver(t *testing.T) {
	const owner = "_acme-challenge.app.example.test."
	for _, tc := range []struct {
		name       string
		rcode      int
		foreignSOA bool
	}{
		{"server failure", dns.RcodeServerFailure, false},
		{"refused", dns.RcodeRefused, false},
		{"inconsistent evidence", dns.RcodeSuccess, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := withZoneServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
				msg := new(dns.Msg).SetRcode(q, tc.rcode)
				msg.RecursionAvailable = true
				if tc.foreignSOA {
					msg.Ns = []dns.RR{testSOA("unrelated.test.")}
				}
				_ = w.WriteMsg(msg)
			})
			seen := make(chan string, 2)
			second := withZoneServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
				seen <- q.Question[0].Name
				msg := new(dns.Msg).SetReply(q)
				msg.RecursionAvailable = true
				msg.Ns = []dns.RR{testSOA("example.test.")}
				_ = w.WriteMsg(msg)
			})
			zone, err := discoverZone(t.Context(), owner, []string{first, second})
			if tc.foreignSOA {
				if err == nil || zone != "" || len(seen) != 0 {
					t.Fatalf("conflicting evidence must stop discovery: zone=%q err=%v fallback=%d", zone, err, len(seen))
				}
				return
			}
			if err != nil || zone != "example.test." || len(seen) != 1 || <-seen != owner {
				t.Fatalf("fallback must retry the original owner: zone=%q err=%v", zone, err)
			}
		})
	}
}
