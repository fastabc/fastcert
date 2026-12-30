package prop

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/miekg/dns"
)

// fakeExchange answers each query authoritatively with the resource records
// that answer returns for its question and nameserver.
func fakeExchange(answer func(q dns.Question, server string) ([]string, error)) dnsExchangeFunc {
	return func(_ context.Context, req *dns.Msg, server, _ string) (*dns.Msg, error) {
		records, err := answer(req.Question[0], server)
		if err != nil {
			return nil, err
		}
		m := new(dns.Msg).SetReply(req)
		m.Authoritative = true
		for _, text := range records {
			rr, err := dns.NewRR(text)
			if err != nil {
				return nil, err
			}
			m.Answer = append(m.Answer, rr)
		}
		return m, nil
	}
}

func TestPartialTransportFailureRefreshesDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target := fastcert.BuildDNSTarget("app.example.test", "test.thumb", "example.test", "", 60)
		var shiftedLookups int
		p := New(WithAllowLoopbackResolvers(true), func(p *Propagator) {
			p.exchange = fakeExchange(func(q dns.Question, server string) ([]string, error) {
				switch q.Qtype {
				case dns.TypeNS:
					return []string{"example.test. 60 IN NS ns1.example.test.", "example.test. 60 IN NS ns2.example.test."}, nil
				case dns.TypeA:
					switch q.Name {
					case "ns1.example.test.":
						return []string{q.Name + " 60 IN A 127.0.0.1"}, nil
					case "ns2.example.test.":
						shiftedLookups++
						ip := "127.0.0.2"
						if shiftedLookups > 1 {
							ip = "127.0.0.3"
						}
						return []string{q.Name + " 60 IN A " + ip}, nil
					}
					return nil, nil
				case dns.TypeTXT:
					if server == "127.0.0.2:53" {
						return nil, errors.New("nameserver address changed")
					}
					return []string{fmt.Sprintf("%s 60 IN TXT %q", target.EffectiveFQDN, target.Value)}, nil
				}
				return nil, fmt.Errorf("unexpected query: %v", q)
			})
		})
		err := p.Wait(t.Context(), target, fastcert.DNSPropagationOptions{
			NetworkStack: fastcert.NetworkStackIPv4Only, RecursiveNameservers: []string{"127.0.0.1"},
			Timeout: 3 * time.Second, PollingInterval: time.Second,
		})
		if err != nil || shiftedLookups < 2 {
			t.Fatalf("failed nameserver not rediscovered: lookups=%d err=%v", shiftedLookups, err)
		}
	})
}

func TestWaitUsesOnlyEnclosingSOAForPropagation(t *testing.T) {
	for _, zone := range []string{"example.test.", "other.test."} {
		t.Run(zone, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				target := fastcert.BuildDNSTarget("app.example.test", "proof.thumb", "", "", 60)
				var nsQueries int
				p := New(WithAllowLoopbackResolvers(true), func(p *Propagator) {
					p.exchange = func(_ context.Context, req *dns.Msg, _, _ string) (*dns.Msg, error) {
						msg := new(dns.Msg).SetReply(req)
						msg.Authoritative = true
						q := req.Question[0]
						rr := func(text string) dns.RR {
							r, err := dns.NewRR(text)
							if err != nil {
								t.Fatal(err)
							}
							return r
						}
						switch q.Qtype {
						case dns.TypeSOA:
							msg.Ns = []dns.RR{rr(zone + " 60 IN SOA ns.example.test. admin.example.test. 1 5 5 5 5")}
						case dns.TypeNS:
							nsQueries++
							msg.Answer = []dns.RR{rr(zone + " 60 IN NS ns.example.test.")}
						case dns.TypeA:
							msg.Answer = []dns.RR{rr("ns.example.test. 60 IN A 127.0.0.1")}
						case dns.TypeTXT:
							msg.Answer = []dns.RR{rr(fmt.Sprintf("%s 60 IN TXT %q", q.Name, target.Value))}
						}
						return msg, nil
					}
				})
				err := p.Wait(t.Context(), target, fastcert.DNSPropagationOptions{NetworkStack: fastcert.NetworkStackIPv4Only,
					RecursiveNameservers: []string{"127.0.0.1"}, Timeout: 2 * time.Second, PollingInterval: time.Second})
				if zone == "example.test." && (err != nil || nsQueries == 0) || zone != "example.test." && (err == nil || nsQueries != 0) {
					t.Fatalf("Wait: zone=%s NS lookups=%d err=%v", zone, nsQueries, err)
				}
			})
		})
	}
}

func TestQueryRequiresMatchingReply(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*dns.Msg)
		ok     bool
	}{
		{"matching", func(*dns.Msg) {}, true},
		{"mixed DNS case", func(m *dns.Msg) { m.Question[0].Name = "OWNER.example." }, true},
		{"missing question", func(m *dns.Msg) { m.Question = nil }, false},
		{"different class", func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }, false},
		{"different type", func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeNS }, false},
		{"different name", func(m *dns.Msg) { m.Question[0].Name = "other.example." }, false},
		{"not reply", func(m *dns.Msg) { m.Response = false }, false},
		{"different opcode", func(m *dns.Msg) { m.Opcode = dns.OpcodeNotify }, false},
		{"different ID", func(m *dns.Msg) { m.Id++ }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := runState{exchange: func(_ context.Context, req *dns.Msg, _, _ string) (*dns.Msg, error) {
				m := new(dns.Msg).SetReply(req)
				tt.change(m)
				return m, nil
			}}
			rsp, _, err := r.query(t.Context(), "127.0.0.1:53", "owner.example.", dns.TypeTXT, true)
			if tt.ok && (err != nil || rsp == nil) {
				t.Fatalf("valid echo rejected: %v", err)
			}
			if !tt.ok && (!errors.Is(err, errDNSReplyMismatch) || rsp != nil) {
				t.Fatalf("invalid echo: response=%v error=%v", rsp, err)
			}
		})
	}
}
