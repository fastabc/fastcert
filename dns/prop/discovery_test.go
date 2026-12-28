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

func TestPartialTransportFailureRefreshesDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target := fastcert.BuildDNSTarget("app.example.test", "test.thumb", "example.test", "", 60)
		var shiftedLookups int
		p := New(WithAllowLoopbackResolvers(true), func(p *Propagator) {
			p.exchange = func(_ context.Context, req *dns.Msg, server, _ string) (*dns.Msg, error) {
				m := new(dns.Msg).SetReply(req)
				m.Authoritative = true
				q := req.Question[0]
				var records []string
				switch q.Qtype {
				case dns.TypeNS:
					records = []string{"example.test. 60 IN NS ns1.example.test.", "example.test. 60 IN NS ns2.example.test."}
				case dns.TypeA:
					switch q.Name {
					case "ns1.example.test.":
						records = []string{q.Name + " 60 IN A 127.0.0.1"}
					case "ns2.example.test.":
						shiftedLookups++
						ip := "127.0.0.2"
						if shiftedLookups > 1 {
							ip = "127.0.0.3"
						}
						records = []string{q.Name + " 60 IN A " + ip}
					}
				case dns.TypeTXT:
					if server == "127.0.0.2:53" {
						return nil, errors.New("nameserver address changed")
					}
					records = []string{fmt.Sprintf("%s 60 IN TXT %q", target.EffectiveFQDN, target.Value)}
				default:
					return nil, fmt.Errorf("unexpected query: %v", q)
				}
				for _, text := range records {
					rr, err := dns.NewRR(text)
					if err != nil {
						return nil, err
					}
					m.Answer = append(m.Answer, rr)
				}
				return m, nil
			}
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
