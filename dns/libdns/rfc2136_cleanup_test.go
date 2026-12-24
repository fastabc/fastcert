//go:build all_dns || dns_rfc2136

package libdns_test

import (
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/miekg/dns"
)

// A local TCP DNS update fixture confirms actual RFC2136 exact-value
// removal and error propagation. No DNS resolver or external server is used.
func TestRFC2136ExactValueRecovery(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	const keyName = "fixture-key.example.test."
	const zone = "example.test."
	const owner = "_acme-challenge.app.example.test."
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	values := map[string]bool{"unrelated": true}
	failOnce := true
	invalid := false
	server := &dns.Server{Listener: ln, Net: "tcp", MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, TsigSecret: map[string]string{keyName: key}, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		mu.Lock()
		if q.Opcode != dns.OpcodeUpdate || len(q.Question) != 1 || q.Question[0].Name != zone || q.IsTsig() == nil || w.TsigStatus() != nil {
			invalid = true
			r.Rcode = dns.RcodeRefused
		} else {
			for _, rr := range q.Ns {
				txt, ok := rr.(*dns.TXT)
				if !ok || rr.Header().Name != owner || len(txt.Txt) != 1 || txt.Txt[0] == "" {
					invalid = true
					r.Rcode = dns.RcodeRefused
					continue
				}
				value := txt.Txt[0]
				switch rr.Header().Class {
				case dns.ClassINET:
					values[value] = true
				case dns.ClassNONE:
					if failOnce {
						failOnce = false
						r.Rcode = dns.RcodeServerFailure
					} else {
						delete(values, value)
					}
				default:
					invalid = true
					r.Rcode = dns.RcodeRefused
				}
			}
		}
		mu.Unlock()
		if sig := q.IsTsig(); sig != nil && w.TsigStatus() == nil {
			r.SetTsig(sig.Hdr.Name, sig.Algorithm, 300, time.Now().Unix())
		}
		_ = w.WriteMsg(r)
	})}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); <-done })
	factory := func() (fastcert.DNSProvider, error) {
		return clibdns.New("rfc2136", map[string]string{"key_name": keyName, "key": key, "server": ln.Addr().String()})
	}
	p, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	if cap, ok := p.(fastcert.DNSCleanupProvider); !ok || !cap.ExactCleanup() {
		t.Fatal("verified RFC2136 capability missing")
	}
	a := fastcert.BuildDNSTarget("app.example.test", "fixture-one.thumb", "example.test", "", 60)
	b := fastcert.BuildDNSTarget("*.app.example.test", "fixture-two.thumb", "example.test", "", 60)
	for _, v := range []fastcert.DNSTarget{a, b} {
		if err := p.Present(t.Context(), v); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.CleanUp(t.Context(), a); err == nil {
		t.Fatal("provider failed to report server error")
	}
	// Reconstruct provider without any in-process record ID or challenge key.
	fresh, err := factory()
	if err != nil {
		t.Fatal(err)
	}
	a.KeyAuth = ""
	a.Token = ""
	if err := fresh.CleanUp(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if err := fresh.CleanUp(t.Context(), a); err != nil {
		t.Fatal("exact deletion must be idempotent", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(values) != 2 || values[a.Value] || !values[b.Value] || !values["unrelated"] || invalid {
		t.Fatalf("local fixture violated exact record semantics; values=%d invalid=%v", len(values), invalid)
	}
	if !strings.HasSuffix(a.EffectiveFQDN, ".example.test.") {
		t.Fatal("unexpected owner")
	}
}
