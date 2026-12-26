package https

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/fastabc/fastkit/tlsstore"
)

type bindingProbe struct{ id, host string }

func (p *bindingProbe) LookupCertificateForID(id, host string) (*tls.Certificate, error) {
	p.id, p.host = id, host
	return nil, tlsstore.ErrNoCertificate
}

func TestManagerSourceBindings(t *testing.T) {
	o := testOrigins(t, "https://a.example.test", "https://b.example.test", "https://a.example.test:8443")
	var absent *bindingProbe
	correct := map[string]string{"A.example.test": "console", "b.example.test": "console"}
	if _, err := NewManagerSource(absent, o, correct); err == nil {
		t.Fatal("typed nil source accepted")
	}
	probe := new(bindingProbe)
	for _, invalid := range []map[string]string{nil, {"a.example.test": "a"}, {"a.example.test": "a", "A.example.test": "b"}, {"a.example.test": "a", "b.example.test": ""}, {"a.example.test": "a", "b.example.test": "a b"}, {"a.example.test": "a", "c.example.test": "b"}} {
		if _, err := NewManagerSource(probe, o, invalid); err == nil {
			t.Fatal("incomplete or invalid binding accepted")
		}
	}
	src, err := NewManagerSource(probe, o, correct)
	if err != nil {
		t.Fatal(err)
	}
	delete(correct, "A.example.test")
	_, err = src.GetCertificate(&tls.ClientHelloInfo{ServerName: "a.example.test"})
	if !errors.Is(err, tlsstore.ErrNoCertificate) || probe.id != "console" || probe.host != "a.example.test" {
		t.Fatal("unexpected lookup", err)
	}
	src.Close()
	probe.id = ""
	if src.ReadyFor("b.example.test") || probe.id != "" {
		t.Fatal("closed view queried manager")
	}
}
