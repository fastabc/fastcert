package lego_test

import (
	"context"
	"testing"

	"github.com/fastabc/fastcert"
	dnslego "github.com/fastabc/fastcert/dns/lego"
)

type fakeChallengeProvider struct {
	presented, cleaned string
}

func (f *fakeChallengeProvider) Present(_ context.Context, domain, token, keyAuth string) error {
	f.presented = domain + "|" + token + "|" + keyAuth
	return nil
}

func (f *fakeChallengeProvider) CleanUp(_ context.Context, domain, token, keyAuth string) error {
	f.cleaned = domain + "|" + token + "|" + keyAuth
	return nil
}

func TestWrapChallengeProviderAndFactories(t *testing.T) {
	inner := &fakeChallengeProvider{}
	prov := dnslego.WrapChallengeProvider("cloudflare", inner)
	if sp, ok := prov.(fastcert.DNSStatefulProvider); !ok || !sp.StatefulOnly() {
		t.Fatal("expected cloudflare adapter to report StatefulOnly=true")
	}
	target := fastcert.BuildDNSTarget("app.example.test", "tok123.thumb", "", "", 60)
	if err := prov.Present(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	if err := prov.CleanUp(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	want := "app.example.test|tok123|tok123.thumb"
	if inner.presented != want || inner.cleaned != want {
		t.Fatalf("unexpected calls: presented=%q cleaned=%q", inner.presented, inner.cleaned)
	}
	if len(dnslego.StandardDNSFactories()) == 0 {
		t.Fatal("expected non-empty standard factories")
	}
}
