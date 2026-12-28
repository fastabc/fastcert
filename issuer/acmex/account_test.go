package acmex

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/fastabc/fastcert"
	"golang.org/x/crypto/acme"
)

func TestEnsureAccountRequiresLocation(t *testing.T) {
	const base = "https://ca.example.test"
	for _, tc := range []struct {
		name            string
		status          int
		location        string
		recoverLocation string
		recoverStatus   int
		want            string
		wantCAError     bool
	}{
		{name: "created", status: http.StatusCreated, location: base + "/acct/1", want: base + "/acct/1"},
		{name: "existing", status: http.StatusOK, location: base + "/acct/1", want: base + "/acct/1"},
		{name: "created without location", status: http.StatusCreated},
		{name: "existing recovers location", status: http.StatusOK, recoverLocation: base + "/acct/1", recoverStatus: http.StatusOK, want: base + "/acct/1"},
		{name: "existing missing location", status: http.StatusOK, recoverStatus: http.StatusOK},
		{name: "existing recovery error", status: http.StatusOK, recoverStatus: http.StatusBadRequest, wantCAError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			accountCalls := 0
			client := &acme.Client{Key: key, DirectoryURL: base + "/dir", HTTPClient: &http.Client{
				Transport: tripFunc(func(r *http.Request) (*http.Response, error) {
					h := http.Header{"Replay-Nonce": {"nonce"}}
					status, body := http.StatusOK, ""
					switch r.URL.Path {
					case "/dir":
						body = `{"newNonce":"https://ca.example.test/nonce","newAccount":"https://ca.example.test/account","newOrder":"https://ca.example.test/order"}`
					case "/nonce":
					case "/account":
						accountCalls++
						status, body = tc.status, `{"status":"valid"}`
						if accountCalls == 1 {
							h.Set("Location", tc.location)
						} else {
							status = tc.recoverStatus
							h.Set("Location", tc.recoverLocation)
							if status != http.StatusOK {
								body = `{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"account not yet visible","status":400}`
							}
						}
					default:
						return nil, errors.New("unexpected fixture request")
					}
					return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				}),
			}}
			s := &session{client: client}
			got, err := s.EnsureAccount(t.Context())
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("account=%q, error=%v, want %q", got, err, tc.want)
			}
			if tc.wantCAError {
				var p *fastcert.CAProblem
				if !errors.As(err, &p) || p.Kind != "accountDoesNotExist" {
					t.Fatalf("expected translated recovery failure; got %v", err)
				}
			}
		})
	}
}

func TestDecodeEABRejectsEmpty(t *testing.T) {
	for _, raw := range []string{"", " \t\n "} {
		if _, err := decodeEABKey(raw); err == nil {
			t.Fatalf("accepted empty HMAC %q", raw)
		}
	}
}
