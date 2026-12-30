package issuerconfig

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fastabc/fastkit/netx/ssrf"
)

func TestEndpoint(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		plain bool
		want  error
	}{
		{"https://ca.example/dir", false, nil}, {"https://127.0.0.1:12345/dir", false, nil},
		{"http://127.0.0.1/dir", false, ssrf.ErrBlockedDestination}, {"http://127.0.0.1/dir", true, nil},
		{"/dir", true, ssrf.ErrInvalidURL}, {"ftp://ca.example/dir", true, ssrf.ErrInvalidURL},
		{"https://hidden:credential@ca.example/dir", false, ssrf.ErrInvalidURL}, {"https://ca.example:99999/dir", false, ssrf.ErrInvalidURL}, {"https://ca.example/dir#", false, ssrf.ErrInvalidURL},
	} {
		err := Endpoint(tc.raw, tc.plain)
		if !errors.Is(err, tc.want) {
			t.Errorf("endpoint error = %v, want %v", err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "credential") {
			t.Fatal("error exposed credentials")
		}
	}
}

func TestInputsRejectsMissingClientOrSigner(t *testing.T) {
	var typedNil *ecdsa.PrivateKey
	for _, key := range []any{nil, "not a signer", typedNil} {
		if _, _, err := Inputs(key, "https://ca.example/dir", &http.Client{}, false); err == nil {
			t.Errorf("accepted invalid signer %T", key)
		}
	}
	if _, _, err := Inputs(new(ecdsa.PrivateKey), "https://ca.example/dir", nil, false); err == nil {
		t.Fatal("accepted nil client")
	}
}

func TestEABKey(t *testing.T) {
	raw := []byte{0xfb, 0xff, 1, 2, 3}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		got, err := EABKey("id", " "+enc.EncodeToString(raw)+" ")
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("binding not preserved: %v", err)
		}
	}
	if got, err := EABKey("", ""); err != nil || got != nil {
		t.Fatalf("missing optional binding: %v", err)
	}
	for _, tc := range [][2]string{{"id", ""}, {"", "secret"}, {"id", " \t\n "}, {" ", "secret"}, {"id", "not-valid%%%"}} {
		if _, err := EABKey(tc[0], tc[1]); err == nil {
			t.Error("accepted incomplete or malformed binding")
		}
	}
}
