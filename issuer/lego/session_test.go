package lego

import (
	"encoding/base64"
	"testing"
)

func TestNormalizeEABHMAC(t *testing.T) {
	raw := []byte{0xfb, 0xff, 0x01, 0x02, 0x03}
	want := base64.RawURLEncoding.EncodeToString(raw)
	for name, in := range map[string]string{
		"raw_url": base64.RawURLEncoding.EncodeToString(raw),
		"url_pad": base64.URLEncoding.EncodeToString(raw),
		"raw_std": base64.RawStdEncoding.EncodeToString(raw),
		"std_pad": base64.StdEncoding.EncodeToString(raw),
	} {
		got, err := normalizeEABHMAC("  " + in + "  ")
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", name, err)
		}
		if got != want {
			t.Fatalf("%s: got %q want %q", name, got, want)
		}
	}
	if _, err := normalizeEABHMAC("not-valid%%%"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
}
