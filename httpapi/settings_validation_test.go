package httpapi_test

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/httpapi"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

// Exercise the same boundary values through the manager and the management API.
// The HTTP wire encoding may exceed int even on a 32-bit host; decoding must reject it.
func TestSettingsWriteBoundaries(t *testing.T) {
	maxSec := int64(math.MaxInt64) / int64(time.Second)
	if maxSec > int64(math.MaxInt) {
		maxSec = int64(math.MaxInt)
	}
	type testCase struct {
		field  string
		value  string
		change func(*fastcert.Settings)
		valid  bool
	}
	cases := []testCase{
		{"default_ca", `"not-a-ca"`, func(s *fastcert.Settings) { s.DefaultCA = "not-a-ca" }, false},
		{"default_ca", `"custom"`, func(s *fastcert.Settings) { s.DefaultCA = fastcert.CACustom }, true},
	}
	for _, f := range []struct {
		name string
		set  func(*fastcert.Settings, int)
	}{
		{"propagation_timeout_seconds", func(s *fastcert.Settings, v int) { s.PropagationTimeoutSeconds = v }},
		{"propagation_delay_seconds", func(s *fastcert.Settings, v int) { s.PropagationDelaySeconds = v }},
		{"polling_interval_seconds", func(s *fastcert.Settings, v int) { s.PollingIntervalSeconds = v }},
	} {
		for _, v := range []int64{-1, 0, maxSec, maxSec + 1} {
			var change func(*fastcert.Settings)
			if v <= int64(math.MaxInt) {
				change = func(s *fastcert.Settings) { f.set(s, int(v)) }
			}
			cases = append(cases, testCase{f.name, fmt.Sprint(v), change, v >= 0 && v <= maxSec})
		}
	}
	for _, tc := range cases {
		for _, api := range []bool{false, true} {
			if !api && tc.change == nil {
				continue
			}
			t.Run(fmt.Sprintf("%s/%s/http=%t", tc.field, tc.value, api), func(t *testing.T) {
				ctx := t.Context()
				m, err := fastcert.New()
				if err != nil {
					t.Fatal(err)
				}
				initial := fastcert.DefaultSettings()
				initial.DefaultCA = fastcert.CASelfSigned
				initial.DefaultEAB = fastcert.EABConfig{KID: "fixture-kid", HMACKey: "fixture-key"}
				before, err := m.UpdateSettings(ctx, initial)
				if err != nil {
					t.Fatal(err)
				}
				if api {
					h := httpapi.NewHandler(httpapi.Config{Manager: m})
					get := request(h, http.MethodGet, "/settings", "", "")
					tag := get.Header().Get("ETag")
					resp := request(h, http.MethodPut, "/settings", fmt.Sprintf("{%q:%s}", tc.field, tc.value), tag)
					want := http.StatusBadRequest
					if tc.valid {
						want = http.StatusOK
					}
					if resp.Code != want {
						t.Fatalf("status=%d want=%d", resp.Code, want)
					}
					if !tc.valid && tc.change != nil && !strings.Contains(resp.Body.String(), tc.field) {
						t.Fatalf("missing field diagnostic: %s", resp.Body.String())
					}
					if resp := request(h, http.MethodPut, "/settings", `{"default_email":"x@example.test"}`, `"stale"`); resp.Code != http.StatusPreconditionFailed {
						t.Fatalf("stale update: %d", resp.Code)
					}
				} else {
					s := before
					tc.change(&s)
					_, err = m.UpdateSettingsConditional(ctx, s, nil, before.ConfigVersion)
					if tc.valid && err != nil || !tc.valid && !errors.Is(err, fastcert.ErrValidation) {
						t.Fatalf("validation error=%v", err)
					}
				}
				after, err := m.GetSettings(ctx)
				if err != nil || after.DefaultEAB != before.DefaultEAB {
					t.Fatal("settings read or credential retention failed")
				}
				if !tc.valid {
					if after.ConfigVersion != before.ConfigVersion {
						t.Fatal("rejected write changed version")
					}
					items, err := m.Preflight(ctx, fastcert.CertificateRecord{Domains: []string{"check.test"}})
					if err != nil {
						t.Fatal(err)
					}
					for _, i := range items {
						if i.Status == "error" {
							t.Fatalf("broken default: %s", i.Check)
						}
					}
				}
				if tc.valid && tc.value != "0" {
					want := before
					tc.change(&want)
					if before.ConfigVersion == after.ConfigVersion {
						t.Fatal("accepted configuration change did not advance version")
					}
					want.ConfigVersion = after.ConfigVersion
					if !reflect.DeepEqual(want, after) {
						t.Fatal("accepted configuration did not preserve the exact field value")
					}
				}
				if tc.value == "0" && (after.PropagationTimeoutSeconds != 120 || after.PollingIntervalSeconds != 2 || after.PropagationDelaySeconds != 15) {
					t.Fatal("zero did not use server defaults")
				}
			})
		}
	}
}

func TestCustomDefaultRequiresPerRecordDirectory(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.UpdateSettings(t.Context(), fastcert.Settings{DefaultCA: fastcert.CACustom}); err != nil {
		t.Fatal(err)
	}
	rec := fastcert.CertificateRecord{ID: "custom", Domains: []string{"check.test"}, Enabled: true}
	if _, err = m.UpsertCertificate(t.Context(), rec); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("missing directory: %v", err)
	}
	rec.CustomDirectoryURL = "https://ca.example.test/directory"
	rec.EAB = fastcert.EABConfig{KID: "cert-kid", HMACKey: "fixture-key"}
	saved, err := m.UpsertCertificate(t.Context(), rec)
	if err != nil || saved.CA != fastcert.CACustom {
		t.Fatalf("custom default with explicit directory: %v", err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	set := request(h, http.MethodGet, "/settings", "", "")
	if r := request(h, http.MethodPut, "/settings", `{"history":{"max_operations_per_cert":6}}`, set.Header().Get("ETag")); r.Code != http.StatusOK {
		t.Fatalf("settings %d", r.Code)
	}
	got := request(h, http.MethodGet, "/certificates/custom", "", "")
	if r := request(h, http.MethodPut, "/certificates/custom", `{"name":"new name"}`, got.Header().Get("ETag")); r.Code != http.StatusOK {
		t.Fatalf("record edit %d", r.Code)
	}
	after, err := m.GetCertificateRecord(t.Context(), "custom")
	if err != nil || after.CustomDirectoryURL != saved.CustomDirectoryURL || after.EAB != saved.EAB {
		t.Fatal("unrelated update lost per-record custom directory or EAB")
	}
}

// The synthetic initial version applies to absence only. No API call may convert
// damaged stored bytes into a plausible default or write a replacement for them.
func TestSettingsRejectMalformedStoredRecordWithoutRepair(t *testing.T) {
	for name, raw := range map[string]string{
		"missing_version":       `{"default_ca":"selfsigned"}`,
		"reserved_version":      `{"config_version":"settings-initial"}`,
		"invalid_setting":       `{"config_version":"cfg_current","polling_interval_seconds":-1}`,
		"incomplete_credential": `{"config_version":"cfg_current","default_eab":{"kid":"secret-marker"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := memory.New()
			m, err := fastcert.New(fastcert.WithStore(store))
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			initial, err := m.GetSettings(ctx)
			if err != nil || initial.ConfigVersion != "settings-initial" {
				t.Fatal("missing settings should get the initial version")
			}
			settingsKey := objstore.Key{Scope: objstore.DefaultScope, Kind: fastcert.CollSettings, Name: "default"}
			if _, err := store.Put(ctx, objstore.Object{Key: settingsKey, Data: []byte(raw)}); err != nil {
				t.Fatal(err)
			}
			prev, err := store.Get(ctx, settingsKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = m.GetSettings(ctx); err == nil || !strings.Contains(err.Error(), "stored settings") {
				t.Fatal("missing read diagnostic")
			}
			if _, err = m.UpdateSettingsConditional(ctx, fastcert.DefaultSettings(), nil, initial.ConfigVersion); err == nil {
				t.Fatal("invalid record was replaced")
			}
			h := httpapi.NewHandler(httpapi.Config{Manager: m})
			r := request(h, http.MethodGet, "/settings", "", "")
			if r.Code != http.StatusInternalServerError || strings.Contains(r.Body.String(), "secret-marker") {
				t.Fatal("malformed settings require operator intervention, without disclosure")
			}
			got, err := store.Get(ctx, settingsKey)
			if err != nil || got.Revision != prev.Revision || string(got.Data) != raw {
				t.Fatal("existing record was modified")
			}
		})
	}
}

func TestSettingsRecursiveNameserversValidation(t *testing.T) {
	ctx := t.Context()
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(httpapi.Config{Manager: m})
	get := request(h, http.MethodGet, "/settings", "", "")
	tag := get.Header().Get("ETag")

	for _, bad := range []string{
		`{"recursive_nameservers":["169.254.169.254:80"]}`,
		`{"recursive_nameservers":["127.0.0.1:6379"]}`,
		`{"recursive_nameservers":["127.0.0.1:53"]}`,
		`{"recursive_nameservers":["1.1.1.1:8080"]}`,
		`{"recursive_nameservers":["not-an-ip"]}`,
		`{"recursive_nameservers":["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","9.9.9.10","208.67.222.222","208.67.220.220","4.2.2.1"]}`,
	} {
		if resp := request(h, http.MethodPut, "/settings", bad, tag); resp.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d (%s)", bad, resp.Code, resp.Body.String())
		}
	}
	if resp := request(h, http.MethodPut, "/settings", `{"recursive_nameservers":["1.1.1.1","[2606:4700:4700::1111]:53"]}`, tag); resp.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid public resolvers, got %d (%s)", resp.Code, resp.Body.String())
	}
	// Loopback custom port is allowed when Manager permits loopback (e.g. Pebble E2E).
	localMgr, err := fastcert.New(fastcert.WithAllowLoopbackCA(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := localMgr.UpdateSettings(ctx, fastcert.Settings{RecursiveNameservers: []string{"127.0.0.1:15353"}}); err != nil {
		t.Fatalf("expected loopback resolver accepted with allowLoopback, got %v", err)
	}
}
