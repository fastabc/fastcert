package webapi_test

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
	"github.com/fastabc/fastcert/webapi"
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
					h := webapi.NewHandler(webapi.Config{Manager: m})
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
	if _, err = m.Configure(t.Context(), rec); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("missing directory: %v", err)
	}
	rec.CustomDirectoryURL = "https://ca.example.test/directory"
	rec.EAB = fastcert.EABConfig{KID: "cert-kid", HMACKey: "fixture-key"}
	saved, err := m.Configure(t.Context(), rec)
	if err != nil || saved.CA != fastcert.CACustom {
		t.Fatalf("custom default with explicit directory: %v", err)
	}
	h := webapi.NewHandler(webapi.Config{Manager: m})
	set := request(h, http.MethodGet, "/settings", "", "")
	if r := request(h, http.MethodPut, "/settings", `{"history":{"max_runs_per_cert":6}}`, set.Header().Get("ETag")); r.Code != http.StatusOK {
		t.Fatalf("settings %d", r.Code)
	}
	got := request(h, http.MethodGet, "/certificates/custom", "", "")
	if r := request(h, http.MethodPut, "/certificates/custom", `{"name":"new name"}`, got.Header().Get("ETag")); r.Code != http.StatusOK {
		t.Fatalf("record edit %d", r.Code)
	}
	after, err := m.Get(t.Context(), "custom")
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
			h := webapi.NewHandler(webapi.Config{Manager: m})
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
