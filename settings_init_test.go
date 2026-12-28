package fastcert_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/objstore"
	"github.com/fastabc/fastkit/objstore/memory"
)

func TestInitializeSettingsCommitsOnceAcrossManagers(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	newManager := func() *fastcert.Manager {
		m, err := fastcert.New(fastcert.WithStore(st))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, b := newManager(), newManager()
	if _, created, err := a.InitializeSettings(ctx, fastcert.Settings{DefaultCA: "unknown"}); !errors.Is(err, fastcert.ErrValidation) || created {
		t.Fatalf("invalid seed: created=%v err=%v", created, err)
	}
	type result struct {
		cfg     fastcert.Settings
		created bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i, mgr := range []*fastcert.Manager{a, b} {
		go func() {
			<-start
			cfg, made, err := mgr.InitializeSettings(ctx, fastcert.Settings{DefaultEmail: []string{"a@example.test", "b@example.test"}[i]})
			results <- result{cfg, made, err}
		}()
	}
	close(start)
	x, y := <-results, <-results
	if x.err != nil || y.err != nil || x.created == y.created || x.cfg.ConfigVersion == "" || x.cfg.ConfigVersion != y.cfg.ConfigVersion || x.cfg.DefaultEmail == "" || x.cfg.DefaultEmail != y.cfg.DefaultEmail {
		t.Fatalf("concurrent initialize: %v/%v created=%v/%v rev=%q/%q", x.err, y.err, x.created, y.created, x.cfg.ConfigVersion, y.cfg.ConfigVersion)
	}
	edit := x.cfg
	edit.DefaultEmail = "operator@example.test"
	saved, err := a.UpdateSettingsConditional(ctx, edit, nil, x.cfg.ConfigVersion)
	if err != nil {
		t.Fatal(err)
	}
	got, made, err := b.InitializeSettings(ctx, fastcert.Settings{DefaultEmail: "startup@example.test"})
	if err != nil || made || got.ConfigVersion != saved.ConfigVersion || got.DefaultEmail != edit.DefaultEmail {
		t.Fatalf("overwrote operator settings: made=%v err=%v", made, err)
	}
}

func TestInitializeBuiltInSettingsMaterializesRow(t *testing.T) {
	m, err := fastcert.New()
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.GetSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first, made, err := m.InitializeSettings(t.Context(), fastcert.Settings{})
	if err != nil || !made || first.ConfigVersion == before.ConfigVersion || first.DefaultCA != before.DefaultCA {
		t.Fatalf("built-ins were not materialized: made=%v err=%v", made, err)
	}
	second, made, err := m.InitializeSettings(t.Context(), fastcert.Settings{DefaultCA: "invalid but not applied"})
	if err != nil || made || first.ConfigVersion != second.ConfigVersion {
		t.Fatalf("existing settings did not win: made=%v err=%v", made, err)
	}
}

func TestInitializeSettingsPersistsSeedNotDefaults(t *testing.T) {
	ctx := t.Context()
	st := memory.New()
	m, err := fastcert.New(fastcert.WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	seed := fastcert.Settings{DefaultEmail: "ops@example.test"}
	effective, made, err := m.InitializeSettings(ctx, seed)
	def := fastcert.DefaultSettings()
	if err != nil || !made || effective.History.MaxOperations != def.History.MaxOperations || effective.DefaultEmail != seed.DefaultEmail {
		t.Fatalf("effective settings: made=%v err=%v", made, err)
	}
	obj, err := st.Get(ctx, objstore.Key{Kind: fastcert.CollSettings, Name: "default"})
	if err != nil {
		t.Fatal(err)
	}
	// Unset fields stay unset so later built-in defaults still apply, as with UpdateSettings.
	if bytes.Contains(obj.Data, []byte("max_operations_per_cert")) || !bytes.Contains(obj.Data, []byte(seed.DefaultEmail)) {
		t.Fatalf("seeded row froze built-in defaults: %s", obj.Data)
	}
}
