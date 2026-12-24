package sqlstore_integration_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	sqlstore "github.com/fastabc/fastcert/store/sql"
	_ "modernc.org/sqlite"
)

func TestSQLiteLedgerAADCompatibilityAndLease(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "acme.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	sealer, err := fastcert.NewSecretBoxSealer("v1", map[string][]byte{"v1": key})
	if err != nil {
		t.Fatal(err)
	}
	defer sealer.Close()

	// Verify exact compatibility with fd_mod_acme_ledger table and AAD format.
	store, err := sqlstore.New(db, sealer,
		sqlstore.WithTableName("fd_mod_acme_ledger"),
		sqlstore.WithDialect(sqlstore.DialectSQLite),
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	// Simulate pre-existing ciphertext sealed with exact AAD template.
	aad := fmt.Appendf(nil, "fd_mod_acme_ledger/%d:%s/%s", len(fastcert.CollCerts), fastcert.CollCerts, "legacy-1")
	ct, err := sealer.Seal([]byte(`{"id":"legacy-1"}`), aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO fd_mod_acme_ledger (collection, id, ciphertext, updated_at_ms, revision) VALUES (?, ?, ?, ?, ?)`,
		fastcert.CollCerts, "legacy-1", ct, time.Now().UnixMilli(), 7); err != nil {
		t.Fatal(err)
	}

	rec, err := store.Get(ctx, fastcert.CollCerts, "legacy-1")
	if err != nil || string(rec.Data) != `{"id":"legacy-1"}` || rec.Revision != 7 {
		t.Fatalf("legacy decrypt mismatch: rec=%+v err=%v", rec, err)
	}

	checkBatchOnExistingRow(t, store, "legacy-1", `{"id":"legacy-1"}`, 7)
	// Fenced write transaction.
	if err := store.WithTx(ctx, func(tx fastcert.Tx) error {
		if err := tx.Fence(ctx, "cert:new-1"); err != nil {
			return err
		}
		return tx.Put(ctx, fastcert.CollCerts, "new-1", []byte(`{"id":"new-1"}`))
	}); err != nil {
		t.Fatal(err)
	}
	metas, err := store.ListMeta(ctx, fastcert.CollCerts)
	if err != nil || len(metas) != 2 {
		t.Fatalf("ListMeta: %+v err=%v", metas, err)
	}

	// SQL leaser mutual exclusion and release.
	l1, err := sqlstore.NewLeaser(db, sqlstore.WithLeaseOwner("node-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l1.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	l2, err := sqlstore.NewLeaser(db, sqlstore.WithLeaseOwner("node-b"))
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := l1.Acquire(ctx, "renew", 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("l1 acquire failed: ok=%v err=%v", ok, err)
	}
	if _, ok2, err := l2.Acquire(ctx, "renew", 10*time.Second); err != nil || ok2 {
		t.Fatalf("expected l2 blocked while l1 holds lease: ok=%v err=%v", ok2, err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok2, err := l2.Acquire(ctx, "renew", 10*time.Second); err != nil || !ok2 {
		t.Fatalf("expected l2 acquire after release: ok=%v err=%v", ok2, err)
	}
}

func TestLeaseAcquisitionIdentity(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "lease.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	l, err := sqlstore.NewLeaser(db, sqlstore.WithLeaseOwner("same-owner"))
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	one, ok, err := l.Acquire(ctx, "renew", time.Minute)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if _, ok, err = l.Acquire(ctx, "renew", time.Minute); err != nil || ok {
		t.Fatal("same-owner duplicate admitted")
	}
	// Advance the fixture lease in SQL rather than sleep.
	if _, err = db.ExecContext(ctx, "UPDATE fastcert_ledger_leases SET expires_at_ms = 0 WHERE name = ?", "renew"); err != nil {
		t.Fatal(err)
	}
	two, ok, err := l.Acquire(ctx, "renew", time.Minute)
	if err != nil || !ok || two.Owner() != one.Owner() {
		t.Fatal("expired lease not acquired independently", err)
	}
	if err = one.Renew(ctx, time.Minute); err != fastcert.ErrConflict {
		t.Fatal("stale holder renewed", err)
	}
	if err = one.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err = two.Renew(ctx, time.Minute); err != nil {
		t.Fatal("stale release removed current lease", err)
	}
	if err = two.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err = l.Acquire(ctx, "renew", time.Minute); err != nil || !ok {
		t.Fatal("current release did not free lease", err)
	}
}

// Hold the only connection until the caller's requested lease window has
// elapsed. A successful SQL write does not grant useful leadership if that
// window has already expired when the database returns.
func TestLeaseDoesNotReportExpiredLeadership(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "lease.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	l, err := sqlstore.NewLeaser(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err = l.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const ttl = 25 * time.Millisecond
	blocked := func(wait time.Duration, f func()) {
		t.Helper()
		conn, e := db.Conn(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		waits := db.Stats().WaitCount
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		for db.Stats().WaitCount == waits {
			if e := ctx.Err(); e != nil {
				t.Fatal(e)
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(wait)
		if e := conn.Close(); e != nil {
			t.Fatal(e)
		}
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	var got fastcert.Lease
	var ok bool
	blocked(4*ttl, func() { got, ok, err = l.Acquire(ctx, "renew", ttl) })
	if got != nil || ok || !errors.Is(err, fastcert.ErrConflict) {
		t.Fatalf("expired acquisition must not grant leadership: ok=%t err=%v", ok, err)
	}
	got, ok, err = l.Acquire(ctx, "renew", time.Minute)
	if err != nil || !ok {
		t.Fatal("expired token did not permit a fresh acquisition", err)
	}
	if _, ok, err = l.Acquire(ctx, "renew", time.Minute); err != nil || ok {
		t.Fatal("fresh token did not remain exclusive")
	}
	blocked(4*ttl, func() { err = got.Renew(ctx, ttl) })
	if !errors.Is(err, fastcert.ErrConflict) {
		t.Fatalf("expired renewal reported success: %v", err)
	}
	if _, ok, err = l.Acquire(ctx, "renew", time.Minute); err != nil || !ok {
		t.Fatal("fresh acquisition after expired renewal failed", err)
	}

	// A long new window is insufficient evidence of continuous ownership:
	// if the previous deadline elapsed while Renew was blocked, relinquish
	// the exact old token, rather than resurrecting an uncertain lease.
	const oldTTL = 400 * time.Millisecond
	got, ok, err = l.Acquire(ctx, "long-renew", oldTTL)
	if err != nil || !ok {
		t.Fatal("could not establish previous lease", err)
	}
	blocked(2*oldTTL, func() { err = got.Renew(ctx, time.Minute) })
	if !errors.Is(err, fastcert.ErrConflict) {
		t.Fatalf("renewal after previous deadline reported success: %v", err)
	}
	fresh, ok, err := l.Acquire(ctx, "long-renew", time.Minute)
	if err != nil || !ok {
		t.Fatal("uncertain old lease was not relinquished", err)
	}
	if err = got.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err = fresh.Renew(ctx, time.Minute); err != nil {
		t.Fatal("stale release removed current holder", err)
	}
}

func TestMySQLLeaseNameLimitBeforeSQL(t *testing.T) {
	// No database needs to be initialized: validation must happen before
	// any INSERT IGNORE (including with a multi-byte name).
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := sqlstore.NewLeaser(db, sqlstore.WithLeaseDialect(sqlstore.DialectMySQL))
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := l.Acquire(t.Context(), strings.Repeat("界", 43), time.Minute)
	if lease != nil || ok || !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("overlong name was not rejected before SQL: ok=%t err=%v", ok, err)
	}
}
