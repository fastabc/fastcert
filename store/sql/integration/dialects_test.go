//go:build fastcert_sqlmatrix

package sqlstore_integration_test

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	sqlstore "github.com/fastabc/fastcert/store/sql"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// This explicit matrix gate fails rather than silently skipping an absent
// fixture. Run against disposable databases. Each case owns random table names.
func TestSQLServerMatrix(t *testing.T) {
	for _, d := range []struct {
		dialect     sqlstore.Dialect
		driver, env string
	}{
		{sqlstore.DialectPostgres, "pgx", "FASTCERT_TEST_POSTGRES_DSN"},
		{sqlstore.DialectMySQL, "mysql", "FASTCERT_TEST_MYSQL_DSN"},
	} {
		t.Run(string(d.dialect), func(t *testing.T) {
			dsn := os.Getenv(d.env)
			if dsn == "" {
				t.Fatalf("set %s to a disposable database", d.env)
			}
			db, err := sql.Open(d.driver, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			ctx := t.Context()
			var bytes [8]byte
			if _, err = rand.Read(bytes[:]); err != nil {
				t.Fatal(err)
			}
			base := fmt.Sprintf("fc_test_%x", bytes)
			drop := func(name string) {
				if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+name); err != nil {
					t.Error(err)
				}
			}
			defer drop(base)
			defer drop(base + "_leases")
			defer drop(base + "_fence")
			var key [32]byte
			if _, err := rand.Read(key[:]); err != nil {
				t.Fatal(err)
			}
			sealer, err := fastcert.NewSecretBoxSealer("v1", map[string][]byte{"v1": key[:]})
			if err != nil {
				t.Fatal(err)
			}
			defer sealer.Close()
			s, err := sqlstore.New(db, sealer, sqlstore.WithDialect(d.dialect), sqlstore.WithTableName(base))
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			// Insert a pre-v0.2 row without using the new store serialization.
			aad := fmt.Appendf(nil, "%s/%d:%s/existing", base, len(fastcert.CollCerts), fastcert.CollCerts)
			secret, err := sealer.Seal([]byte("original"), aad)
			if err != nil {
				t.Fatal(err)
			}
			values := "?, ?, ?, ?, ?"
			if d.dialect == sqlstore.DialectPostgres {
				values = "$1, $2, $3, $4, $5"
			}
			if _, err = db.ExecContext(ctx, "INSERT INTO "+base+" (collection,id,ciphertext,updated_at_ms,revision) VALUES ("+values+")", fastcert.CollCerts, "existing", secret, time.Now().UnixMilli(), 7); err != nil {
				t.Fatal(err)
			}
			if err = s.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			record, err := s.Get(ctx, fastcert.CollCerts, "existing")
			if err != nil || record.Revision != 7 || string(record.Data) != "original" {
				t.Fatal("populated schema migration lost a record", err)
			}

			checkBatchOnExistingRow(t, s, "existing", "original", 7)
			// Ledger identity and AEAD AAD are byte-exact regardless of the
			// database's default collation.
			for _, id := range []string{"fixture", "Fixture", "fixture "} {
				if e := s.Put(ctx, "rows", id, []byte(id)); e != nil {
					t.Fatal("fixture write failed", e)
				}
			}
			for _, id := range []string{"fixture", "Fixture", "fixture "} {
				row, e := s.Get(ctx, "rows", id)
				if e != nil || string(row.Data) != id {
					t.Fatal("different identities collided", e)
				}
			}
			batch, e := s.GetMany(ctx, "rows", []string{"fixture", "Fixture", "fixture "})
			if e != nil || len(batch) != 3 {
				t.Fatal("batch identity mismatch", e)
			}
			leaseTable := base + "_leases"
			l, err := sqlstore.NewLeaser(db, sqlstore.WithLeaseOwner("node-a"), sqlstore.WithLeaseDialect(d.dialect), sqlstore.WithLeaseTable(leaseTable))
			if err != nil {
				t.Fatal(err)
			}
			if err = l.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"coord", "Coord", "coord "} {
				lease, ok, e := l.Acquire(ctx, name, time.Minute)
				if e != nil || !ok || lease == nil {
					t.Fatal("distinct coordination identity unavailable", e)
				}
			}
			// Pre-v0.2 stores the replica owner directly in the same table.
			if _, err = db.ExecContext(ctx, "INSERT INTO "+leaseTable+" (name,owner,expires_at_ms) VALUES ('renew','legacy-node',4102444800000)"); err != nil {
				t.Fatal(err)
			}
			if err = l.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			if _, ok, e := l.Acquire(ctx, "renew", time.Minute); e != nil || ok {
				t.Fatal("admitted while old lease live", e)
			}
			expire := func() {
				if _, e := db.ExecContext(ctx, "UPDATE "+leaseTable+" SET expires_at_ms=0 WHERE name='renew'"); e != nil {
					t.Fatal(e)
				}
			}
			expire()
			old, ok, e := l.Acquire(ctx, "renew", time.Minute)
			if e != nil || !ok {
				t.Fatal("cannot take over expired legacy row", e)
			}
			if _, ok, e = l.Acquire(ctx, "renew", time.Minute); e != nil || ok {
				t.Fatal("same owner acquired live token", e)
			}
			expire()
			fresh, ok, e := l.Acquire(ctx, "renew", time.Minute)
			if e != nil || !ok {
				t.Fatal("new token missing", e)
			}
			if e = old.Renew(ctx, time.Minute); !errors.Is(e, fastcert.ErrConflict) {
				t.Fatal("stale holder renewed", e)
			}
			if e = old.Release(ctx); e != nil {
				t.Fatal(e)
			}
			if e = fresh.Renew(ctx, time.Minute); e != nil {
				t.Fatal("new lease renewal", e)
			}
			// Renew an already-held deadline within its persisted millisecond.
			// MySQL defaults to changed rows, unlike PostgreSQL/SQLite.
			for range 3 {
				ttl := time.Until(fresh.ExpiresAt().Truncate(time.Millisecond).Add(100 * time.Microsecond))
				if e = fresh.Renew(ctx, ttl); e != nil {
					t.Fatalf("same-deadline renewal lost live lease: %v", e)
				}
			}
			if e = fresh.Release(ctx); e != nil {
				t.Fatal(e)
			}
			exerciseManagerFence(t, db, d.dialect, base+"_fence")
		})
	}
}
