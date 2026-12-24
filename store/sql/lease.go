package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/cryptox"
)

// LeaseOption configures a SQL Leaser.
type LeaseOption func(*Leaser)

// WithLeaseTable sets the lease coordination table name.
func WithLeaseTable(name string) LeaseOption {
	return func(l *Leaser) { l.table = name }
}

// WithLeaseDialect sets the SQL dialect for lease queries.
func WithLeaseDialect(d Dialect) LeaseOption {
	return func(l *Leaser) { l.dialect = d }
}

// WithLeaseOwner sets an explicit replica identity for acquired leases.
func WithLeaseOwner(owner string) LeaseOption {
	return func(l *Leaser) { l.owner = owner }
}

// Leaser implements fastcert.Leaser using atomic SQL compare-and-set rows.
type Leaser struct {
	db      *sql.DB
	table   string
	dialect Dialect
	owner   string
}

var _ fastcert.Leaser = (*Leaser)(nil)

// NewLeaser constructs a SQL-backed distributed Leaser.
func NewLeaser(db *sql.DB, opts ...LeaseOption) (*Leaser, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: sql.DB is required", fastcert.ErrValidation)
	}
	id, err := cryptox.RandomID("node_")
	if err != nil {
		return nil, err
	}
	l := &Leaser{
		db:      db,
		table:   DefaultTableName + "_leases",
		dialect: DialectSQLite,
		owner:   id,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	if err := ValidateTableName(l.table); err != nil {
		return nil, err
	}
	return l, nil
}

// Migrate creates the lease table if it does not already exist.
func (l *Leaser) Migrate(ctx context.Context) error {
	return MigrateLeases(ctx, l.db, l.table, l.dialect)
}

func (l *Leaser) ph(index int) string {
	if l.dialect == DialectPostgres {
		return fmt.Sprintf("$%d", index)
	}
	return "?"
}

// Acquire obtains an unheld/expired name for ttl. Even the same configured
// owner must use Renew while a lease is active. Each acquisition uses a unique
// opaque database token; Owner remains the configured replica identity.
func (l *Leaser) Acquire(ctx context.Context, name string, ttl time.Duration) (fastcert.Lease, bool, error) {
	// MySQL INSERT IGNORE also ignores truncation warnings. Reject names
	// that cannot fit the byte-exact primary key before attempting insert.
	if l.dialect == DialectMySQL && len(name) > 128 {
		return nil, false, fastcert.ErrValidation
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	token, err := cryptox.RandomID("lease_")
	if err != nil {
		return nil, false, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl).Truncate(time.Millisecond)
	nowMS := now.UnixMilli()
	expMS := exp.UnixMilli()

	// Insert if absent; ignore duplicate key errors via conditional update below.
	var ins string
	switch l.dialect {
	case DialectMySQL:
		ins = fmt.Sprintf("INSERT IGNORE INTO %s (name, owner, expires_at_ms) VALUES (?, ?, ?)", l.table)
	case DialectPostgres:
		ins = fmt.Sprintf("INSERT INTO %s (name, owner, expires_at_ms) VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING", l.table)
	default:
		ins = fmt.Sprintf("INSERT OR IGNORE INTO %s (name, owner, expires_at_ms) VALUES (?, ?, ?)", l.table)
	}
	res, err := l.db.ExecContext(ctx, ins, name, token, expMS)
	if err != nil {
		return nil, false, err
	}
	if n, e := res.RowsAffected(); e != nil {
		return nil, false, e
	} else if n == 1 {
		return l.acquiredLease(name, token, exp)
	}

	upd := fmt.Sprintf("UPDATE %s SET owner = %s, expires_at_ms = %s WHERE name = %s AND expires_at_ms <= %s",
		l.table, l.ph(1), l.ph(2), l.ph(3), l.ph(4))
	res, err = l.db.ExecContext(ctx, upd, token, expMS, name, nowMS)
	if err != nil {
		return nil, false, err
	}
	if n, e := res.RowsAffected(); e != nil {
		return nil, false, e
	} else if n == 1 {
		return l.acquiredLease(name, token, exp)
	}
	return nil, false, nil
}

// A database/connection-pool wait may consume the entire requested window.
// Never return such a token as active leadership. Its already expired row
// needs no deletion; the next acquisition can replace it as usual.
func (l *Leaser) acquiredLease(name, token string, exp time.Time) (fastcert.Lease, bool, error) {
	if !time.Now().Before(exp) {
		return nil, false, fastcert.ErrConflict
	}
	return &sqlLease{leaser: l, name: name, owner: l.owner, token: token, exp: exp}, true, nil
}

type sqlLease struct {
	leaser *Leaser
	name   string
	owner  string
	token  string
	mu     sync.Mutex
	exp    time.Time
}

func (l *sqlLease) Owner() string        { return l.owner }
func (l *sqlLease) ExpiresAt() time.Time { l.mu.Lock(); defer l.mu.Unlock(); return l.exp }

func (l *sqlLease) Renew(ctx context.Context, ttl time.Duration) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ttl <= 0 {
		return fastcert.ErrValidation
	}
	now := time.Now().UTC()
	previous := l.exp
	if !now.Before(previous) {
		return fastcert.ErrConflict
	}
	exp := now.Add(ttl).Truncate(time.Millisecond)
	q := fmt.Sprintf("UPDATE %s SET expires_at_ms = %s WHERE name = %s AND owner = %s AND expires_at_ms > %s",
		l.leaser.table, l.leaser.ph(1), l.leaser.ph(2), l.leaser.ph(3), l.leaser.ph(4))
	res, err := l.leaser.db.ExecContext(ctx, q, exp.UnixMilli(), l.name, l.token, now.UnixMilli())
	if err != nil {
		return err
	}
	if n, e := res.RowsAffected(); e != nil {
		return e
	} else if n == 0 && l.leaser.dialect == DialectMySQL {
		// MySQL reports changed rows by default. A matching live token
		// renewed to the same millisecond is valid, but updates no bytes.
		// Verify exact token AND deadline; a stale token must still fail.
		q := fmt.Sprintf("SELECT 1 FROM %s WHERE name = ? AND owner = ? AND expires_at_ms = ? AND expires_at_ms > ?", l.leaser.table)
		var matches int
		e := l.leaser.db.QueryRowContext(ctx, q, l.name, l.token, exp.UnixMilli(), time.Now().UnixMilli()).Scan(&matches)
		if errors.Is(e, sql.ErrNoRows) {
			return fastcert.ErrConflict
		}
		if e != nil {
			return e
		}
	} else if n != 1 {
		return fastcert.ErrConflict
	}
	// The persisted comparison used a pre-query timestamp. If the old
	// window elapsed during the write, continuous ownership is uncertain.
	// Relinquish only this exact token; a replacement is never deleted.
	completed := time.Now()
	if !completed.Before(previous) {
		l.exp = time.Time{}
		if err := l.release(ctx); err != nil {
			return errors.Join(fastcert.ErrConflict, err)
		}
		return fastcert.ErrConflict
	}
	l.exp = exp
	if !completed.Before(exp) {
		return fastcert.ErrConflict
	}
	return nil
}

func (l *sqlLease) Release(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.release(ctx); err != nil {
		return err
	}
	l.exp = time.Time{}
	return nil
}

func (l *sqlLease) release(ctx context.Context) error {
	q := fmt.Sprintf("DELETE FROM %s WHERE name = %s AND owner = %s",
		l.leaser.table, l.leaser.ph(1), l.leaser.ph(2))
	_, err := l.leaser.db.ExecContext(ctx, q, l.name, l.token)
	return err
}
