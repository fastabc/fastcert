package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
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

// Acquire attempts to acquire or re-acquire name for ttl.
func (l *Leaser) Acquire(ctx context.Context, name string, ttl time.Duration) (fastcert.Lease, bool, error) {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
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
	res, err := l.db.ExecContext(ctx, ins, name, l.owner, expMS)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return &sqlLease{leaser: l, name: name, owner: l.owner, exp: exp}, true, nil
	}

	upd := fmt.Sprintf("UPDATE %s SET owner = %s, expires_at_ms = %s WHERE name = %s AND (owner = %s OR expires_at_ms <= %s)",
		l.table, l.ph(1), l.ph(2), l.ph(3), l.ph(4), l.ph(5))
	res, err = l.db.ExecContext(ctx, upd, l.owner, expMS, name, l.owner, nowMS)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return &sqlLease{leaser: l, name: name, owner: l.owner, exp: exp}, true, nil
	}
	return nil, false, nil
}

type sqlLease struct {
	leaser *Leaser
	name   string
	owner  string
	exp    time.Time
}

func (l *sqlLease) Owner() string        { return l.owner }
func (l *sqlLease) ExpiresAt() time.Time { return l.exp }

func (l *sqlLease) Renew(ctx context.Context, ttl time.Duration) error {
	exp := time.Now().UTC().Add(ttl)
	q := fmt.Sprintf("UPDATE %s SET expires_at_ms = %s WHERE name = %s AND owner = %s",
		l.leaser.table, l.leaser.ph(1), l.leaser.ph(2), l.leaser.ph(3))
	res, err := l.leaser.db.ExecContext(ctx, q, exp.UnixMilli(), l.name, l.owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fastcert.ErrConflict
	}
	l.exp = exp
	return nil
}

func (l *sqlLease) Release(ctx context.Context) error {
	q := fmt.Sprintf("DELETE FROM %s WHERE name = %s AND owner = %s",
		l.leaser.table, l.leaser.ph(1), l.leaser.ph(2))
	_, err := l.leaser.db.ExecContext(ctx, q, l.name, l.owner)
	return err
}
