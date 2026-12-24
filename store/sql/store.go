package sqlstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
)

const DefaultTableName = "fastcert_ledger"

// AADFunc computes the AEAD associated data for (table, collection, id).
type AADFunc func(table, collection, id string) []byte

// Option configures a sqlstore.Store.
type Option func(*Store)

// WithTableName sets the physical ledger table name (default: fastcert_ledger).
func WithTableName(name string) Option {
	return func(s *Store) { s.table = name }
}

// WithDialect selects placeholder and DDL syntax (default: sqlite).
func WithDialect(d Dialect) Option {
	return func(s *Store) { s.dialect = d }
}

// WithAADFunc overrides the AAD formatting function.
// By default it produces "<table>/<len(collection)>:<collection>/<id>".
func WithAADFunc(fn AADFunc) Option {
	return func(s *Store) {
		if fn != nil {
			s.aadFn = fn
		}
	}
}

// Store implements fastcert.Store atop any database/sql driver.
type Store struct {
	db      *sql.DB
	sealer  fastcert.Sealer
	table   string
	dialect Dialect
	aadFn   AADFunc
}

var _ fastcert.Store = (*Store)(nil)

// DefaultAAD produces the canonical length-prefixed AAD binding table, collection, and id.
func DefaultAAD(table, collection, id string) []byte {
	return fmt.Appendf(nil, "%s/%d:%s/%s", table, len(collection), collection, id)
}

// New constructs a Store. sealer may be nil only for non-sensitive test storage;
// production deployments should pass a fastcert.Sealer such as SecretBoxSealer.
func New(db *sql.DB, sealer fastcert.Sealer, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: sql.DB is required", fastcert.ErrValidation)
	}
	s := &Store{
		db:      db,
		sealer:  sealer,
		table:   DefaultTableName,
		dialect: DialectSQLite,
		aadFn:   DefaultAAD,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if err := ValidateTableName(s.table); err != nil {
		return nil, err
	}
	return s, nil
}

// Migrate creates the ledger table using the Store's configured name and dialect.
func (s *Store) Migrate(ctx context.Context) error {
	return Migrate(ctx, s.db, s.table, s.dialect)
}

func (s *Store) ph(index int) string {
	if s.dialect == DialectPostgres {
		return fmt.Sprintf("$%d", index)
	}
	return "?"
}

func (s *Store) seal(collection, id string, data []byte) (string, error) {
	if s.sealer == nil {
		return base64.StdEncoding.EncodeToString(data), nil
	}
	return s.sealer.Seal(data, s.aadFn(s.table, collection, id))
}

func (s *Store) open(collection, id, encoded string) ([]byte, error) {
	if s.sealer == nil {
		return base64.StdEncoding.DecodeString(encoded)
	}
	return s.sealer.Open(encoded, s.aadFn(s.table, collection, id))
}

type sqlRunner interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) get(ctx context.Context, q sqlRunner, collection, id string) (fastcert.Record, error) {
	query := fmt.Sprintf("SELECT ciphertext, updated_at_ms, revision FROM %s WHERE collection = %s AND id = %s",
		s.table, s.ph(1), s.ph(2))
	var ct string
	var updatedMS int64
	var rev uint64
	err := q.QueryRowContext(ctx, query, collection, id).Scan(&ct, &updatedMS, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return fastcert.Record{}, fastcert.ErrNotFound
	}
	if err != nil {
		return fastcert.Record{}, err
	}
	data, err := s.open(collection, id, ct)
	if err != nil {
		return fastcert.Record{}, err
	}
	return fastcert.Record{
		Collection: collection,
		ID:         id,
		Data:       data,
		UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
		Revision:   rev,
	}, nil
}

func (s *Store) put(ctx context.Context, q sqlRunner, collection, id string, data []byte) error {
	ct, err := s.seal(collection, id, data)
	if err != nil {
		return err
	}
	nowMS := time.Now().UTC().UnixMilli()
	var query string
	switch s.dialect {
	case DialectMySQL:
		query = fmt.Sprintf(`INSERT INTO %s (collection, id, ciphertext, updated_at_ms, revision)
			VALUES (?, ?, ?, ?, 1)
			ON DUPLICATE KEY UPDATE ciphertext = VALUES(ciphertext), updated_at_ms = VALUES(updated_at_ms), revision = revision + 1`, s.table)
	case DialectPostgres:
		query = fmt.Sprintf(`INSERT INTO %s (collection, id, ciphertext, updated_at_ms, revision)
			VALUES ($1, $2, $3, $4, 1)
			ON CONFLICT (collection, id) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at_ms = EXCLUDED.updated_at_ms, revision = %s.revision + 1`, s.table, s.table)
	default:
		query = fmt.Sprintf(`INSERT INTO %s (collection, id, ciphertext, updated_at_ms, revision)
			VALUES (?, ?, ?, ?, 1)
			ON CONFLICT (collection, id) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at_ms = excluded.updated_at_ms, revision = %s.revision + 1`, s.table, s.table)
	}
	_, err = q.ExecContext(ctx, query, collection, id, ct, nowMS)
	return err
}

func (s *Store) del(ctx context.Context, q sqlRunner, collection, id string) error {
	query := fmt.Sprintf("DELETE FROM %s WHERE collection = %s AND id = %s",
		s.table, s.ph(1), s.ph(2))
	_, err := q.ExecContext(ctx, query, collection, id)
	return err
}

func (s *Store) list(ctx context.Context, q sqlRunner, collection string) ([]fastcert.Record, error) {
	query := fmt.Sprintf("SELECT id, ciphertext, updated_at_ms, revision FROM %s WHERE collection = %s ORDER BY id",
		s.table, s.ph(1))
	rows, err := q.QueryContext(ctx, query, collection)
	if err != nil {
		return nil, err
	}
	return s.scanRecords(rows, collection)
}

// GetMany uses only bound identifiers and the ledger's (collection,id) key.
// Missing rows are omitted; no full collection or history scan is needed.
func (s *Store) GetMany(ctx context.Context, collection string, ids []string) ([]fastcert.Record, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > 100 {
		return nil, fmt.Errorf("%w: at most 100 record IDs per batch", fastcert.ErrValidation)
	}
	marks := make([]string, len(ids))
	args := make([]any, 1, len(ids)+1)
	args[0] = collection
	for i, id := range ids {
		marks[i] = s.ph(i + 2)
		args = append(args, id)
	}
	query := fmt.Sprintf("SELECT id, ciphertext, updated_at_ms, revision FROM %s WHERE collection = %s AND id IN (%s)", s.table, s.ph(1), strings.Join(marks, ","))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return s.scanRecords(rows, collection)
}

func (s *Store) scanRecords(rows *sql.Rows, collection string) ([]fastcert.Record, error) {
	defer rows.Close()
	out := make([]fastcert.Record, 0)
	for rows.Next() {
		var id, ct string
		var updatedMS int64
		var rev uint64
		if err := rows.Scan(&id, &ct, &updatedMS, &rev); err != nil {
			return nil, err
		}
		data, err := s.open(collection, id, ct)
		if err != nil {
			return nil, err
		}
		out = append(out, fastcert.Record{
			Collection: collection,
			ID:         id,
			Data:       data,
			UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
			Revision:   rev,
		})
	}
	return out, rows.Err()
}

func (s *Store) listMeta(ctx context.Context, q sqlRunner, collection string) ([]fastcert.RecordMeta, error) {
	query := fmt.Sprintf("SELECT id, updated_at_ms, revision FROM %s WHERE collection = %s ORDER BY id",
		s.table, s.ph(1))
	rows, err := q.QueryContext(ctx, query, collection)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]fastcert.RecordMeta, 0)
	for rows.Next() {
		var id string
		var updatedMS int64
		var rev uint64
		if err := rows.Scan(&id, &updatedMS, &rev); err != nil {
			return nil, err
		}
		out = append(out, fastcert.RecordMeta{
			Collection: collection,
			ID:         id,
			UpdatedAt:  time.UnixMilli(updatedMS).UTC(),
			Revision:   rev,
		})
	}
	return out, rows.Err()
}

func (s *Store) Get(ctx context.Context, collection, id string) (fastcert.Record, error) {
	return s.get(ctx, s.db, collection, id)
}

func (s *Store) Put(ctx context.Context, collection, id string, data []byte) error {
	return s.put(ctx, s.db, collection, id, data)
}

func (s *Store) Delete(ctx context.Context, collection, id string) error {
	return s.del(ctx, s.db, collection, id)
}

func (s *Store) List(ctx context.Context, collection string) ([]fastcert.Record, error) {
	return s.list(ctx, s.db, collection)
}

func (s *Store) ListMeta(ctx context.Context, collection string) ([]fastcert.RecordMeta, error) {
	return s.listMeta(ctx, s.db, collection)
}

// WithTx executes fn inside a database/sql transaction with rollback on error.
func (s *Store) WithTx(ctx context.Context, fn func(tx fastcert.Tx) error) error {
	sqlTx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer sqlTx.Rollback() // also release the transaction on callback panic
	tx := &sqlTxWrap{store: s, tx: sqlTx}
	if err := fn(tx); err != nil {
		_ = sqlTx.Rollback()
		return err
	}
	return sqlTx.Commit()
}

type sqlTxWrap struct {
	store *Store
	tx    *sql.Tx
}

// Fence writes to one of 256 SHA-256-bucketed rows in CollFences so concurrent
// writers serialize inside the database transaction.
func (t *sqlTxWrap) Fence(ctx context.Context, key string) error {
	sum := sha256.Sum256([]byte(key))
	bucket := hex.EncodeToString(sum[:1])
	return t.store.put(ctx, t.tx, fastcert.CollFences, bucket, sum[:8])
}

func (t *sqlTxWrap) Get(ctx context.Context, collection, id string) (fastcert.Record, error) {
	return t.store.get(ctx, t.tx, collection, id)
}

func (t *sqlTxWrap) Put(ctx context.Context, collection, id string, data []byte) error {
	return t.store.put(ctx, t.tx, collection, id, data)
}

func (t *sqlTxWrap) Delete(ctx context.Context, collection, id string) error {
	return t.store.del(ctx, t.tx, collection, id)
}

func (t *sqlTxWrap) List(ctx context.Context, collection string) ([]fastcert.Record, error) {
	return t.store.list(ctx, t.tx, collection)
}

func (t *sqlTxWrap) ListMeta(ctx context.Context, collection string) ([]fastcert.RecordMeta, error) {
	return t.store.listMeta(ctx, t.tx, collection)
}

func (t *sqlTxWrap) WithTx(ctx context.Context, fn func(tx fastcert.Tx) error) error {
	return fn(t)
}
