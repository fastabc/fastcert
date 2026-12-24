// Package sqlstore implements a driver-agnostic encrypted fastcert.Store and
// optional fastcert.Leaser using only database/sql from the Go standard library.
package sqlstore

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
)

// Dialect selects SQL placeholder and DDL syntax.
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
	DialectMySQL    Dialect = "mysql"
)

var validTableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ValidateTableName prevents SQL injection via dynamic table names.
func ValidateTableName(name string) error {
	if !validTableName.MatchString(name) {
		return fmt.Errorf("sqlstore: invalid table name %q", name)
	}
	return nil
}

// Migrate creates the encrypted ledger table (compatible with collection, id, ciphertext,
// updated_at_ms, revision) if it does not already exist.
func Migrate(ctx context.Context, db *sql.DB, tableName string, dialect Dialect) error {
	if err := ValidateTableName(tableName); err != nil {
		return err
	}
	var stmt string
	switch dialect {
	case DialectMySQL:
		// Keys are bytes: the store binds them exactly in AAD and
		// transaction fences. A server collation must not merge identities.
		stmt = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			collection VARBINARY(64) NOT NULL,
			id VARBINARY(255) NOT NULL,
			ciphertext MEDIUMTEXT NOT NULL,
			updated_at_ms BIGINT NOT NULL,
			revision BIGINT NOT NULL,
			PRIMARY KEY (collection, id)
		)`, tableName)
	case DialectPostgres:
		stmt = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			collection TEXT NOT NULL,
			id TEXT NOT NULL,
			ciphertext TEXT NOT NULL,
			updated_at_ms BIGINT NOT NULL,
			revision BIGINT NOT NULL,
			PRIMARY KEY (collection, id)
		)`, tableName)
	default:
		stmt = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			collection TEXT NOT NULL,
			id TEXT NOT NULL,
			ciphertext TEXT NOT NULL,
			updated_at_ms INTEGER NOT NULL,
			revision INTEGER NOT NULL,
			PRIMARY KEY (collection, id)
		)`, tableName)
	}
	_, err := db.ExecContext(ctx, stmt)
	return err
}

// MigrateLeases creates the optional distributed lease coordination table.
func MigrateLeases(ctx context.Context, db *sql.DB, tableName string, dialect Dialect) error {
	if err := ValidateTableName(tableName); err != nil {
		return err
	}
	var stmt string
	switch dialect {
	case DialectMySQL:
		stmt = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			name VARBINARY(128) NOT NULL PRIMARY KEY,
			owner VARBINARY(128) NOT NULL,
			expires_at_ms BIGINT NOT NULL
		)`, tableName)
	case DialectPostgres:
		stmt = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			name TEXT NOT NULL PRIMARY KEY,
			owner TEXT NOT NULL,
			expires_at_ms BIGINT NOT NULL
		)`, tableName)
	default:
		stmt = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			name TEXT NOT NULL PRIMARY KEY,
			owner TEXT NOT NULL,
			expires_at_ms INTEGER NOT NULL
		)`, tableName)
	}
	_, err := db.ExecContext(ctx, stmt)
	return err
}
