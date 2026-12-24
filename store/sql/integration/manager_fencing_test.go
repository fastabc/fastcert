package sqlstore_integration_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	sqlstore "github.com/fastabc/fastcert/store/sql"
)

func TestSQLiteExpiredExecutionCannotAdopt(t *testing.T) {
	db, e := sql.Open("sqlite", filepath.Join(t.TempDir(), "fence.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	exerciseManagerFence(t, db, sqlstore.DialectSQLite, sqlstore.DefaultTableName)
}

func exerciseManagerFence(t *testing.T, db *sql.DB, dialect sqlstore.Dialect, table string) {
	t.Helper()
	ctx := t.Context()
	aStore, e := sqlstore.New(db, nil, sqlstore.WithDialect(dialect), sqlstore.WithTableName(table))
	if e != nil {
		t.Fatal(e)
	}
	bStore, e := sqlstore.New(db, nil, sqlstore.WithDialect(dialect), sqlstore.WithTableName(table))
	if e != nil {
		t.Fatal(e)
	}
	if e = aStore.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	base := time.Now()
	var offset atomic.Int64
	clock := func() time.Time { return base.Add(time.Duration(offset.Load())) }
	waiting := make(chan fastcert.DeployRequest, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	receipt := func(r fastcert.DeployRequest) fastcert.DeployReceipt {
		return fastcert.DeployReceipt{Generation: r.Generation, OperationID: r.OperationID, SHA256Fingerprint: r.Bundle.Info.SHA256Fingerprint}
	}
	a, e := fastcert.New(fastcert.WithStore(aStore), fastcert.WithClock(clock), fastcert.WithDeployHook(func(ctx context.Context, r fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		waiting <- r
		select {
		case <-release:
			return receipt(r), nil
		case <-ctx.Done():
			return fastcert.DeployReceipt{}, ctx.Err()
		}
	}))
	if e != nil {
		t.Fatal(e)
	}
	var candidate fastcert.DeployRequest
	b, e := fastcert.New(fastcert.WithStore(bStore), fastcert.WithClock(clock), fastcert.WithDeployHook(func(_ context.Context, r fastcert.DeployRequest) (fastcert.DeployReceipt, error) {
		candidate = r
		return receipt(r), nil
	}))
	if e != nil {
		t.Fatal(e)
	}
	rec, e := a.Configure(ctx, fastcert.CertificateRecord{ID: "sql-fence", Domains: []string{"local.example.test"}, CA: fastcert.CASelfSigned, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	type issueResult struct {
		op  fastcert.Operation
		err error
	}
	result := make(chan issueResult, 1)
	go func() { op, e := a.Issue(ctx, rec.ID, fastcert.IssueOptions{}); result <- issueResult{op, e} }()
	var opened fastcert.DeployRequest
	select {
	case opened = <-waiting:
	case r := <-result:
		t.Fatalf("first deployment failed early: %v", r.err)
	case <-time.After(3 * time.Second):
		t.Fatal("deploy hook not reached")
	}
	updated := rec
	updated.Domains = []string{"different.example.test"}
	if _, e = b.Configure(ctx, updated); !errors.Is(e, fastcert.ErrConflict) {
		t.Fatalf("active configuration changed: %v", e)
	}
	offset.Store(int64(16 * time.Minute))
	if e = b.Recover(ctx); e != nil {
		t.Fatal(e)
	}
	prev, e := b.GetRun(ctx, opened.OperationID)
	if e != nil || prev.State != fastcert.StateDeployFailed {
		t.Fatalf("expired run not reconciled: %s %v", prev.State, e)
	}
	next, e := b.Issue(ctx, rec.ID, fastcert.IssueOptions{})
	if e != nil || next.State != fastcert.StateAdopted {
		t.Fatalf("candidate adoption failed: %s %v", next.State, e)
	}
	if candidate.Generation != opened.Generation || candidate.Bundle.Info.SHA256Fingerprint != opened.Bundle.Info.SHA256Fingerprint {
		t.Fatal("retry replaced candidate")
	}
	unblock()
	select {
	case old := <-result:
		if !errors.Is(old.err, fastcert.ErrConflict) {
			t.Fatalf("expired execution adopted: %s %v", old.op.State, old.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("old execution did not terminate")
	}
	prev, e = b.GetRun(ctx, opened.OperationID)
	if e != nil || prev.State != fastcert.StateDeployFailed {
		t.Fatal("old completion changed durable terminal", e)
	}
	current, e := b.Get(ctx, rec.ID)
	if e != nil || current.LastRunID != next.OperationID || current.Status != fastcert.StateAdopted {
		t.Fatal("old completion changed adopted record", e)
	}
}
