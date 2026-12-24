package fastcert

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

var errFixture = errors.New("fixture write interruption")

type failSeal struct{ n int }

func (*failSeal) ActiveKeyID() string                     { return "fixture" }
func (*failSeal) Open(v string, _ []byte) ([]byte, error) { return []byte(v), nil }
func (s *failSeal) Seal(v, _ []byte) (string, error) {
	s.n++
	if s.n == 2 {
		return "", errFixture
	}
	return string(v), nil
}

func TestFileStoreAtomicSealFailure(t *testing.T) {
	s, err := NewFileStore(t.TempDir(), &failSeal{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	err = s.WithTx(ctx, func(tx Tx) error {
		if err := tx.Put(ctx, "rows", "a", []byte("a")); err != nil {
			return err
		}
		return tx.Put(ctx, "rows", "b", []byte("b"))
	})
	if !errors.Is(err, errFixture) {
		t.Fatal(err)
	}
	reopened, err := NewFileStore(s.dir, &failSeal{})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := reopened.List(ctx, "rows")
	if err != nil || len(rows) != 0 {
		t.Fatalf("partial decision: %d %v", len(rows), err)
	}
}

func TestFileStoreJournalCrash(t *testing.T) {
	if root := os.Getenv("FASTCERT_FIXTURE_JOURNAL_ROOT"); root != "" {
		s, err := NewFileStore(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		point := os.Getenv("FASTCERT_FIXTURE_POINT")
		s.journalStep = func(name string) error {
			if name == point {
				os.Exit(91)
			}
			return nil
		}
		ctx := context.Background()
		err = s.WithTx(ctx, func(tx Tx) error {
			if err := tx.Put(ctx, "rows", "a", []byte("new")); err != nil {
				return err
			}
			if err := tx.Delete(ctx, "rows", "b"); err != nil {
				return err
			}
			return tx.Put(ctx, "others", "c", []byte("new"))
		})
		t.Fatalf("interruption was not reached: %v", err)
	}
	for _, point := range []string{"prepared", "committed", "record", "applied"} {
		t.Run(point, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			s, err := NewFileStore(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"a", "b"} {
				if err := s.Put(ctx, "rows", id, []byte("old")); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestFileStoreJournalCrash$")
			cmd.Env = append(os.Environ(), "FASTCERT_FIXTURE_JOURNAL_ROOT="+dir, "FASTCERT_FIXTURE_POINT="+point)
			if err := cmd.Run(); err == nil {
				t.Fatal("expected process exit")
			} else {
				ee, ok := err.(*exec.ExitError)
				if !ok || ee.ExitCode() != 91 {
					t.Fatal(err)
				}
			}
			ro, err := NewReadOnlyFileStore(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ro.List(ctx, "rows")
			if point == "prepared" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, ErrCommitPending) {
				t.Fatalf("doctor did not report pending journal: %v", err)
			}
			// A read-only probe must not consume the decision.
			_, err = ro.List(ctx, "rows")
			if point != "prepared" && !errors.Is(err, ErrCommitPending) {
				t.Fatal("read-only probe mutated state")
			}
			r, err := s.Get(ctx, "rows", "a")
			if err != nil {
				t.Fatal(err)
			}
			b, be := s.Get(ctx, "rows", "b")
			c, ce := s.Get(ctx, "others", "c")
			if point == "prepared" {
				if string(r.Data) != "old" || r.Revision != 1 || be != nil || string(b.Data) != "old" || !errors.Is(ce, ErrNotFound) {
					t.Fatalf("uncommitted mutation visible")
				}
			} else {
				if string(r.Data) != "new" || r.Revision != 2 || !errors.Is(be, ErrNotFound) || ce != nil || string(c.Data) != "new" {
					t.Fatal("committed mutation only partially replayed")
				}
				r2, err := s.Get(ctx, "rows", "a")
				if err != nil || r2.Revision != 2 {
					t.Fatal("replay not idempotent")
				}
			}
		})
	}
}
func TestFileStoreCorruptEnvelopeCannotResetRevision(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, e := NewFileStore(dir, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Put(ctx, "rows", "a", []byte("old")); e != nil {
		t.Fatal(e)
	}
	rel, _ := recordRelative("rows", "a")
	p := filepath.Join(dir, rel)
	if e = os.WriteFile(p, []byte(`{"collection":"rows","id":"b","revision":7}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.Put(ctx, "rows", "a", []byte("new")); e == nil {
		t.Fatal("corrupt envelope overwritten")
	}
	if e = s.Delete(ctx, "rows", "a"); e == nil {
		t.Fatal("corrupt envelope silently deleted")
	}
	if _, e = s.ListMeta(ctx, "rows"); e == nil {
		t.Fatal("corrupt envelope metadata accepted")
	}
}
func TestStoreTransactionalReadAndAbort(t *testing.T) {
	file, e := NewFileStore(t.TempDir(), nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []Store{NewMemoryStore(), file} {
		ctx := t.Context()
		if e := s.Put(ctx, "rows", "existing", []byte("a")); e != nil {
			t.Fatal(e)
		}
		var inside Record
		e := s.WithTx(ctx, func(tx Tx) error {
			if e := tx.Put(ctx, "rows", "existing", []byte("b")); e != nil {
				return e
			}
			if e := tx.Put(ctx, "rows", "existing", []byte("c")); e != nil {
				return e
			}
			var e error
			inside, e = tx.Get(ctx, "rows", "existing")
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		got, e := s.Get(ctx, "rows", "existing")
		if e != nil || string(got.Data) != "c" || got.Revision != inside.Revision {
			t.Fatal("transaction revision differs from observed state")
		}
		cancelled, cancel := context.WithCancel(ctx)
		e = s.WithTx(cancelled, func(tx Tx) error {
			if e := tx.Put(cancelled, "rows", "new", []byte("d")); e != nil {
				return e
			}
			cancel()
			return nil
		})
		cancel()
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
		if _, e = s.Get(ctx, "rows", "new"); !errors.Is(e, ErrNotFound) {
			t.Fatal("cancelled transaction committed")
		}
	}
}

// Fail the actual retry acceptance transaction, not a simulation of its rows:
// the retiring run, the successor and the certificate pointer move together.
func TestFileStoreCandidateTransferCrash(t *testing.T) {
	const rootVar = "FASTCERT_FIXTURE_CANDIDATE_ROOT"
	ctx := t.Context()
	open := func(dir string) (*FileStore, *Manager) {
		t.Helper()
		s, e := NewFileStore(dir, nil)
		if e != nil {
			t.Fatal(e)
		}
		m, e := New(WithStore(s), WithDeployHook(func(_ context.Context, r DeployRequest) (DeployReceipt, error) { return exactReceipt(r), nil }))
		if e != nil {
			t.Fatal(e)
		}
		return s, m
	}
	if dir := os.Getenv(rootVar); dir != "" {
		s, m := open(dir)
		s.journalStep = func(step string) error {
			if step == os.Getenv("FASTCERT_FIXTURE_POINT") {
				os.Exit(91)
			}
			return nil
		}
		_, e := m.Issue(ctx, "owner", IssueOptions{})
		t.Fatalf("handoff fault not reached: %v", e)
	}
	for _, point := range []string{"prepared", "committed", "record", "applied"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			s, m := open(dir)
			m.deployHook = func(context.Context, DeployRequest) (DeployReceipt, error) { return DeployReceipt{}, errFixture }
			configureTestCert(t, m, "owner", true)
			failed, e := m.Issue(ctx, "owner", IssueOptions{})
			if e == nil || failed.State != StateDeployFailed || failed.Candidate == nil {
				t.Fatal("failed deployment missing")
			}
			fp := failed.Candidate.Info.SHA256Fingerprint
			cmd := exec.Command(os.Args[0], "-test.run=^TestFileStoreCandidateTransferCrash$")
			cmd.Env = append(os.Environ(), rootVar+"="+dir, "FASTCERT_FIXTURE_POINT="+point)
			var ee *exec.ExitError
			if !errors.As(cmd.Run(), &ee) || ee.ExitCode() != 91 {
				t.Fatal("child did not stop at durable handoff boundary")
			}
			s, m = open(dir)
			rec, e := m.Get(ctx, "owner")
			if e != nil {
				t.Fatal(e)
			}
			rows, e := s.List(ctx, CollOperations)
			if e != nil {
				t.Fatal(e)
			}
			var owner Operation
			for _, r := range rows {
				var op Operation
				if e = unmarshalJSON(r.Data, &op); e != nil {
					t.Fatal(e)
				}
				if len(op.Order.KeyPEM) > 0 || len(op.Order.CSRDERR) > 0 {
					t.Fatal("order unexpectedly owns candidate material")
				}
				if op.Candidate != nil {
					if owner.OperationID != "" {
						t.Fatal("candidate duplicated after handoff")
					}
					owner = op
				} else if op.OperationID != failed.OperationID || op.State != StateDeployFailed || op.CandidateReleasedBy != rec.LastRunID || op.ReconcileRequired {
					t.Fatal("invalid retired predecessor")
				}
			}
			if owner.OperationID != rec.LastRunID || owner.Candidate == nil || len(owner.Candidate.KeyPEM) == 0 || owner.Candidate.Info.SHA256Fingerprint != fp || !owner.ReconcileRequired {
				t.Fatal("candidate ownership, fingerprint or reconciliation responsibility lost")
			}
			if point == "prepared" {
				if len(rows) != 1 || rec.LastRunID != failed.OperationID || owner.State != StateDeployFailed {
					t.Fatal("undecided transfer became visible")
				}
			} else {
				if len(rows) != 2 || rec.LastRunID == failed.OperationID || owner.State != StateAccepted {
					t.Fatal("decided transfer not replayed")
				}
				// A committed admission belonged to the dead process until its fence expires.
				m.nowFn = func() time.Time { return owner.Deadline.Add(time.Second) }
				if e = m.Recover(ctx); e != nil {
					t.Fatal(e)
				}
			}
			next, e := m.Issue(ctx, "owner", IssueOptions{})
			if e != nil || next.State != StateAdopted || next.Generation != failed.Generation {
				t.Fatalf("could not adopt original generation after crash: %v", e)
			}
			bundle, e := m.GetBundle(ctx, "owner", true)
			if e != nil || bundle.Info.SHA256Fingerprint != fp || len(bundle.KeyPEM) == 0 {
				t.Fatal("wrong bundle made current after recovery", e)
			}
		})
	}
}
