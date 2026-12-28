package googleclouddns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

type fakeCredentialDriver struct {
	append func(context.Context, string, []libdns.Record) ([]libdns.Record, error)
	delete func(context.Context, string, []libdns.Record) ([]libdns.Record, error)
}

func (f fakeCredentialDriver) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return f.append(ctx, zone, records)
}
func (f fakeCredentialDriver) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return f.delete(ctx, zone, records)
}

func TestCredentialFileLifetime(t *testing.T) {
	const jsonCredentials = `{"type":"service_account","client_email":"demo@example.invalid"}`
	driverErr := errors.New("fake driver failed")
	tests := []struct {
		name                               string
		append, cancelBefore, cancelDuring bool
		wantErr                            error
	}{
		{name: "append success", append: true},
		{name: "delete success"},
		{name: "delete failure", wantErr: driverErr},
		{name: "cancel during append", append: true, cancelDuring: true, wantErr: context.Canceled},
		{name: "cancel before append", append: true, cancelBefore: true, wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancelBefore {
				cancel()
			}
			var path string
			var calls int
			records := []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "fake-value"}}
			op := func(gotCtx context.Context, gotZone string, gotRecords []libdns.Record) ([]libdns.Record, error) {
				calls++
				if gotCtx != ctx || gotZone != "example.invalid." || len(gotRecords) != 1 || gotRecords[0] != records[0] {
					t.Fatal("driver operation changed")
				}
				// The provider sees exactly the JSON passed from the caller, in a
				// private file that exists throughout the synchronous operation.
				contents, err := os.ReadFile(path)
				if err != nil || string(contents) != jsonCredentials {
					t.Fatalf("temporary credential file mismatch, error=%v", err)
				}
				if runtime.GOOS != "windows" {
					for entry, mode := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
						info, err := os.Stat(entry)
						if err != nil {
							t.Fatal(err)
						}
						if info.Mode().Perm() != mode {
							t.Fatalf("permission = %o, want %o", info.Mode().Perm(), mode)
						}
					}
				}
				if tt.cancelDuring {
					cancel()
					return nil, gotCtx.Err()
				}
				if tt.wantErr != nil {
					return nil, tt.wantErr
				}
				return gotRecords, nil
			}
			d := newCredentialFileDriver(jsonCredentials, func(file string) recordDriver {
				path = file
				return fakeCredentialDriver{append: op, delete: op}
			})
			var got []libdns.Record
			var err error
			if tt.append {
				got, err = d.AppendRecords(ctx, "example.invalid.", records)
			} else {
				got, err = d.DeleteRecords(ctx, "example.invalid.", records)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("operation error %v, want %v", err, tt.wantErr)
			}
			if tt.cancelBefore {
				if path != "" || calls != 0 {
					t.Fatal("already cancelled operation must not create credentials or call driver")
				}
				return
			}
			if calls != 1 || path == "" {
				t.Fatal("expected exactly one operation")
			}
			if err == nil && (len(got) != 1 || got[0] != records[0]) {
				t.Fatal("unexpected driver result")
			}
			if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary credential directory remains after return: %v", err)
			}
		})
	}
}

func TestCredentialFileSerializesOperations(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	var created atomic.Int32
	d := newCredentialFileDriver(`{"type":"service_account"}`, func(_ string) recordDriver {
		n := created.Add(1)
		return fakeCredentialDriver{append: func(ctx context.Context, _ string, records []libdns.Record) ([]libdns.Record, error) {
			if n == 1 {
				close(entered)
				<-release
			}
			return records, nil
		}}
	})
	// Hold a first operation so the second must queue, and can cancel without
	// materializing any extra credentials or invoking the SDK.
	first := make(chan error, 1)
	go func() { _, err := d.AppendRecords(context.Background(), "example.invalid.", nil); first <- err }()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("first operation failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("first operation did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := d.AppendRecords(ctx, "example.invalid.", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued operation error = %v", err)
	}
	if created.Load() != 1 {
		t.Fatal("queued operation unexpectedly created another provider")
	}
	close(release)
	released = true
	select {
	case err := <-first:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first operation did not complete after release")
	}
	finalCtx, finalCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finalCancel()
	if _, err := d.AppendRecords(finalCtx, "example.invalid.", nil); err != nil {
		t.Fatal(err)
	}
	if created.Load() != 2 {
		t.Fatal("gate was not released after completed operation")
	}
}
