package fastcert

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/fastabc/fastkit/objstore/memory"
)

func TestAccountIdentityConcurrentCreateAndMerge(t *testing.T) {
	store := memory.New()
	a, _ := New(WithStore(store))
	b, _ := New(WithStore(store))
	const count = 32
	var wg sync.WaitGroup
	accounts := make([]acmeAccountRecord, count)
	errs := make([]error, count)
	for i := range accounts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m := a
			if i%2 != 0 {
				m = b
			}
			accounts[i], _, errs[i] = m.loadOrCreateAccount(t.Context(), "https://ca.example.test/dir", "user@example.test", "")
		}(i)
	}
	wg.Wait()
	for i := range accounts {
		if errs[i] != nil || !bytes.Equal(accounts[0].KeyPEM, accounts[i].KeyPEM) {
			t.Fatalf("account %d did not adopt the same key: %v", i, errs[i])
		}
	}
	if err := a.rememberAccountID(t.Context(), accounts[0], "https://ca.example.test/acct/1"); err != nil {
		t.Fatal(err)
	}
	if err := b.rememberAccountID(t.Context(), accounts[1], "https://ca.example.test/acct/1"); err != nil {
		t.Fatal(err)
	}
	if err := b.rememberAccountID(t.Context(), accounts[1], "https://ca.example.test/acct/2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale ID changed account: %v", err)
	}
	saved, _, err := a.loadOrCreateAccount(context.Background(), "https://ca.example.test/dir", "user@example.test", "")
	if err != nil || saved.AccountID != "https://ca.example.test/acct/1" {
		t.Fatal("account revision lost")
	}
}
