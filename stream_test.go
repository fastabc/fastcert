package fastcert

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

func TestRunBrokerRegistration(t *testing.T) {
	b := NewRunBroker()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := b.registerRun("cert", "first", cancel); err != nil {
		t.Fatal(err)
	}
	if err := b.registerRun("cert", "second", cancel); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate registration: %v", err)
	}
	b.unregisterRun("cert", "second")
	if !b.hasActiveRun("cert", "first") || b.Cancel("cert", "second") || !b.Cancel("cert", "first") || ctx.Err() == nil {
		t.Fatal("cancellation did not match the active run")
	}
	b.unregisterRun("cert", "first")
	if err := b.registerRun("cert", "second", cancel); err != nil {
		t.Fatal(err)
	}
	b.Close()
	b.unregisterRun("cert", "second")
	if err := b.registerRun("cert", "third", cancel); !errors.Is(err, ErrConflict) {
		t.Fatalf("registration on closed broker: %v", err)
	}
}

func TestRunBrokerBoundedReplay(t *testing.T) {
	b := NewRunBroker()
	if err := b.registerRun("busy", "first", nil); err != nil {
		t.Fatal(err)
	}
	b.Publish(RunEvent{CertID: "busy", RunID: "first"})
	for i := range runRingMaxRuns + 10 {
		b.Publish(RunEvent{CertID: "cert", RunID: strconv.Itoa(i)})
	}
	if len(b.rings) != runRingMaxRuns {
		t.Fatalf("retained %d rings", len(b.rings))
	}
	for _, tc := range []struct {
		cert, run string
		want      int
	}{
		{"busy", "first", 1},
		{"cert", "0", 0},
		{"cert", strconv.Itoa(runRingMaxRuns + 9), 1},
	} {
		ch, unsub := b.Subscribe(tc.cert, tc.run)
		if len(ch) != tc.want {
			t.Errorf("run %s replayed %d events, want %d", tc.run, len(ch), tc.want)
		}
		unsub()
	}
	b.unregisterRun("busy", "first")
	b.Close()
	if len(b.rings) != 0 || len(b.ringOrder) != 0 {
		t.Fatal("closed broker retained replay data")
	}
}

func TestRunBrokerSubscribeCert(t *testing.T) {
	b := NewRunBroker()
	ch, unsub := b.SubscribeCert("cert-a")
	defer unsub()

	otherCh, unsubOther := b.SubscribeCert("cert-b")
	defer unsubOther()

	b.Publish(RunEvent{Event: "accepted", CertID: "cert-a", RunID: "run_1", Message: "ok"})
	b.Publish(RunEvent{Event: "dns_progress", CertID: "cert-a", RunID: "run_2", Message: "round 1"})
	b.Publish(RunEvent{Event: "accepted", CertID: "cert-b", RunID: "run_3", Message: "other"})

	ev1 := <-ch
	ev2 := <-ch
	if ev1.RunID != "run_1" || ev2.RunID != "run_2" {
		t.Fatalf("unexpected cert-a events: %+v, %+v", ev1, ev2)
	}
	evOther := <-otherCh
	if evOther.RunID != "run_3" {
		t.Fatalf("unexpected cert-b event: %+v", evOther)
	}

	b.Close()
	if _, ok := <-ch; ok {
		t.Fatal("expected cert subscription channel closed after Broker.Close")
	}
	closedCh, unsubClosed := b.SubscribeCert("cert-a")
	defer unsubClosed()
	if _, ok := <-closedCh; ok {
		t.Fatal("expected SubscribeCert on closed broker to return closed channel")
	}
}

func (b *RunBroker) hasActiveRun(certID, runID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	run, ok := b.active[certID]
	return ok && run.runID == runID
}
