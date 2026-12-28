package fastcert

import (
	"context"
	"errors"
	"strconv"
	"testing"
)

func TestOperationBrokerRegistration(t *testing.T) {
	b := NewOperationBroker()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := b.registerOperation("cert", "first", cancel); err != nil {
		t.Fatal(err)
	}
	if err := b.registerOperation("cert", "second", cancel); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate registration: %v", err)
	}
	b.unregisterOperation("cert", "second")
	if !b.hasActiveOperation("cert", "first") || b.Cancel("cert", "second") || !b.Cancel("cert", "first") || ctx.Err() == nil {
		t.Fatal("cancellation did not match the active run")
	}
	b.unregisterOperation("cert", "first")
	if err := b.registerOperation("cert", "second", cancel); err != nil {
		t.Fatal(err)
	}
	b.Close()
	b.unregisterOperation("cert", "second")
	if err := b.registerOperation("cert", "third", cancel); !errors.Is(err, ErrConflict) {
		t.Fatalf("registration on closed broker: %v", err)
	}
}

func TestOperationBrokerBoundedReplay(t *testing.T) {
	b := NewOperationBroker()
	if err := b.registerOperation("busy", "first", nil); err != nil {
		t.Fatal(err)
	}
	b.Publish(OperationEvent{CertID: "busy", OperationID: "first"})
	for i := range operationRingMaxOperations + 10 {
		b.Publish(OperationEvent{CertID: "cert", OperationID: strconv.Itoa(i)})
	}
	if len(b.rings) != operationRingMaxOperations {
		t.Fatalf("retained %d rings", len(b.rings))
	}
	for _, tc := range []struct {
		cert, run string
		want      int
	}{
		{"busy", "first", 1},
		{"cert", "0", 0},
		{"cert", strconv.Itoa(operationRingMaxOperations + 9), 1},
	} {
		ch, unsub := b.Subscribe(tc.cert, tc.run)
		if len(ch) != tc.want {
			t.Errorf("run %s replayed %d events, want %d", tc.run, len(ch), tc.want)
		}
		unsub()
	}
	b.unregisterOperation("busy", "first")
	b.Close()
	if len(b.rings) != 0 || len(b.ringOrder) != 0 {
		t.Fatal("closed broker retained replay data")
	}
}

func TestOperationBrokerSubscribeCert(t *testing.T) {
	b := NewOperationBroker()
	ch, unsub := b.SubscribeCert("cert-a")
	defer unsub()

	otherCh, unsubOther := b.SubscribeCert("cert-b")
	defer unsubOther()

	b.Publish(OperationEvent{Event: "accepted", CertID: "cert-a", OperationID: "run_1", Message: "ok"})
	b.Publish(OperationEvent{Event: "dns_progress", CertID: "cert-a", OperationID: "run_2", Message: "round 1"})
	b.Publish(OperationEvent{Event: "accepted", CertID: "cert-b", OperationID: "run_3", Message: "other"})

	ev1 := <-ch
	ev2 := <-ch
	if ev1.OperationID != "run_1" || ev2.OperationID != "run_2" {
		t.Fatalf("unexpected cert-a events: %+v, %+v", ev1, ev2)
	}
	evOther := <-otherCh
	if evOther.OperationID != "run_3" {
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

func (b *OperationBroker) hasActiveOperation(certID, operationID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	run, ok := b.active[certID]
	return ok && run.operationID == operationID
}
