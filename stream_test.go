package fastcert

import "testing"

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
