package cli

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

func TestTLSALPNCloseCancelsPendingHandshake(t *testing.T) {
	ln, err := startTLSALPN01Server("127.0.0.1:0", func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("no test certificate")
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", ln.addr, time.Second)
	if err != nil {
		_ = ln.close()
		t.Fatal(err)
	}
	defer conn.Close()
	// Leave an ordinary client connection pending before its handshake.
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- ln.close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("challenge listener did not drain pending handshakes on close")
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := conn.Read(b[:]); err == nil {
		t.Fatal("connection remained open after shutdown")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("pending client was not closed")
	}
}
