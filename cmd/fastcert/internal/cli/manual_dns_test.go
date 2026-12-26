package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestManualDNSRequiresOneConfirmationPerPrompt(t *testing.T) {
	ctx := t.Context()
	r := strings.NewReader("\n\n")
	for i := 0; i < 2; i++ {
		if err := waitForEnter(ctx, r); err != nil {
			t.Fatalf("confirmation %d: %v", i+1, err)
		}
	}
	if err := waitForEnter(ctx, r); !errors.Is(err, io.EOF) {
		t.Fatalf("exhausted input was not rejected: %v", err)
	}
	if err := waitForEnter(ctx, strings.NewReader("not confirmed")); !errors.Is(err, io.EOF) {
		t.Fatalf("unterminated input was not rejected: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	fresh := strings.NewReader("\n")
	if err := waitForEnter(cancelled, fresh); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}
	if err := waitForEnter(ctx, fresh); err != nil {
		t.Fatalf("cancelled prompt consumed the next confirmation: %v", err)
	}
}
