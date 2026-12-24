package xacme

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
	xacme "golang.org/x/crypto/acme"
)

func TestOrderPrepareAndRetryAfter(t *testing.T) {
	s := &session{}
	if err := s.PrepareOrder(fastcert.OrderRequest{Profile: "unsupported"}); !errors.Is(err, fastcert.ErrValidation) {
		t.Fatalf("unexpected profile check: %v", err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"45", 45 * time.Second}, {now.Add(time.Minute).Format(http.TimeFormat), time.Minute}, {"-1", 0}, {"", 0}, {"9999999999999999999999999999", 0}, {now.Add(-time.Hour).Format(http.TimeFormat), 0},
	} {
		got := translateProblemAt(&xacme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited", Header: http.Header{"Retry-After": {tc.value}}}, now)
		if got.RetryAfter != tc.want || got.Kind != "rateLimited" {
			t.Fatalf("retry after %q: %+v", tc.value, got)
		}
	}
}
