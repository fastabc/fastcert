package fastcert

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fixtureCABody struct {
	io.Reader
	closes int
}

func (b *fixtureCABody) Close() error { b.closes++; return nil }

func TestCAResponseByteCap(t *testing.T) {
	const limit int64 = 3
	for _, tc := range []struct {
		name, body string
		length     int64
		overflow   bool
	}{
		{"short", "ab", 2, false}, {"known exact", "abc", 3, false}, {"unknown exact", "abc", -1, false},
		{"known oversized", "abcd", 4, true}, {"stream oversized", "abcd", -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &fixtureCABody{Reader: strings.NewReader(tc.body)}
			tr := &cappedRoundTripper{base: fixtureTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{Body: body, ContentLength: tc.length}, nil
			}), maxBytes: limit}
			resp, err := tr.RoundTrip(nil)
			if err == nil {
				data, readErr := io.ReadAll(resp.Body)
				err = readErr
				if !tc.overflow && string(data) != tc.body {
					t.Errorf("payload %q, want %q", data, tc.body)
				}
				if tc.overflow && int64(len(data)) > limit {
					t.Errorf("returned %d bytes", len(data))
				}
				if closeErr := resp.Body.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			}
			var capErr *http.MaxBytesError
			if tc.overflow && (!errors.As(err, &capErr) || capErr.Limit != limit) {
				t.Fatalf("missing size error: %v", err)
			}
			if !tc.overflow && err != nil {
				t.Fatal(err)
			}
			if body.closes != 1 {
				t.Fatalf("body closed %d times", body.closes)
			}
		})
	}
}

func TestCAResponseRepresentationLength(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
	}{{http.MethodHead, 200}, {http.MethodGet, http.StatusNotModified}} {
		c := &http.Client{Transport: &cappedRoundTripper{maxBytes: 3, base: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: http.NoBody, ContentLength: 42, Request: r}, nil
		})}}
		req, err := http.NewRequestWithContext(t.Context(), tc.method, "https://ca.example.test/nonce", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %d: metadata-only length rejected: %v", tc.method, tc.status, err)
		}
		if _, err = io.ReadAll(resp.Body); err != nil {
			t.Fatal(err)
		}
		if err = resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
