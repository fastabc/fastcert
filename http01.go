package fastcert

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fastabc/fastkit/domainmatch"
)

// HTTP01Prefix is the standard RFC 8555 HTTP-01 validation path prefix.
const HTTP01Prefix = "/.well-known/acme-challenge/"

type httpChallengeEntry struct {
	Host    string    `json:"host"`
	KeyAuth string    `json:"key_auth"`
	Owner   string    `json:"owner"`
	Expires time.Time `json:"expires"`
}

func normalizeChallengeHost(host string) string {
	return domainmatch.NormalizeDomain(domainmatch.StripAuthority(host))
}

func validHTTP01Token(token string) bool {
	return len(token) >= 22 && isSafeID(token)
}

// HTTP01Handler serves active HTTP-01 tokens from the configured Store.
// Only exact GET requests without query strings or percent-encoding mismatches succeed.
func (m *Manager) HTTP01Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.URL.Path, HTTP01Prefix)
		if m.store == nil || !ok || r.Method != http.MethodGet ||
			r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" ||
			!validHTTP01Token(token) {
			http.NotFound(w, r)
			return
		}
		var ch httpChallengeEntry
		if err := getJSON(r.Context(), m.ledger(), CollHTTP01, token, &ch); err != nil {
			http.NotFound(w, r)
			return
		}
		if !m.now().Before(ch.Expires) ||
			normalizeChallengeHost(r.Host) != ch.Host ||
			!strings.HasPrefix(ch.KeyAuth, token+".") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(ch.KeyAuth))
	})
}

func (m *Manager) setHTTP01Token(ctx context.Context, owner, host, token, keyAuth string) error {
	if !validHTTP01Token(token) || owner == "" || host == "" || !strings.HasPrefix(keyAuth, token+".") {
		return ErrConflict
	}
	normHost := normalizeChallengeHost(host)
	return m.withTx(ctx, func(tx *storeTx) error {
		var prev httpChallengeEntry
		err := getJSON(ctx, tx, CollHTTP01, token, &prev)
		if err == nil && prev.Owner != owner && m.now().Before(prev.Expires) {
			return ErrConflict
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return putJSON(ctx, tx, CollHTTP01, token, httpChallengeEntry{
			Host:    normHost,
			KeyAuth: keyAuth,
			Owner:   owner,
			Expires: m.now().Add(5 * time.Minute),
		})
	})
}

func (m *Manager) clearHTTP01Token(ctx context.Context, owner, token string) error {
	return m.withTx(ctx, func(tx *storeTx) error {
		var prev httpChallengeEntry
		err := getJSON(ctx, tx, CollHTTP01, token, &prev)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if owner == "" {
			if m.now().Before(prev.Expires) {
				return nil
			}
		} else if prev.Owner != owner && m.now().Before(prev.Expires) {
			return ErrConflict
		}
		return tx.Delete(ctx, CollHTTP01, token)
	})
}

func (m *Manager) pruneHTTP01Tokens(ctx context.Context) error {
	rows, err := m.ledgerFor(ctx).List(ctx, CollHTTP01)
	if err != nil {
		return err
	}
	now := m.now()
	for _, row := range rows {
		var ch httpChallengeEntry
		if err := unmarshalJSON(row.Data, &ch); err != nil {
			if now.Sub(row.UpdatedAt) <= 5*time.Minute {
				continue
			}
		} else if now.Before(ch.Expires) {
			continue
		}
		if err := m.clearHTTP01Token(ctx, "", row.Key.Name); err != nil {
			return err
		}
	}
	return nil
}
