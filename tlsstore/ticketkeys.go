package tlsstore

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// TicketKeySize is the fixed TLS session ticket key length expected by
// crypto/tls.Config.SetSessionTicketKeys.
const TicketKeySize = 32

// TicketKey is a fixed-size 32-byte TLS session ticket encryption key.
type TicketKey [TicketKeySize]byte

// TicketKeySource loads and atomically reloads TLS session ticket keys so
// clients can resume sessions across rotations without rebuilding *tls.Config.
type TicketKeySource interface {
	Load() []TicketKey
	Reload() error
	Path() string
}

type loaderTicketKeySource struct {
	path   string
	loader func() ([]byte, error)
	mu     sync.Mutex
	cur    atomic.Value // []TicketKey
}

// NewFileTicketKeySource constructs a TicketKeySource backed by a local file.
func NewFileTicketKeySource(path string) (TicketKeySource, error) {
	return newTicketKeySource(path, func() ([]byte, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("tlsstore/ticketkeys: read %s: %w", path, err)
		}
		return raw, nil
	})
}

// NewBytesTicketKeySource constructs a TicketKeySource backed by an arbitrary byte loader.
func NewBytesTicketKeySource(loader func() ([]byte, error)) (TicketKeySource, error) {
	return newTicketKeySource("", loader)
}

func newTicketKeySource(path string, loader func() ([]byte, error)) (TicketKeySource, error) {
	if loader == nil {
		return nil, errors.New("tlsstore/ticketkeys: nil loader")
	}
	s := &loaderTicketKeySource{path: path, loader: loader}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *loaderTicketKeySource) Path() string { return s.path }

func (s *loaderTicketKeySource) Load() []TicketKey {
	v, _ := s.cur.Load().([]TicketKey)
	return v
}

func (s *loaderTicketKeySource) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.loader()
	if err != nil {
		return err
	}
	keys, err := ParseTicketKeys(raw)
	if err != nil {
		return fmt.Errorf("tlsstore/ticketkeys: parse %s: %w", s.sourceName(), err)
	}
	if len(keys) == 0 {
		return fmt.Errorf("tlsstore/ticketkeys: %s contains no keys", s.sourceName())
	}
	s.cur.Store(keys)
	return nil
}

func (s *loaderTicketKeySource) sourceName() string {
	if s.path != "" {
		return s.path
	}
	return "ticket key material"
}

// ParseTicketKeys parses raw 32-byte key material or multi-line hex / base64
// session ticket keys (ignoring blank lines and '#' comments).
func ParseTicketKeys(raw []byte) ([]TicketKey, error) {
	if len(raw) == TicketKeySize {
		var k TicketKey
		copy(k[:], raw)
		return []TicketKey{k}, nil
	}
	var out []TicketKey
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := decodeOneTicketKey(line)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, errors.New("tlsstore: no valid session ticket keys")
	}
	return out, nil
}

func decodeOneTicketKey(s string) (TicketKey, error) {
	var k TicketKey
	if b, err := hex.DecodeString(s); err == nil && len(b) == TicketKeySize {
		copy(k[:], b)
		return k, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == TicketKeySize {
		copy(k[:], b)
		return k, nil
	}
	return k, fmt.Errorf("tlsstore: session ticket key must be 32 raw bytes, 64 hex chars, or 32-byte base64")
}

// TicketKeysAsBytes converts []TicketKey into the [][32]byte slice accepted by
// crypto/tls.Config.SetSessionTicketKeys.
func TicketKeysAsBytes(keys []TicketKey) [][32]byte {
	if len(keys) == 0 {
		return nil
	}
	out := make([][32]byte, len(keys))
	for i := range keys {
		out[i] = [32]byte(keys[i])
	}
	return out
}
