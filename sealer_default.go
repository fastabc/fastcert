package fastcert

import (
	"github.com/fastabc/fastkit/cryptox"
)

// SecretBoxSealer adapts fastkit/cryptox.SecretBox to the fastcert.Sealer SPI.
type SecretBoxSealer struct {
	box *cryptox.SecretBox
}

var _ Sealer = (*SecretBoxSealer)(nil)

// NewSecretBoxSealer constructs a Sealer backed by versioned AES-256-GCM envelopes.
func NewSecretBoxSealer(activeKeyID string, keys map[string][]byte, opts ...cryptox.SecretBoxOption) (*SecretBoxSealer, error) {
	box, err := cryptox.NewSecretBox(activeKeyID, keys, opts...)
	if err != nil {
		return nil, err
	}
	return &SecretBoxSealer{box: box}, nil
}

func (s *SecretBoxSealer) Seal(plaintext, aad []byte) (string, error) {
	return s.box.Seal(plaintext, aad)
}

func (s *SecretBoxSealer) Open(envelope string, aad []byte) ([]byte, error) {
	return s.box.Open(envelope, aad)
}

func (s *SecretBoxSealer) ActiveKeyID() string {
	return s.box.ActiveKeyID()
}

// Close zeroes in-memory key material owned by the underlying SecretBox.
func (s *SecretBoxSealer) Close() {
	if s != nil && s.box != nil {
		s.box.Close()
	}
}
