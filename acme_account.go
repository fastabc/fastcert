package fastcert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ACMEAccountSummary is a read-only, secret-free summary of a stored ACME
// account registration. Private key material is never exposed.
type ACMEAccountSummary struct {
	ID           string `json:"id"`
	CA           string `json:"ca"`
	DirectoryURL string `json:"directory_url"`
	Email        string `json:"email,omitempty"`
	EABKID       string `json:"eab_kid,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	Status       string `json:"status"` // registered | pending
	KeyType      string `json:"key_type,omitempty"`
	Thumbprint   string `json:"thumbprint,omitempty"`
}

// ListACMEAccounts returns sanitized summaries for all persisted ACME accounts.
func (m *Manager) ListACMEAccounts(ctx context.Context) ([]ACMEAccountSummary, error) {
	rows, err := m.ledgerFor(ctx).List(ctx, CollAccounts)
	if err != nil {
		return nil, err
	}
	out := make([]ACMEAccountSummary, 0, len(rows))
	for _, row := range rows {
		var rec acmeAccountRecord
		if err := unmarshalJSON(row.Data, &rec); err != nil {
			return nil, err
		}
		keyType, thumbprint := publicKeySummary(rec.KeyPEM)
		status := "pending"
		if strings.TrimSpace(rec.AccountID) != "" {
			status = "registered"
		}
		out = append(out, ACMEAccountSummary{
			ID:           rec.Key,
			CA:           inferCAFromDirectory(rec.DirectoryURL),
			DirectoryURL: rec.DirectoryURL,
			Email:        rec.Email,
			EABKID:       rec.EABKID,
			AccountID:    rec.AccountID,
			Status:       status,
			KeyType:      keyType,
			Thumbprint:   thumbprint,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func inferCAFromDirectory(dirURL string) string {
	switch strings.TrimSpace(dirURL) {
	case LetsEncryptProductionURL:
		return CALetsEncrypt
	case LetsEncryptStagingURL:
		return CALetsEncryptStaging
	default:
		return CACustom
	}
}

func publicKeySummary(keyPEM []byte) (keyType, thumbprint string) {
	if len(keyPEM) == 0 {
		return "", ""
	}
	signer, err := ParsePrivateKey(keyPEM)
	if err != nil {
		return "", ""
	}
	pub := signer.Public()
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != nil {
			switch k.Curve.Params().BitSize {
			case 256:
				keyType = KeyTypeEC256
			case 384:
				keyType = KeyTypeEC384
			default:
				keyType = fmt.Sprintf("ec%d", k.Curve.Params().BitSize)
			}
		}
	case *rsa.PublicKey:
		keyType = fmt.Sprintf("rsa%d", k.N.BitLen())
	}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		sum := sha256.Sum256(der)
		thumbprint = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return keyType, thumbprint
}

// OrderPreparer optionally validates an order against already-discovered CA
// capabilities, without submitting an order. It runs before the durable
// Ordering checkpoint; NewOrder errors remain conservatively handled.
type OrderPreparer interface {
	PrepareOrder(OrderRequest) error
}

func (m *Manager) loadOrCreateAccount(ctx context.Context, dirURL, email, eabKID string) (acmeAccountRecord, crypto.Signer, error) {
	id := accountStorageID(dirURL, email, eabKID)
	var rec acmeAccountRecord
	var signer crypto.Signer
	err := m.withTx(ctx, func(tx *storeTx) error {
		err := getJSON(ctx, tx, CollAccounts, id, &rec)
		if err == nil {
			if rec.Key != id || accountStorageID(rec.DirectoryURL, rec.Email, rec.EABKID) != id {
				return fmt.Errorf("%w: account identity mismatch", ErrConflict)
			}
			signer, err = ParsePrivateKey(rec.KeyPEM)
			return err
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		var keyPEM []byte
		signer, keyPEM, err = GeneratePrivateKey(KeyTypeEC256)
		if err != nil {
			return err
		}
		rec = acmeAccountRecord{Key: id, DirectoryURL: dirURL, Email: email, EABKID: eabKID, KeyPEM: keyPEM}
		return putJSON(ctx, tx, CollAccounts, id, rec)
	})
	if err != nil {
		return acmeAccountRecord{}, nil, err
	}
	return rec, signer, nil
}

// rememberAccountID merges CA registration into the same account identity.
// Registration occurs outside the transaction; never replace newer key or ID.
func (m *Manager) rememberAccountID(ctx context.Context, previous acmeAccountRecord, accountID string) error {
	return m.withTx(ctx, func(tx *storeTx) error {
		var current acmeAccountRecord
		if err := getJSON(ctx, tx, CollAccounts, previous.Key, &current); err != nil {
			return err
		}
		if current.Key != previous.Key || current.DirectoryURL != previous.DirectoryURL ||
			current.Email != previous.Email || current.EABKID != previous.EABKID ||
			!bytes.Equal(current.KeyPEM, previous.KeyPEM) {
			return fmt.Errorf("%w: account identity changed", ErrConflict)
		}
		if current.AccountID == accountID {
			return nil
		}
		if current.AccountID != previous.AccountID || current.AccountID != "" {
			return fmt.Errorf("%w: ACME account registration changed", ErrConflict)
		}
		current.AccountID = accountID
		return putJSON(ctx, tx, CollAccounts, current.Key, current)
	})
}
