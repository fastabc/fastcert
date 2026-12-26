package fastcert

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
)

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
		if err := tx.Fence(ctx, "account:"+id); err != nil {
			return err
		}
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
		if err := tx.Fence(ctx, "account:"+previous.Key); err != nil {
			return err
		}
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
