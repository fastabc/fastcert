package googleclouddns

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/jsonx"
	"github.com/libdns/libdns"
)

const maxServiceAccountJSON = 1 << 20

func validateServiceAccountJSON(credentials string) error {
	// Accept only service-account JSON. Other Google credential kinds can
	// refer to external credential sources; callers cannot supply a host path.
	var header struct {
		Type           string `json:"type"`
		TokenURI       string `json:"token_uri"`
		UniverseDomain string `json:"universe_domain"`
	}
	if jsonx.DecodeBytes([]byte(credentials), maxServiceAccountJSON, &header, jsonx.Options{RequireObject: true, RejectNull: true, DuplicateKeys: jsonx.StructFold}) != nil || header.Type != "service_account" {
		return fmt.Errorf("%w: service_account_json must contain service account JSON (at most 1 MiB)", fastcert.ErrValidation)
	}
	// This driver targets public Google Cloud DNS, not custom identity endpoints.
	switch header.TokenURI {
	case "", "https://oauth2.googleapis.com/token", "https://oauth2.mtls.googleapis.com/token", "https://accounts.google.com/o/oauth2/token":
	default:
		return fmt.Errorf("%w: unsupported Google service account token URI", fastcert.ErrValidation)
	}
	if header.UniverseDomain != "" && header.UniverseDomain != "googleapis.com" {
		return fmt.Errorf("%w: unsupported Google service account universe domain", fastcert.ErrValidation)
	}
	return nil
}

type recordDriver interface {
	libdns.RecordAppender
	libdns.RecordDeleter
}

// credentialFileDriver bridges libdns/googleclouddns v1.2's file-only
// ServiceAccountJSON option to FastCert's in-memory JSON credential contract.
// The file exists only for the synchronous operation and is never a user-
// supplied path. No credential file is touched during construction.
type credentialFileDriver struct {
	credentials string
	newProvider func(path string) recordDriver
	gate        chan struct{}
}

func newCredentialFileDriver(credentials string, newProvider func(path string) recordDriver) *credentialFileDriver {
	return &credentialFileDriver{credentials: credentials, newProvider: newProvider, gate: make(chan struct{}, 1)}
}

func (d *credentialFileDriver) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return d.withProvider(ctx, func(p recordDriver) ([]libdns.Record, error) { return p.AppendRecords(ctx, zone, records) })
}

func (d *credentialFileDriver) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return d.withProvider(ctx, func(p recordDriver) ([]libdns.Record, error) { return p.DeleteRecords(ctx, zone, records) })
}

func (d *credentialFileDriver) withProvider(ctx context.Context, op func(recordDriver) ([]libdns.Record, error)) (_ []libdns.Record, err error) {
	// The upstream instance normally serializes RRSet read-modify-write with
	// its own mutex. Preserve that guarantee across our per-operation instances,
	// but allow a queued caller to cancel before writing any credentials.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case d.gate <- struct{}{}:
		defer func() { <-d.gate }()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "fastcert-gcp-*") // owner-only (0700)
	if err != nil {
		return nil, errors.New("googleclouddns: cannot create temporary credential directory")
	}
	defer func() {
		if cleanupErr := os.RemoveAll(dir); cleanupErr != nil {
			err = errors.Join(err, errors.New("googleclouddns: cannot remove temporary credentials"))
		}
	}()
	path := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(path, []byte(d.credentials), 0600); err != nil {
		return nil, errors.New("googleclouddns: cannot write temporary credentials")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Do not claim cancellation while the synchronous driver might still be
	// reading credentials or modifying DNS. Always wait for the driver's return.
	return op(d.newProvider(path))
}
