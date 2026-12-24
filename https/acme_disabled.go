//go:build !fastcert_acme

package https

import (
	"context"
	"errors"
)

var errACMEUnavailable = errors.New("https: tls.mode=acme requires a fastcert_acme build")

func validateACME(Config, Origins) error { return errACMEUnavailable }
func doctorACME(Config, Origins) error   { return errACMEUnavailable }
func openACME(context.Context, Config, Origins) (CertificateSource, error) {
	return nil, errACMEUnavailable
}
