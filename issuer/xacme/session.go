package xacme

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
	xacme "golang.org/x/crypto/acme"
)

type session struct {
	client *xacme.Client
	dir    xacme.Directory
	in     fastcert.AccountInput

	mu           sync.Mutex
	certs        map[string][]byte
	orderByFinal map[string]string
}

var _ fastcert.Session = (*session)(nil)
var _ fastcert.OrderPreparer = (*session)(nil)

func (s *session) EnsureAccount(ctx context.Context) (string, error) {
	acct := &xacme.Account{}
	if email := strings.TrimSpace(s.in.Email); email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	if s.in.EABKID != "" || s.in.EABHMAC != "" {
		if s.in.EABKID == "" || s.in.EABHMAC == "" {
			return "", errors.New("xacme: incomplete EAB credentials")
		}
		keyBytes, err := decodeEABKey(s.in.EABHMAC)
		if err != nil {
			return "", fmt.Errorf("xacme: invalid EAB HMAC key: %w", err)
		}
		acct.ExternalAccountBinding = &xacme.ExternalAccountBinding{
			KID: s.in.EABKID,
			Key: keyBytes,
		}
	}
	reg, err := s.client.Register(ctx, acct, xacme.AcceptTOS)
	if err != nil {
		if errors.Is(err, xacme.ErrAccountAlreadyExists) {
			if s.client.KID != "" {
				return string(s.client.KID), nil
			}
			if reg != nil && reg.URI != "" {
				return reg.URI, nil
			}
			if existing, gerr := s.client.GetReg(ctx, ""); gerr == nil && existing != nil && existing.URI != "" {
				s.client.KID = xacme.KeyID(existing.URI)
				return existing.URI, nil
			}
			return s.in.AccountID, nil
		}
		return "", translateError(err)
	}
	if reg != nil && reg.URI != "" {
		s.client.KID = xacme.KeyID(reg.URI)
		return reg.URI, nil
	}
	return string(s.client.KID), nil
}

func (s *session) PrepareOrder(req fastcert.OrderRequest) error {
	_, _, err := resolveOrderProfile(req.Profile, len(req.IPs) > 0, s.dir)
	if err != nil {
		return &fastcert.DiagnosticError{Detail: err.Error(), Err: fastcert.ErrValidation}
	}
	return nil
}

func (s *session) NewOrder(ctx context.Context, req fastcert.OrderRequest) (fastcert.Order, error) {
	ids := make([]xacme.AuthzID, 0, len(req.Domains)+len(req.IPs))
	for _, d := range req.Domains {
		ids = append(ids, xacme.AuthzID{Type: "dns", Value: d})
	}
	for _, ip := range req.IPs {
		ids = append(ids, xacme.AuthzID{Type: "ip", Value: ip})
	}
	_, orderOpts, err := resolveOrderProfile(req.Profile, len(req.IPs) > 0, s.dir)
	if err != nil {
		return fastcert.Order{}, &fastcert.DiagnosticError{Detail: err.Error(), Err: fastcert.ErrValidation}
	}
	order, err := s.client.AuthorizeOrder(ctx, ids, orderOpts...)
	if err != nil {
		return fastcert.Order{}, translateError(err)
	}
	s.rememberOrder(order)
	return toOrder(order), nil
}

func (s *session) GetOrder(ctx context.Context, orderURL string) (fastcert.Order, error) {
	order, err := s.client.GetOrder(ctx, orderURL)
	if err != nil {
		return fastcert.Order{}, translateError(err)
	}
	s.rememberOrder(order)
	return toOrder(order), nil
}

func (s *session) rememberOrder(o *xacme.Order) {
	if o == nil || o.FinalizeURL == "" || o.URI == "" {
		return
	}
	s.mu.Lock()
	if s.orderByFinal == nil {
		s.orderByFinal = make(map[string]string)
	}
	s.orderByFinal[o.FinalizeURL] = o.URI
	s.mu.Unlock()
}

func (s *session) GetAuthorization(ctx context.Context, authURL string) (fastcert.Authorization, error) {
	auth, err := s.client.GetAuthorization(ctx, authURL)
	if err != nil {
		return fastcert.Authorization{}, translateError(err)
	}
	out := fastcert.Authorization{
		URL:        auth.URI,
		Identifier: auth.Identifier.Value,
		Type:       auth.Identifier.Type,
		Wildcard:   auth.Wildcard,
		Status:     auth.Status,
		Challenges: make([]fastcert.Challenge, 0, len(auth.Challenges)),
	}
	if out.URL == "" {
		out.URL = authURL
	}
	for _, ch := range auth.Challenges {
		if ch == nil {
			continue
		}
		keyAuth, _ := s.client.HTTP01ChallengeResponse(ch.Token)
		var prob *fastcert.CAProblem
		if ch.Error != nil {
			var ae *xacme.Error
			if errors.As(ch.Error, &ae) {
				prob = translateProblem(ae)
			} else {
				prob = &fastcert.CAProblem{Detail: fastcert.SanitizeDiagnosticDetail(ch.Error.Error())}
			}
		}
		out.Challenges = append(out.Challenges, fastcert.Challenge{
			Problem:          prob,
			Type:             ch.Type,
			URL:              ch.URI,
			Token:            ch.Token,
			KeyAuthorization: keyAuth,
			Status:           ch.Status,
		})
	}
	return out, nil
}

func (s *session) AcceptChallenge(ctx context.Context, challengeURL string) error {
	_, err := s.client.Accept(ctx, &xacme.Challenge{URI: challengeURL})
	return translateError(err)
}

func (s *session) FinalizeOrder(ctx context.Context, finalizeURL string, csrDER []byte) (fastcert.Order, error) {
	s.mu.Lock()
	orderURL := s.orderByFinal[finalizeURL]
	s.mu.Unlock()
	var (
		der     [][]byte
		certURL string
		err     error
	)
	if orderURL != "" {
		der, certURL, err = s.client.CreateCertFromOrder(ctx, &xacme.Order{
			URI:         orderURL,
			FinalizeURL: finalizeURL,
		}, csrDER, true)
	} else {
		der, certURL, err = s.client.CreateOrderCert(ctx, finalizeURL, csrDER, true)
	}
	if err != nil {
		// x/crypto's internal poll reports an invalid order as OrderError.
		// Only the exact known order's terminal rejection is conclusive.
		var terminal *xacme.OrderError
		if orderURL != "" && errors.As(err, &terminal) && terminal != nil &&
			terminal.OrderURL == orderURL && terminal.Status == xacme.StatusInvalid {
			return fastcert.Order{
				Location: orderURL, Status: xacme.StatusInvalid,
				Problem: translateProblem(terminal.Problem),
			}, nil
		}
		// CreateCertFromOrder returns the certificate URL even if retrieving
		// the already-issued chain failed. Keep that evidence with the error.
		if certURL != "" {
			return fastcert.Order{Location: orderURL, Status: xacme.StatusValid, CertificateURL: certURL}, translateError(err)
		}
		return fastcert.Order{}, translateError(err)
	}
	var chainPEM []byte
	for _, raw := range der {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	if certURL == "" {
		certURL = "inline://" + finalizeURL
	}
	s.mu.Lock()
	s.certs[certURL] = chainPEM
	s.mu.Unlock()
	return fastcert.Order{
		Status:         xacme.StatusValid,
		CertificateURL: certURL,
	}, nil
}

func (s *session) DownloadCertificate(ctx context.Context, certURL string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	cached := bytes.Clone(s.certs[certURL])
	s.mu.Unlock()
	if len(cached) > 0 {
		return cached, nil // FinalizeOrder already obtained this exact chain.
	}
	if certURL == "" || strings.HasPrefix(certURL, "inline://") {
		return nil, errors.New("xacme: certificate bundle unavailable")
	}
	der, err := s.client.FetchCert(ctx, certURL, true)
	if err != nil {
		return nil, translateError(err)
	}
	if len(der) == 0 {
		return nil, errors.New("xacme: certificate bundle unavailable")
	}
	var chainPEM []byte
	for _, raw := range der {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	return chainPEM, nil
}

func toOrder(o *xacme.Order) fastcert.Order {
	if o == nil {
		return fastcert.Order{}
	}
	return fastcert.Order{
		Problem:        translateProblem(o.Error),
		Location:       o.URI,
		Status:         o.Status,
		Authorizations: append([]string(nil), o.AuthzURLs...),
		FinalizeURL:    o.FinalizeURL,
		CertificateURL: o.CertURL,
	}
}

func translateError(err error) error {
	if err == nil {
		return nil
	}
	var ae *xacme.Error
	if errors.As(err, &ae) {
		return translateProblem(ae)
	}
	if errors.Is(err, xacme.ErrNoAccount) {
		return &fastcert.CAProblem{Kind: "accountDoesNotExist", Detail: "ACME account not found", Status: 400}
	}
	return err
}

func translateProblem(ae *xacme.Error) *fastcert.CAProblem {
	if ae == nil {
		return nil
	}
	return translateProblemAt(ae, time.Now())
}

func translateProblemAt(ae *xacme.Error, now time.Time) *fastcert.CAProblem {
	if ae == nil {
		return nil
	}
	var retryAfter time.Duration
	if values := ae.Header.Values(http.CanonicalHeaderKey("Retry-After")); len(values) == 1 {
		retryAfter, _ = httpx.ParseRetryAfter(values[0], now)
	}
	kind := strings.TrimPrefix(ae.ProblemType, "urn:ietf:params:acme:error:")
	kind = strings.TrimPrefix(kind, "urn:acme:error:")
	return &fastcert.CAProblem{
		Kind:       kind,
		Detail:     fastcert.SanitizeDiagnosticDetail(ae.Detail),
		Status:     ae.StatusCode,
		RetryAfter: retryAfter,
	}
}

func resolveOrderProfile(requested string, hasIP bool, dir xacme.Directory) (string, []xacme.OrderOption, error) {
	reqProf := strings.ToLower(strings.TrimSpace(requested))
	prof := reqProf
	if prof == "" || prof == fastcert.ProfileAuto {
		if hasIP {
			prof = fastcert.ProfileShortlived
		} else if _, ok := dir.Profiles[xacme.ProfileName(fastcert.ProfileTLSServer)]; ok {
			prof = fastcert.ProfileTLSServer
		}
	}
	if prof == "" || prof == fastcert.ProfileAuto {
		return "", nil, nil
	}
	if len(dir.Profiles) == 0 {
		if reqProf != "" && reqProf != fastcert.ProfileAuto {
			return "", nil, fmt.Errorf("ACME directory does not advertise profiles (cannot enforce %s)", reqProf)
		}
		return "", nil, nil
	}
	if _, ok := dir.Profiles[xacme.ProfileName(prof)]; !ok {
		if hasIP && prof == fastcert.ProfileShortlived {
			return "", nil, errors.New("ACME CA does not support shortlived profile required for IP certificates")
		}
		if reqProf != "" && reqProf != fastcert.ProfileAuto {
			return "", nil, fmt.Errorf("ACME CA does not support profile %q", reqProf)
		}
		return "", nil, nil
	}
	return prof, []xacme.OrderOption{xacme.WithOrderIssuanceProfile(xacme.ProfileName(prof))}, nil
}

func decodeEABKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}
