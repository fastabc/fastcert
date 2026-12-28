package fastcert

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

func (run *flight) issueACME(ctx context.Context) (CertificateBundle, error) {
	m := run.manager
	if m.issuer == nil {
		return CertificateBundle{}, &DiagnosticError{
			Detail: "no ACME issuer configured",
			Err:    ErrValidation,
		}
	}
	dirURL, err := m.resolveDirectoryURL(run.cert)
	if err != nil {
		return CertificateBundle{}, err
	}
	email := strings.TrimSpace(run.cert.Email)
	if email == "" {
		email = strings.TrimSpace(run.settings.DefaultEmail)
	}
	eab := run.cert.EAB
	if eab.KID == "" && eab.HMACKey == "" {
		eab = run.settings.DefaultEAB
	}
	if (eab.KID == "") != (eab.HMACKey == "") {
		return CertificateBundle{}, &DiagnosticError{
			Detail: "incomplete EAB credentials",
			Err:    ErrValidation,
		}
	}

	acctRec, acctKey, err := m.loadOrCreateAccount(ctx, dirURL, email, eab.KID)
	if err != nil {
		return CertificateBundle{}, err
	}
	stack := m.effectiveStack(run.settings)
	httpClient := buildCAHTTPClient(m.ssrfPolicy, stack, m.trustedRoots, m.allowLoopback, m.allowPlainHTTP)
	defer httpClient.CloseIdleConnections() // This transport belongs to this issuance, including failed Open.

	sess, err := m.issuer.Open(ctx, AccountInput{
		DirectoryURL: dirURL,
		Email:        email,
		AccountID:    acctRec.AccountID,
		Key:          acctKey,
		EABKID:       eab.KID,
		EABHMAC:      eab.HMACKey,
	}, httpClient)
	if err != nil {
		return CertificateBundle{}, err
	}

	request := OrderRequest{Domains: run.domains, IPs: run.cert.IPs, Profile: run.cert.Profile}
	if preparer, ok := sess.(OrderPreparer); ok {
		if err := preparer.PrepareOrder(request); err != nil {
			return CertificateBundle{}, err
		}
	}

	if err := run.step(ctx, "account", ""); err != nil {
		return CertificateBundle{}, err
	}
	if err := run.assertOwnership(ctx); err != nil {
		return CertificateBundle{}, err
	}
	accountID, err := sess.EnsureAccount(ctx)
	if err != nil {
		return CertificateBundle{}, err
	}
	if accountID != "" && accountID != acctRec.AccountID {
		if err := m.rememberAccountID(ctx, acctRec, accountID); err != nil {
			return CertificateBundle{}, err
		}
	}

	// Persist Order.Ordering=true BEFORE calling NewOrder so crashes leave an
	// explicit unconfirmed marker instead of blindly re-ordering.
	run.op.Order = OrderCheckpoint{
		Ordering: true,
		Profile:  run.cert.Profile,
	}
	if err := run.step(ctx, "new_order", ""); err != nil {
		return CertificateBundle{}, err
	}

	if err := run.assertOwnership(ctx); err != nil {
		return CertificateBundle{}, err
	}
	order, err := sess.NewOrder(ctx, request)
	if err != nil {
		var problem *CAProblem
		if errors.As(err, &problem) && problem != nil && problem.Status >= 400 && problem.Status < 500 {
			// Definite 4xx rejection means the CA did not create an order.
			run.op.Order = OrderCheckpoint{}
			if persistErr := run.checkpoint(ctx); persistErr != nil {
				return CertificateBundle{}, errors.Join(err, persistErr)
			}
			return CertificateBundle{}, err
		}
		// Ambiguous network/timeout/5xx error after checkpointing Ordering=true.
		return CertificateBundle{}, run.markOrderUnconfirmed(ctx, errors.Join(ErrOrderUnconfirmed, err))
	}
	// NewOrder may have succeeded remotely even when the response does not
	// contain an order locator. Do not erase the write-ahead marker or use
	// an incomplete response to mutate challenges or finalize an order.
	if strings.TrimSpace(order.Location) == "" {
		return CertificateBundle{}, run.markOrderUnconfirmed(ctx, &DiagnosticError{
			Detail: "ACME order locator missing from creation response; reconcile before retrying",
			Err:    ErrOrderUnconfirmed,
		})
	}
	run.op.Order.Ordering = false
	run.op.Order.Location = order.Location
	run.op.Order.FinalizeURL = order.FinalizeURL
	if isPersistentCertURL(order.CertificateURL) {
		run.op.Order.CertificateURL = order.CertificateURL
	}
	run.op.Order.Authorizations = append([]string(nil), order.Authorizations...)
	if err := run.checkpoint(ctx); err != nil {
		return CertificateBundle{}, err
	}

	if order.Status != "valid" {
		if order.Status == "invalid" {
			return CertificateBundle{}, invalidOrderError(order)
		}
		observed := time.Now()
		if err := run.fulfillAuthorizations(ctx, sess, order, stack); err != nil {
			return CertificateBundle{}, err
		}

		// Poll order until ready or valid before finalizing.
		pollCtx, stop := context.WithTimeoutCause(ctx, acmePollBudget, errOrderPollBudget)
		order, err = run.waitOrder(pollCtx, sess, order, run.op.Order.Location, observed, "ready", "valid")
		stop()
		if err != nil {
			if errors.Is(err, ErrOrderUnconfirmed) {
				return CertificateBundle{}, run.markOrderUnconfirmed(ctx, err)
			}
			return CertificateBundle{}, err
		}
	}
	if order.Status == "valid" && len(run.op.Order.KeyPEM) == 0 {
		return CertificateBundle{}, &DiagnosticError{
			Detail: "CA returned an already-valid order whose private key is unknown; reset and retry",
			Err:    ErrInvalidOrder,
		}
	}
	if order.Status != "valid" {
		if err := run.step(ctx, "finalize", ""); err != nil {
			return CertificateBundle{}, err
		}
		// Poll responses may omit a locator already returned by NewOrder.
		// Record the actual finalize endpoint along with the private draft.
		if strings.TrimSpace(order.FinalizeURL) != "" {
			run.op.Order.FinalizeURL = order.FinalizeURL
		}
		if strings.TrimSpace(run.op.Order.FinalizeURL) == "" {
			return CertificateBundle{}, &DiagnosticError{Detail: "ACME ready order has no finalize locator", Err: ErrInvalidOrder}
		}
		leafSigner, leafKeyPEM, err := GeneratePrivateKey(run.cert.KeyType)
		if err != nil {
			return CertificateBundle{}, err
		}
		csrDER, err := CreateCSR(leafSigner, run.domains, run.ips)
		if err != nil {
			return CertificateBundle{}, err
		}
		run.op.Order.KeyPEM = leafKeyPEM
		run.op.Order.CSRDER = csrDER
		// Persist the uncertainty boundary with the private draft before any
		// finalize request can have reached the CA. Recovery must not infer
		// rejection merely from a timeout, cancellation or missing response.
		run.op.Order.Finalizing = true
		if err := run.checkpoint(ctx); err != nil {
			return CertificateBundle{}, err
		}
		if err := run.assertOwnership(ctx); err != nil {
			return CertificateBundle{}, err
		}
		// acmex may poll internally during FinalizeOrder; its network calls and
		// any subsequent explicit polling share one deadline.
		pollCtx, stop := context.WithTimeoutCause(ctx, acmePollBudget, errOrderPollBudget)
		defer stop()
		finOrder, err := sess.FinalizeOrder(pollCtx, run.op.Order.FinalizeURL, csrDER)
		if identityErr := checkOrderLocator(finOrder, run.op.Order.Location); identityErr != nil {
			return CertificateBundle{}, run.markOrderUnconfirmed(ctx, identityErr)
		}
		// Some adapters download as part of finalize and return the certificate
		// locator along with a retrieval error. Preserve persistent locators
		// for reconciliation, but never persist ephemeral inline:// placeholders.
		if isPersistentCertURL(finOrder.CertificateURL) {
			run.op.Order.CertificateURL = finOrder.CertificateURL
		}
		if err = pollResult(pollCtx, err); err != nil {
			return CertificateBundle{}, err
		}
		// RFC 8555 does not require the finalize response to repeat the
		// order Location. Always poll the known order, never the finalize URL.
		order, err = run.waitOrder(pollCtx, sess, finOrder, run.op.Order.Location, time.Now(), "valid")
		if err != nil {
			if order.Status == "invalid" {
				// A received terminal rejection, unlike a failed poll, proves
				// the CA will not issue this certificate.
				run.op.Order.Finalizing = false
			}
			return CertificateBundle{}, err
		}
		if order.CertificateURL == "" {
			order.CertificateURL = run.op.Order.CertificateURL
		}
		if order.CertificateURL == "" {
			return CertificateBundle{}, ErrInvalidOrder
		}
	}

	if isPersistentCertURL(order.CertificateURL) {
		run.op.Order.CertificateURL = order.CertificateURL
	}
	if err := run.step(ctx, "download", ""); err != nil {
		return CertificateBundle{}, err
	}
	fullchainPEM, err := sess.DownloadCertificate(ctx, order.CertificateURL)
	if err != nil {
		return CertificateBundle{}, err
	}
	bundle, err := parseIssuedBundle(fullchainPEM, run.op.Order.KeyPEM, m.now())
	if err != nil {
		return CertificateBundle{}, err
	}
	if !candidateCoversTargets(bundle.Info, run.domains, run.ips) {
		return CertificateBundle{}, &DiagnosticError{
			Detail: "issued certificate does not cover all requested SANs",
		}
	}
	if isPersistentCertURL(order.CertificateURL) {
		bundle.CertURL = order.CertificateURL
	}
	return bundle, nil
}

func isPersistentCertURL(raw string) bool {
	return raw != "" && !strings.HasPrefix(raw, "inline://")
}

const acmePollBudget = 2 * time.Minute

// An order exists but its final outcome was not observed. This classification
// preserves its locator and blocks a new order until the operator reconciles it.
var errOrderPollBudget = &DiagnosticError{
	Detail: "ACME order polling budget exhausted; reconcile the existing order before retrying",
	Err:    context.DeadlineExceeded,
}

func pollResult(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

func waitPoll(ctx context.Context, delay time.Duration, exhausted error) error {
	if err := pollResult(ctx, nil); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && delay >= time.Until(deadline) {
		return exhausted // never shorten a CA's minimum wait
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return pollResult(ctx, nil)
}

func invalidOrderError(order Order) error {
	if order.Problem != nil {
		return order.Problem
	}
	return ErrInvalidOrder
}

// A response may omit Location; it must not identify a different order.
// A foreign terminal status is not evidence about the original operation.
func checkOrderLocator(order Order, known string) error {
	if order.Location != "" && order.Location != known {
		return &DiagnosticError{
			Detail: "ACME response refers to a different order; reconcile the original order before retrying",
			Err:    ErrOrderUnconfirmed,
		}
	}
	return nil
}

// observed is when the response arrived: time spent validating authorizations
// already counts towards the first poll. Terminal responses need no extra GET.
func (run *flight) waitOrder(ctx context.Context, sess Session, order Order, url string, observed time.Time, want ...string) (Order, error) {
	for {
		if err := pollResult(ctx, nil); err != nil {
			return Order{}, err
		}
		if err := checkOrderLocator(order, url); err != nil {
			return Order{}, err
		}
		if slices.Contains(want, order.Status) {
			return order, nil
		}
		if order.Status == "invalid" {
			return order, invalidOrderError(order)
		}
		if url == "" {
			return Order{}, ErrInvalidOrder
		}
		interval := max(run.manager.pollInterval, order.RetryAfter)
		if err := waitPoll(ctx, interval-time.Since(observed), errOrderPollBudget); err != nil {
			return Order{}, err
		}
		var err error
		order, err = sess.GetOrder(ctx, url)
		if err = pollResult(ctx, err); err != nil {
			return Order{}, err
		}
		observed = time.Now()
	}
}
