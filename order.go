package fastcert

import (
	"context"
	"errors"
	"net/netip"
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

	request := OrderRequest{Domains: run.domains, IPs: run.ipStrs, Profile: run.cert.Profile}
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

	if cfg, ok := m.issuer.(DNSClientConfigurer); ok {
		cfg.ConfigureDNSClient(stack, run.settings.RecursiveNameservers)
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
		_ = run.markOrderUnconfirmed(ctx, ErrOrderUnconfirmed)
		return CertificateBundle{}, ErrOrderUnconfirmed
	}
	run.op.Order.Ordering = false
	run.op.Order.Location = order.Location
	run.op.Order.FinalizeURL = order.FinalizeURL
	run.op.Order.CertificateURL = order.CertificateURL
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
		leafSigner, leafKeyPEM, err := GeneratePrivateKey(run.cert.KeyType)
		if err != nil {
			return CertificateBundle{}, err
		}
		csrDER, err := CreateCSR(leafSigner, run.domains, run.ips)
		if err != nil {
			return CertificateBundle{}, err
		}
		run.op.Order.KeyPEM = leafKeyPEM
		run.op.Order.CSRDERR = csrDER
		if err := run.checkpoint(ctx); err != nil {
			return CertificateBundle{}, err
		}
		if err := run.assertOwnership(ctx); err != nil {
			return CertificateBundle{}, err
		}
		// xacme may poll internally during FinalizeOrder; its network calls and
		// any subsequent explicit polling share one deadline.
		pollCtx, stop := context.WithTimeoutCause(ctx, acmePollBudget, errOrderPollBudget)
		defer stop()
		finOrder, err := sess.FinalizeOrder(pollCtx, order.FinalizeURL, csrDER)
		if err = pollResult(pollCtx, err); err != nil {
			return CertificateBundle{}, err
		}
		if finOrder.CertificateURL != "" {
			run.op.Order.CertificateURL = finOrder.CertificateURL
		}
		// RFC 8555 does not require the finalize response to repeat the
		// order Location. Always poll the known order, never the finalize URL.
		order, err = run.waitOrder(pollCtx, sess, finOrder, run.op.Order.Location, time.Now(), "valid")
		if err != nil {
			return CertificateBundle{}, err
		}
		if order.CertificateURL == "" {
			order.CertificateURL = run.op.Order.CertificateURL
		}
		if order.CertificateURL == "" {
			return CertificateBundle{}, ErrInvalidOrder
		}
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
	bundle.CertURL = order.CertificateURL
	return bundle, nil
}

func (run *flight) fulfillAuthorizations(ctx context.Context, sess Session, order Order, stack NetworkStack) error {
	type pendingAuth struct {
		auth Authorization
		ch   Challenge
	}
	var pending []pendingAuth
	for _, authURL := range order.Authorizations {
		auth, err := sess.GetAuthorization(ctx, authURL)
		if err != nil {
			return err
		}
		if auth.Status == "valid" {
			continue
		}
		if auth.Status == "invalid" {
			return ErrInvalidOrder
		}
		// The CA must not expand the host-authorized order identifiers. A
		// wildcard authorization uses the base DNS identifier plus its flag.
		switch auth.Type {
		case "dns":
			identifier := auth.Identifier
			if auth.Wildcard && !strings.HasPrefix(identifier, "*.") {
				identifier = "*." + identifier
			}
			normalized, err := normalizeCertDNSName(identifier)
			if err != nil || !slices.Contains(run.domains, normalized) {
				return &DiagnosticError{Detail: "CA authorization identifier is outside requested names", Err: ErrInvalidOrder}
			}
			auth.Identifier = normalized
		case "ip":
			ip, err := netip.ParseAddr(auth.Identifier)
			if err != nil || ip.Zone() != "" || !slices.Contains(run.ips, ip.Unmap()) {
				return &DiagnosticError{Detail: "CA authorization identifier is outside requested IPs", Err: ErrInvalidOrder}
			}
			auth.Identifier = ip.Unmap().String()
		default:
			return &DiagnosticError{Detail: "CA returned unsupported authorization identifier type", Err: ErrInvalidOrder}
		}
		var picked *Challenge
		for i := range auth.Challenges {
			if auth.Challenges[i].Type == run.op.ChallengeType {
				picked = &auth.Challenges[i]
				break
			}
		}
		if picked == nil {
			return &DiagnosticError{
				Detail: "CA did not offer challenge " + run.op.ChallengeType + " for " + auth.Identifier,
				Err:    ErrChallengeUnavailable,
			}
		}
		pending = append(pending, pendingAuth{auth: auth, ch: *picked})
	}
	if len(pending) == 0 {
		return nil
	}

	switch run.op.ChallengeType {
	case ChallengeDNS01:
		resolved, err := run.manager.resolveDNSProviderDetails(ctx, run.cert.DNSProvider, run.cert.DNSCredentialID)
		if err != nil {
			return err
		}
		prov := resolved.provider
		var presented []struct {
			index  int
			target DNSTarget
		}
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			for _, item := range presented {
				if err := run.assertOwnership(cleanCtx); err != nil {
					break
				}
				r := &run.op.DNSRecords[item.index]
				r.CleanupAttempts++
				if cerr := prov.CleanUp(cleanCtx, item.target); cerr != nil {
					dnsCleanupFailed(r, run.manager.now())
				} else {
					dnsCleanupSucceeded(r)
				}
				if err := run.checkpoint(cleanCtx); err != nil {
					break
				}
			}
		}()

		if err := run.step(ctx, "dns_present", ""); err != nil {
			return err
		}
		for _, pa := range pending {
			if pa.auth.Type == "ip" {
				return &DiagnosticError{
					Detail: "dns-01 does not support IP SAN " + pa.auth.Identifier,
					Err:    ErrChallengeUnavailable,
				}
			}
			target := BuildDNSTarget(pa.auth.Identifier, pa.ch.KeyAuthorization, run.cert.DNSZone, run.cert.DNSCNAMETarget, 60)
			rec, target, err := prepareDNSRecord(resolved, run.cert.DNSCredentialID, target)
			if err != nil {
				return err
			}
			// Checkpoint before any possible external mutation. Even a failed
			// Present may have succeeded remotely: retain it for exact cleanup.
			index := len(run.op.DNSRecords)
			run.op.DNSRecords = append(run.op.DNSRecords, rec)
			if err := run.checkpoint(ctx); err != nil {
				return err
			}
			if err := run.assertOwnership(ctx); err != nil {
				return err
			}
			presented = append(presented, struct {
				index  int
				target DNSTarget
			}{index, target})
			if err := prov.Present(ctx, target); err != nil {
				return err
			}
		}

		if run.manager.dnsProp != nil {
			if err := run.step(ctx, "propagation", ""); err != nil {
				return err
			}
			timeout := time.Duration(run.settings.PropagationTimeoutSeconds) * time.Second
			interval := time.Duration(run.settings.PollingIntervalSeconds) * time.Second
			delay := time.Duration(run.settings.PropagationDelaySeconds) * time.Second
			if tp, ok := prov.(DNSPropagationProvider); ok {
				pt, pi := tp.PropagationWindow()
				if pt > 0 {
					timeout = pt
				}
				if pi > 0 {
					interval = pi
				}
			}
			propOpts := DNSPropagationOptions{
				NetworkStack:         stack,
				PropagationMode:      run.settings.PropagationMode,
				RecursiveNameservers: run.settings.RecursiveNameservers,
				Timeout:              timeout,
				PollingInterval:      interval,
				PropagationDelay:     delay,
				Progress: func(round int, summary string, checks []DNSCheck) {
					run.manager.broker.Publish(RunEvent{
						Event:     "dns_progress",
						CertID:    run.cert.ID,
						RunID:     run.op.OperationID,
						Stage:     "propagation",
						State:     run.op.State,
						Message:   summary,
						Checks:    checks,
						Timestamp: run.manager.now(),
					})
				},
			}
			for _, item := range presented {
				if err := run.manager.dnsProp.Wait(ctx, item.target, propOpts); err != nil {
					return err
				}
			}
		}

	case ChallengeHTTP01:
		var tokens []struct {
			id    string
			token string
		}
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			for _, t := range tokens {
				_ = run.manager.clearHTTP01Token(cleanCtx, run.op.OperationID, t.token)
				if run.manager.challengeHook != nil {
					_ = run.manager.challengeHook.AfterChallenge(cleanCtx, ChallengeHTTP01, t.id)
				}
			}
		}()
		for _, pa := range pending {
			if run.manager.challengeHook != nil {
				if err := run.manager.challengeHook.BeforeChallenge(ctx, ChallengeHTTP01, pa.auth.Identifier); err != nil {
					return err
				}
			}
			if err := run.manager.setHTTP01Token(ctx, run.op.OperationID, pa.auth.Identifier, pa.ch.Token, pa.ch.KeyAuthorization); err != nil {
				return err
			}
			tokens = append(tokens, struct {
				id    string
				token string
			}{id: pa.auth.Identifier, token: pa.ch.Token})
		}

	case ChallengeTLSALPN01:
		if !run.manager.tlsALPNEnabled {
			return ErrChallengeUnavailable
		}
		var entries []tlsChallengeEntry
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			for i := range entries {
				_ = run.manager.clearTLSALPNChallenge(cleanCtx, tlsChallengeID(entries[i].Host), &entries[i])
				if run.manager.challengeHook != nil {
					_ = run.manager.challengeHook.AfterChallenge(cleanCtx, ChallengeTLSALPN01, entries[i].Host)
				}
			}
		}()
		for _, pa := range pending {
			host := normalizeALPNIdentifier(pa.auth.Identifier)
			if run.manager.challengeHook != nil {
				if err := run.manager.challengeHook.BeforeChallenge(ctx, ChallengeTLSALPN01, host); err != nil {
					return err
				}
			}
			certPEM, keyPEM, err := GenerateTLSALPNCertificate(host, pa.ch.KeyAuthorization)
			if err != nil {
				return err
			}
			if err := ValidateTLSALPNCertificate(certPEM, keyPEM, host, pa.ch.KeyAuthorization); err != nil {
				return err
			}
			entry := tlsChallengeEntry{
				Host:      host,
				Operation: run.op.OperationID,
				Owner:     run.op.Owner,
				Dispatch:  run.op.Dispatch,
				Cert:      certPEM,
				Key:       keyPEM,
				Expires:   run.manager.now().Add(5 * time.Minute),
			}
			if err := run.manager.setTLSALPNChallenge(ctx, entry); err != nil {
				return err
			}
			entries = append(entries, entry)
		}

	default:
		return ErrChallengeUnavailable
	}

	if err := run.step(ctx, "validation", ""); err != nil {
		return err
	}
	for _, pa := range pending {
		if err := run.assertOwnership(ctx); err != nil {
			return err
		}
		if err := sess.AcceptChallenge(ctx, pa.ch.URL); err != nil {
			return err
		}
	}
	for _, pa := range pending {
		if err := run.waitAuthorization(ctx, sess, pa.auth.URL); err != nil {
			return err
		}
	}
	return nil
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

func (run *flight) waitAuthorization(ctx context.Context, sess Session, authURL string) error {
	ctx, cancel := context.WithTimeout(ctx, acmePollBudget)
	defer cancel()
	for {
		auth, err := sess.GetAuthorization(ctx, authURL)
		if err = pollResult(ctx, err); err != nil {
			return err
		}
		switch auth.Status {
		case "valid":
			return nil
		case "invalid", "deactivated", "revoked", "expired":
			for _, ch := range auth.Challenges {
				if ch.Problem != nil {
					return ch.Problem
				}
			}
			return ErrInvalidOrder
		}
		if err := waitPoll(ctx, run.manager.pollInterval, context.DeadlineExceeded); err != nil {
			return err
		}
	}
}

func invalidOrderError(order Order) error {
	if order.Problem != nil {
		return order.Problem
	}
	return ErrInvalidOrder
}

// observed is when the response arrived: time spent validating authorizations
// already counts towards the first poll. Terminal responses need no extra GET.
func (run *flight) waitOrder(ctx context.Context, sess Session, order Order, url string, observed time.Time, want ...string) (Order, error) {
	for {
		if err := pollResult(ctx, nil); err != nil {
			return Order{}, err
		}
		if slices.Contains(want, order.Status) {
			return order, nil
		}
		if order.Status == "invalid" {
			return Order{}, invalidOrderError(order)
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
