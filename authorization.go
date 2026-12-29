package fastcert

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type pendingAuth struct {
	auth Authorization
	ch   Challenge
}

func (run *flight) fulfillAuthorizations(ctx context.Context, sess Session, order Order, stack NetworkStack) error {
	pending, err := run.collectPendingAuthorizations(ctx, sess, order)
	if err != nil || len(pending) == 0 {
		return err
	}
	var cleanup func()
	switch run.op.ChallengeType {
	case ChallengeDNS01:
		cleanup, err = run.prepareDNS01Challenges(ctx, pending, stack)
	case ChallengeHTTP01:
		cleanup, err = run.prepareHTTP01Challenges(ctx, pending)
	case ChallengeTLSALPN01:
		cleanup, err = run.prepareTLSALPN01Challenges(ctx, pending)
	default:
		return ErrChallengeUnavailable
	}
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return err
	}
	return run.triggerAndWaitChallenges(ctx, sess, pending)
}

func (run *flight) collectPendingAuthorizations(ctx context.Context, sess Session, order Order) ([]pendingAuth, error) {
	var pending []pendingAuth
	for _, authURL := range order.Authorizations {
		auth, err := sess.GetAuthorization(ctx, authURL)
		if err != nil {
			return nil, err
		}
		if auth.Status == "valid" {
			continue
		}
		if auth.Status == "invalid" {
			return nil, ErrInvalidOrder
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
				return nil, &DiagnosticError{Detail: "CA authorization identifier is outside requested names", Err: ErrInvalidOrder}
			}
			auth.Identifier = normalized
		case "ip":
			ip, err := netip.ParseAddr(auth.Identifier)
			if err != nil || ip.Zone() != "" || !slices.Contains(run.ips, ip.Unmap()) {
				return nil, &DiagnosticError{Detail: "CA authorization identifier is outside requested IPs", Err: ErrInvalidOrder}
			}
			auth.Identifier = ip.Unmap().String()
		default:
			return nil, &DiagnosticError{Detail: "CA returned unsupported authorization identifier type", Err: ErrInvalidOrder}
		}
		var picked *Challenge
		for i := range auth.Challenges {
			if auth.Challenges[i].Type == run.op.ChallengeType {
				picked = &auth.Challenges[i]
				break
			}
		}
		if picked == nil {
			return nil, &DiagnosticError{
				Detail: "CA did not offer challenge " + run.op.ChallengeType + " for " + auth.Identifier,
				Err:    ErrChallengeUnavailable,
			}
		}
		pending = append(pending, pendingAuth{auth: auth, ch: *picked})
	}
	return pending, nil
}

func (run *flight) prepareDNS01Challenges(ctx context.Context, pending []pendingAuth, stack NetworkStack) (func(), error) {
	resolved, err := run.manager.resolveDNSProviderDetails(ctx, run.cert.DNSProvider, run.cert.DNSCredentialID)
	if err != nil {
		return nil, err
	}
	prov := resolved.provider
	var presented []struct {
		index  int
		target DNSTarget
	}
	cleanup := func() {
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
	}

	if err := run.step(ctx, "dns_present", ""); err != nil {
		return cleanup, err
	}
	for _, pa := range pending {
		if pa.auth.Type == "ip" {
			return cleanup, &DiagnosticError{
				Detail: "dns-01 does not support IP SAN " + pa.auth.Identifier,
				Err:    ErrChallengeUnavailable,
			}
		}
		if err := run.assertOwnership(ctx); err != nil {
			return cleanup, err
		}
		target := BuildDNSTarget(pa.auth.Identifier, pa.ch.KeyAuthorization, run.cert.DNSZone, run.cert.DNSCNAMETarget, 60)
		rec, target, err := prepareDNSRecord(ctx, resolved, run.cert.DNSCredentialID, target)
		if err != nil {
			return cleanup, err
		}
		// Checkpoint before any possible external mutation. Even a failed
		// Present may have succeeded remotely: retain it for exact cleanup.
		index := len(run.op.DNSRecords)
		run.op.DNSRecords = append(run.op.DNSRecords, rec)
		if err := run.checkpoint(ctx); err != nil {
			return cleanup, err
		}
		if err := run.assertOwnership(ctx); err != nil {
			return cleanup, err
		}
		presented = append(presented, struct {
			index  int
			target DNSTarget
		}{index, target})
		if err := prov.Present(ctx, target); err != nil {
			return cleanup, err
		}
	}

	if run.manager.dnsProp != nil {
		if err := run.step(ctx, "propagation", ""); err != nil {
			return cleanup, err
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
				run.manager.broker.Publish(OperationEvent{
					Event:       "dns_progress",
					CertID:      run.cert.ID,
					OperationID: run.op.OperationID,
					Stage:       "propagation",
					State:       run.op.State,
					Message:     summary,
					Checks:      checks,
					Timestamp:   run.manager.now(),
				})
			},
		}
		for _, item := range presented {
			if err := run.manager.dnsProp.Wait(ctx, item.target, propOpts); err != nil {
				return cleanup, err
			}
		}
	}
	return cleanup, nil
}

func (run *flight) prepareHTTP01Challenges(ctx context.Context, pending []pendingAuth) (func(), error) {
	type httpCleanupItem struct {
		id       string
		token    string
		hasToken bool
		hooked   bool
	}
	var items []httpCleanupItem
	cleanup := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for i := len(items) - 1; i >= 0; i-- {
			it := items[i]
			if it.hasToken {
				_ = run.manager.clearHTTP01Token(cleanCtx, run.op.OperationID, it.token)
			}
			if it.hooked && run.manager.challengeHook != nil {
				_ = run.manager.challengeHook.AfterChallenge(cleanCtx, ChallengeHTTP01, it.id)
			}
		}
	}
	for _, pa := range pending {
		idx := -1
		if run.manager.challengeHook != nil {
			if err := run.manager.challengeHook.BeforeChallenge(ctx, ChallengeHTTP01, pa.auth.Identifier); err != nil {
				return cleanup, err
			}
			items = append(items, httpCleanupItem{id: pa.auth.Identifier, token: pa.ch.Token, hooked: true})
			idx = len(items) - 1
		}
		if err := run.manager.setHTTP01Token(ctx, run.op.OperationID, pa.auth.Identifier, pa.ch.Token, pa.ch.KeyAuthorization); err != nil {
			return cleanup, err
		}
		if idx >= 0 {
			items[idx].hasToken = true
		} else {
			items = append(items, httpCleanupItem{id: pa.auth.Identifier, token: pa.ch.Token, hasToken: true})
		}
	}
	return cleanup, nil
}

func (run *flight) prepareTLSALPN01Challenges(ctx context.Context, pending []pendingAuth) (func(), error) {
	if !run.manager.tlsALPNEnabled {
		return nil, ErrChallengeUnavailable
	}
	type tlsCleanupItem struct {
		host     string
		entry    tlsChallengeEntry
		hasEntry bool
		hooked   bool
	}
	var items []tlsCleanupItem
	cleanup := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for i := len(items) - 1; i >= 0; i-- {
			it := items[i]
			if it.hasEntry {
				_ = run.manager.clearTLSALPNChallenge(cleanCtx, tlsChallengeID(it.entry.Host), &it.entry)
			}
			if it.hooked && run.manager.challengeHook != nil {
				_ = run.manager.challengeHook.AfterChallenge(cleanCtx, ChallengeTLSALPN01, it.host)
			}
		}
	}
	for _, pa := range pending {
		host := normalizeALPNIdentifier(pa.auth.Identifier)
		idx := -1
		if run.manager.challengeHook != nil {
			if err := run.manager.challengeHook.BeforeChallenge(ctx, ChallengeTLSALPN01, host); err != nil {
				return cleanup, err
			}
			items = append(items, tlsCleanupItem{host: host, hooked: true})
			idx = len(items) - 1
		}
		certPEM, keyPEM, err := generateTLSALPNCertificateAt(host, pa.ch.KeyAuthorization, run.manager.now())
		if err != nil {
			return cleanup, err
		}
		if err := ValidateTLSALPNCertificate(certPEM, keyPEM, host, pa.ch.KeyAuthorization); err != nil {
			return cleanup, err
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
			return cleanup, err
		}
		if idx >= 0 {
			items[idx].entry = entry
			items[idx].hasEntry = true
		} else {
			items = append(items, tlsCleanupItem{host: host, entry: entry, hasEntry: true})
		}
	}
	return cleanup, nil
}

func (run *flight) triggerAndWaitChallenges(ctx context.Context, sess Session, pending []pendingAuth) error {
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
