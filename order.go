package fastcert

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/netip"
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

	if err := run.step(ctx, "account", ""); err != nil {
		return CertificateBundle{}, err
	}
	accountID, err := sess.EnsureAccount(ctx)
	if err != nil {
		return CertificateBundle{}, err
	}
	if accountID != "" && accountID != acctRec.AccountID {
		acctRec.AccountID = accountID
		if err := putJSON(ctx, m.store, CollAccounts, acctRec.Key, acctRec); err != nil {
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

	order, err := sess.NewOrder(ctx, OrderRequest{
		Domains: run.domains,
		IPs:     run.ipStrs,
		Profile: run.cert.Profile,
	})
	if err != nil {
		var problem *CAProblem
		if errors.As(err, &problem) && problem != nil && problem.Status >= 400 && problem.Status < 500 {
			// Definite 4xx rejection means the CA did not create an order.
			run.op.Order = OrderCheckpoint{}
			_ = run.checkpoint(ctx)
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
		if err := run.fulfillAuthorizations(ctx, sess, order, stack); err != nil {
			return CertificateBundle{}, err
		}

		// Poll order until ready or valid before finalizing.
		order, err = run.waitOrder(ctx, sess, order.Location, "ready", "valid")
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
		finOrder, err := sess.FinalizeOrder(ctx, order.FinalizeURL, csrDER)
		if err != nil {
			return CertificateBundle{}, err
		}
		if finOrder.CertificateURL != "" {
			run.op.Order.CertificateURL = finOrder.CertificateURL
		}
		order = finOrder
		if order.Status != "valid" && order.Location != "" {
			order, err = run.waitOrder(ctx, sess, order.Location, "valid")
			if err != nil {
				return CertificateBundle{}, err
			}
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
	leafSigner, err := ParsePrivateKey(run.op.Order.KeyPEM)
	if err != nil {
		return CertificateBundle{}, err
	}
	leafPEM, chainPEM := SplitPEMChain(fullchainPEM)
	if len(leafPEM) == 0 {
		return CertificateBundle{}, errors.New("fastcert: CA returned empty certificate chain")
	}
	info, err := InspectPEMBytes(fullchainPEM, m.now())
	if err != nil {
		return CertificateBundle{}, err
	}
	pair, err := tlsKeyPairCheck(fullchainPEM, run.op.Order.KeyPEM, leafSigner)
	if err != nil {
		return CertificateBundle{}, err
	}
	_ = pair
	if !candidateCoversTargets(info, run.domains, run.ips) {
		return CertificateBundle{}, &DiagnosticError{
			Detail: "issued certificate does not cover all requested SANs",
		}
	}
	return CertificateBundle{
		CertURL:      order.CertificateURL,
		LeafPEM:      leafPEM,
		ChainPEM:     chainPEM,
		FullchainPEM: fullchainPEM,
		KeyPEM:       run.op.Order.KeyPEM,
		Info:         info,
	}, nil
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
		prov, stateful, err := run.manager.resolveDNSProvider(ctx, run.cert.DNSProvider, run.cert.DNSCredentialID)
		if err != nil {
			return err
		}
		var presented []struct {
			rec    PendingDNSRecord
			target DNSTarget
		}
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			for i := range presented {
				if cerr := prov.CleanUp(cleanCtx, presented[i].target); cerr != nil {
					if stateful {
						run.op.DNSRecords[i].CleanupStatus = "cleanup_pending"
					}
				} else {
					run.op.DNSRecords[i].CleanupStatus = "cleaned"
				}
			}
			_ = run.checkpoint(cleanCtx)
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
			rec := PendingDNSRecord{
				Provider:      run.cert.DNSProvider,
				CredentialID:  run.cert.DNSCredentialID,
				Identifier:    pa.auth.Identifier,
				FQDN:          target.FQDN,
				EffectiveFQDN: target.EffectiveFQDN,
				Value:         target.Value,
				Zone:          target.Zone,
				StatefulOnly:  stateful,
				CleanupStatus: "pending",
			}
			// Persist pending DNS record BEFORE calling provider.Present for crash recovery.
			run.op.DNSRecords = append(run.op.DNSRecords, rec)
			if err := run.checkpoint(ctx); err != nil {
				return err
			}
			if err := prov.Present(ctx, target); err != nil {
				return err
			}
			presented = append(presented, struct {
				rec    PendingDNSRecord
				target DNSTarget
			}{rec: rec, target: target})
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
	deadline := time.Now().Add(2 * time.Minute)
	for {
		auth, err := sess.GetAuthorization(ctx, authURL)
		if err != nil {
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
		if time.Now().After(deadline) {
			return context.DeadlineExceeded
		}
		timer := time.NewTimer(run.manager.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (run *flight) waitOrder(ctx context.Context, sess Session, orderURL string, wantStatuses ...string) (Order, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		order, err := sess.GetOrder(ctx, orderURL)
		if err != nil {
			return Order{}, err
		}
		for _, want := range wantStatuses {
			if order.Status == want {
				return order, nil
			}
		}
		if order.Status == "invalid" {
			if order.Problem != nil {
				return Order{}, order.Problem
			}
			return Order{}, ErrInvalidOrder
		}
		if time.Now().After(deadline) {
			return Order{}, context.DeadlineExceeded
		}
		timer := time.NewTimer(run.manager.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Order{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func (m *Manager) loadOrCreateAccount(ctx context.Context, dirURL, email, eabKID string) (acmeAccountRecord, crypto.Signer, error) {
	id := accountStorageID(dirURL, email, eabKID)
	var rec acmeAccountRecord
	err := getJSON(ctx, m.store, CollAccounts, id, &rec)
	if err == nil && len(rec.KeyPEM) > 0 {
		signer, perr := ParsePrivateKey(rec.KeyPEM)
		if perr != nil {
			return acmeAccountRecord{}, nil, perr
		}
		return rec, signer, nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return acmeAccountRecord{}, nil, err
	}
	signer, keyPEM, err := GeneratePrivateKey(KeyTypeEC256)
	if err != nil {
		return acmeAccountRecord{}, nil, err
	}
	rec = acmeAccountRecord{
		Key:          id,
		DirectoryURL: dirURL,
		Email:        email,
		EABKID:       eabKID,
		KeyPEM:       keyPEM,
	}
	if err := putJSON(ctx, m.store, CollAccounts, id, rec); err != nil {
		return acmeAccountRecord{}, nil, err
	}
	return rec, signer, nil
}

func tlsKeyPairCheck(fullchainPEM, keyPEM []byte, signer crypto.Signer) (struct{}, error) {
	info, err := InspectPEMBytes(fullchainPEM, time.Now().UTC())
	if err != nil {
		return struct{}{}, err
	}
	if !info.Present {
		return struct{}{}, errors.New("fastcert: missing leaf certificate")
	}
	leaf, err := parseFirstCert(fullchainPEM)
	if err != nil {
		return struct{}{}, err
	}
	if err := VerifyLeafMatchesSigner(leaf, signer); err != nil {
		return struct{}{}, err
	}
	return struct{}{}, nil
}

func parseFirstCert(pemBytes []byte) ([]byte, error) {
	b, _ := SplitPEMChain(pemBytes)
	if len(b) == 0 {
		return nil, errors.New("fastcert: missing CERTIFICATE PEM block")
	}
	parsed, err := x509ParseFirstDER(b)
	if err != nil {
		return nil, err
	}
	return parsed, nil
}

func x509ParseFirstDER(certPEM []byte) ([]byte, error) {
	block, _ := pemDecode(certPEM)
	if block == nil {
		return nil, errors.New("fastcert: invalid certificate PEM")
	}
	return block.Bytes, nil
}

func parseIPList(raw []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", s, err)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}
