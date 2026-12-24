package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastcert/tlsstore"
	"github.com/fastabc/fastkit/cryptox"
)

type acmeAccountRecord struct {
	Key          string `json:"key"`
	DirectoryURL string `json:"directory_url"`
	Email        string `json:"email,omitempty"`
	EABKID       string `json:"eab_kid,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	KeyPEM       []byte `json:"key_pem"`
}

func (m *Manager) resolveDirectoryURL(rec CertificateRecord) (string, error) {
	switch rec.CA {
	case "", CALetsEncrypt:
		return LetsEncryptProductionURL, nil
	case CALetsEncryptStaging:
		return LetsEncryptStagingURL, nil
	case CACustom:
		u := strings.TrimSpace(rec.CustomDirectoryURL)
		if u == "" {
			return "", fmt.Errorf("%w: custom directory URL is empty", ErrValidation)
		}
		return u, nil
	default:
		return "", fmt.Errorf("%w: unsupported CA %q", ErrValidation, rec.CA)
	}
}

func accountStorageID(dirURL, email, eabKID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(dirURL) + "|" + strings.ToLower(strings.TrimSpace(email)) + "|" + strings.TrimSpace(eabKID)))
	return hex.EncodeToString(sum[:16])
}

type flight struct {
	manager  *Manager
	cert     CertificateRecord
	domains  []string
	ips      []netip.Addr
	ipStrs   []string
	settings Settings
	op       Operation

	// A terminal state is authoritative only after the store has committed it.
	terminalRecorded bool
	failureIntent    *Operation
}

// Issue executes one crash-safe issuance, renewal, or candidate deploy retry.
// The returned operation omits private keys, including on deployment failure.
func (m *Manager) Issue(ctx context.Context, certID string, opts IssueOptions) (Operation, error) {
	run := &flight{manager: m}
	runCtx, done, err := run.beginIssue(ctx, certID, opts)
	if err != nil {
		return sanitizeOperationForRead(run.op), err
	}
	defer done()
	err = run.execute(runCtx)
	return sanitizeOperationForRead(run.op), err
}

// IssueAsync persists acceptance before returning the ID of the new background run.
func (m *Manager) IssueAsync(ctx context.Context, certID string, opts IssueOptions) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	run := &flight{manager: m}
	runCtx, done, err := run.beginIssue(context.WithoutCancel(ctx), certID, opts)
	if err != nil {
		return "", err
	}
	id := run.op.OperationID
	go func() {
		defer done()
		_ = run.execute(runCtx)
	}()
	return id, nil
}

func (run *flight) beginIssue(ctx context.Context, certID string, opts IssueOptions) (context.Context, func(), error) {
	m := run.manager
	if m.now().Year() < 2024 {
		return nil, nil, ErrSystemClockInvalid
	}
	runID, err := cryptox.RandomID("run_")
	if err != nil {
		return nil, nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, operationTTL)
	if err := m.broker.registerRun(certID, runID, cancel); err != nil {
		cancel()
		return nil, nil, err
	}
	done := func() {
		cancel()
		m.broker.unregisterRun(certID, runID)
	}

	err = m.store.WithTx(runCtx, func(tx Tx) error {
		var err error
		run.settings, err = readSettings(runCtx, tx)
		if err != nil {
			return err
		}
		return run.accept(runCtx, tx, certID, runID, opts)
	})
	if err != nil {
		// A durable store can report an uncertain commit after deciding it.
		// Only a fenced reread of the exact accepted operation permits launch.
		if run.op.OperationID != runID || run.assertOwnership(runCtx) != nil {
			done()
			if run.op.OperationID == runID {
				run.op = Operation{}
			}
			return nil, nil, err
		}
	}
	run.publish("accepted", "Issuance accepted")
	return runCtx, done, nil
}

func (run *flight) accept(ctx context.Context, tx Tx, certID, runID string, opts IssueOptions) error {
	// Read the previous run under the same fence that installs its successor.
	if err := tx.Fence(ctx, "cert:"+certID); err != nil {
		return err
	}
	var rec CertificateRecord
	if err := getJSON(ctx, tx, CollCerts, certID, &rec); err != nil {
		return err
	}
	rec = versionedRecord(rec)
	normalized, domains, ips, err := normalizeCertificateSpec(rec, run.settings.DefaultCA)
	if err != nil {
		return err
	}
	if err := run.manager.checkDirectoryPolicy(normalized); err != nil {
		return err
	}
	if normalized.CA != CASelfSigned && normalized.ChallengeType == ChallengeTLSALPN01 && !run.manager.tlsALPNEnabled {
		return ErrChallengeUnavailable
	}
	if !validEAB(normalized.EAB) {
		return fmt.Errorf("%w: incomplete EAB credentials", ErrValidation)
	}
	now := run.manager.now()
	var prev Operation
	if rec.LastRunID != "" {
		err := getJSON(ctx, tx, CollOperations, rec.LastRunID, &prev)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return fmt.Errorf("%w: latest operation unavailable; reconcile ledger", ErrConflict)
			}
			return err
		}
		if prev.CertID != rec.ID {
			return ErrConflict
		}
		if isActiveOperationState(prev.State) && now.Before(prev.Deadline) {
			return ErrConflict
		}
		if prev.hasUnresolvedOrder() || rec.Status == StateUnknown {
			run.op = prev
			return ErrOrderUnconfirmed // explicit ResetRun, not Force, acknowledges unknown outcome
		}
		if now.Before(prev.RetryAt) {
			return fmt.Errorf("%w: CA retry backoff is active", ErrConflict)
		}
	}
	if opts.Automatic {
		decision, err := run.manager.renewalDecision(rec, prev, RenewalOptions{Automatic: true, Force: opts.Force, Lead: opts.RenewBefore}, now)
		if err != nil {
			return err
		}
		if !decision.Due {
			return ErrRenewalNotDue
		}
	}
	if rec.CurrentGeneration == ^uint64(0) || prev.Dispatch == ^uint64(0) {
		return fmt.Errorf("%w: operation generation exhausted", ErrConflict)
	}

	trigger := opts.Trigger
	if trigger == "" {
		trigger = "manual"
	}
	purpose := opts.Purpose
	if purpose == "" {
		if rec.CurrentGeneration > 0 {
			purpose = "renew"
		} else {
			purpose = "issue"
		}
	}
	challenge := normalized.ChallengeType
	if challenge == "" {
		challenge = ChallengeHTTP01
	}

	run.cert, run.domains, run.ips = normalized, domains, ips
	for _, ip := range ips {
		run.ipStrs = append(run.ipStrs, ip.String())
	}
	op := Operation{
		OperationID:   runID,
		CertID:        rec.ID,
		Owner:         runID,
		Dispatch:      prev.Dispatch + 1,
		Deadline:      now.Add(operationTTL),
		Trigger:       trigger,
		Purpose:       purpose,
		CA:            normalized.CA,
		ChallengeType: challenge,
		State:         StateAccepted,
		Stage:         "accepted",
		StartedAt:     now,
		UpdatedAt:     now,
		Generation:    rec.CurrentGeneration + 1,
	}
	op.CandidateSpec = run.specID()
	run.op = op // candidate validation uses the proposed generation
	if isActiveOperationState(prev.State) {
		prev = interruptOperation(prev, now)
		if err := putJSON(ctx, tx, CollOperations, prev.OperationID, prev); err != nil {
			return err
		}
	}
	if prev.Candidate != nil {
		if prev.ReconcileRequired && run.manager.deployHook == nil {
			return ErrCandidateNeedsReview // no destination can confirm the external deployment
		}
		if prev.State != StateDeployFailed || prev.CandidateSpec == "" || prev.CandidateSpec != op.CandidateSpec ||
			prev.Candidate.Generation != op.Generation {
			return ErrCandidateNeedsReview
		}
		candidate := *prev.Candidate
		if err := run.validateCandidate(&candidate, now); err != nil {
			return ErrCandidateNeedsReview
		}
		op.Candidate = &candidate
		op.ReconcileRequired = prev.ReconcileRequired
		// Transfer, not duplicate, recovery material. The original failed
		// outcome is unchanged; the new operation owns the surviving candidate.
		prev.releaseMaterial(runID)
		prev.ReconcileRequired = false
		if err := putJSON(ctx, tx, CollOperations, prev.OperationID, prev); err != nil {
			return err
		}
	}
	if err := putJSON(ctx, tx, CollOperations, runID, op); err != nil {
		return err
	}
	rec.LastRunID = runID
	rec.UpdatedAt = now
	if err := putJSON(ctx, tx, CollCerts, certID, rec); err != nil {
		return err
	}
	run.op = op
	return nil
}

func (run *flight) execute(ctx context.Context) (err error) {
	defer func() {
		if err == nil || run.terminalRecorded {
			return
		}
		// Every admitted flight owns its cleanup, including checkpoint errors
		// and cancellation between a valid deploy receipt and adoption.
		// Do not wait for the remote-run recovery deadline to release it.
		if run.failureIntent == nil {
			state, code := StateIssueFailed, "interrupted"
			switch {
			case run.op.Order.Ordering && run.op.Order.Location == "":
				state, code = StateUnknown, "order_unconfirmed"
			case run.op.Candidate != nil:
				state = StateDeployFailed
			}
			err = run.finishFailure(ctx, state, code, err)
		} else {
			// An earlier attempt could have failed to commit. Reconcile the
			// exact intended outcome against the fenced ledger, without
			// repeating any external order or deployment operation.
			err = errors.Join(err, run.recordFailure(ctx, *run.failureIntent))
		}
		// A store may have committed adoption but returned an uncertain
		// result. Only a reread of the durable record permits success.
		if run.terminalRecorded && run.op.State == StateAdopted {
			err = nil
		}
	}()
	m := run.manager
	if m.domainProof != nil {
		if err := run.step(ctx, "domain_proof", ""); err != nil {
			return err
		}
		if err := run.assertOwnership(ctx); err != nil {
			return err
		}
		if err := m.checkDomainProof(ctx, run.domains, run.ipStrs); err != nil {
			return run.failIssue(ctx, "domain_proof_denied", err)
		}
	}

	var bundle CertificateBundle
	if run.op.Candidate != nil {
		bundle = *run.op.Candidate
		if err := run.validateCandidate(&bundle, m.now()); err != nil {
			return run.failDeploy(ctx, "candidate_needs_review", ErrCandidateNeedsReview)
		}
		run.op.State = StateCandidate
		if err := run.step(ctx, "candidate", ""); err != nil {
			return err
		}
		run.publish("candidate", "Reusing previous candidate bundle for deploy retry")
	} else {
		run.op.State = StateIssuing
		if err := run.step(ctx, "issuing", ""); err != nil {
			return err
		}
		var err error
		if run.cert.CA == CASelfSigned {
			bundle, err = generateSelfSignedAt(run.domains, run.ips, run.cert.KeyType, 365, "", m.now())
			if err != nil {
				return run.failIssue(ctx, "selfsigned_failed", err)
			}
		} else {
			bundle, err = run.issueACME(ctx)
			if err != nil {
				if errors.Is(err, ErrOrderUnconfirmed) {
					return err
				}
				if errors.Is(err, errOrderPollBudget) {
					return run.finishFailure(ctx, StateUnknown, "order_poll_timeout", err)
				}
				return run.failIssue(ctx, run.failureCode(err), err)
			}
		}
		bundle.Generation = run.op.Generation
		if err := run.validateCandidate(&bundle, m.now()); err != nil {
			return run.failIssue(ctx, "candidate_invalid", err)
		}
		// The fenced checkpoint persists the validated candidate and relinquishes
		// the order draft together. Never zero shared key bytes in place.
		run.op.Candidate = &bundle
		run.op.Order.releaseMaterial()
		run.op.State = StateCandidate
		if err := run.step(ctx, "candidate", ""); err != nil {
			return err
		}
		run.publish("candidate", "Candidate certificate validated")
	}

	if m.deployHook != nil {
		run.op.State = StateDeploying
		run.op.ReconcileRequired = true
		if err := run.step(ctx, "deploying", ""); err != nil {
			return err
		}
		if err := run.assertOwnership(ctx); err != nil {
			return err
		}
		receipt, err := m.deployHook(ctx, DeployRequest{
			CertID:      run.cert.ID,
			OperationID: run.op.OperationID,
			Generation:  bundle.Generation,
			Bundle:      bundle,
			Deploy:      run.cert.Deploy,
		})
		if err != nil {
			return run.failDeploy(ctx, "deploy_hook_failed", err)
		}
		if receipt.OperationID != run.op.OperationID ||
			receipt.Generation != bundle.Generation ||
			!strings.EqualFold(receipt.SHA256Fingerprint, bundle.Info.SHA256Fingerprint) {
			return run.failDeploy(ctx, "deploy_receipt_mismatch", &DiagnosticError{
				Detail: "deploy hook receipt did not match candidate operation, generation, and fingerprint",
			})
		}
	}

	now := m.now()
	adopted := run.op
	adopted.State = StateAdopted
	adopted.Stage = "adopted"
	adopted.ErrorCode = ""
	adopted.ErrorDetail = ""
	adopted.FinishedAt = now
	adopted.UpdatedAt = now
	adopted.Candidate = nil
	adopted.ReconcileRequired = false
	adopted.Order.releaseMaterial()

	if err := m.store.WithTx(ctx, func(tx Tx) error {
		latest, saved, err := run.loadOwned(ctx, tx)
		if err != nil {
			return err
		}
		if !allowedFlightTransition(saved.State, StateAdopted) {
			return ErrConflict
		}
		if err := run.validateCandidate(&bundle, m.now()); err != nil {
			return ErrCandidateNeedsReview
		}
		latest.CurrentGeneration = bundle.Generation
		latest.AdoptedSpec = certificateIdentity(run.cert)
		latest.CurrentInfo = bundle.Info
		latest.Status = StateAdopted
		latest.LastError = ""
		latest.UpdatedAt = now
		if err := putJSON(ctx, tx, CollBundles, run.cert.ID, bundle); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, CollCerts, run.cert.ID, latest); err != nil {
			return err
		}
		return putJSON(ctx, tx, CollOperations, adopted.OperationID, adopted)
	}); err != nil {
		return err
	}

	run.op = adopted
	run.terminalRecorded = true
	m.refreshAfterCommit(ctx)
	run.publish("adopted", "Certificate adopted")
	_ = m.emitAudit(ctx, AuditEvent{
		Action:  "certificate.adopt",
		CertID:  run.cert.ID,
		Outcome: "ok",
		Metadata: map[string]string{
			"run_id":      run.op.OperationID,
			"fingerprint": bundle.Info.SHA256Fingerprint,
		},
	})
	return nil
}

func (run *flight) step(ctx context.Context, stage, san string) error {
	run.op.Stage = stage
	run.op.SAN = san
	return run.checkpoint(ctx)
}

// loadOwned holds the certificate fence and re-reads authoritative state.
// Every external effect and state write passes this predicate; a stale executor
// cannot overwrite a terminal operation, another generation or an edited spec.
func (run *flight) loadOwned(ctx context.Context, tx Tx) (CertificateRecord, Operation, error) {
	var rec CertificateRecord
	var saved Operation
	if err := tx.Fence(ctx, "cert:"+run.cert.ID); err != nil {
		return rec, saved, err
	}
	if err := getJSON(ctx, tx, CollCerts, run.cert.ID, &rec); err != nil {
		return rec, saved, err
	}
	if err := getJSON(ctx, tx, CollOperations, run.op.OperationID, &saved); err != nil {
		return rec, saved, err
	}
	rec = versionedRecord(rec)
	normalized, _, _, normErr := normalizeCertificateSpec(rec, run.settings.DefaultCA)
	if normErr != nil {
		return rec, saved, ErrConflict
	}
	if rec.LastRunID != run.op.OperationID || saved.OperationID != run.op.OperationID ||
		saved.CertID != rec.ID || saved.Dispatch != run.op.Dispatch || saved.Owner != run.op.Owner ||
		saved.Generation != run.op.Generation || rec.CurrentGeneration == ^uint64(0) ||
		saved.Generation != rec.CurrentGeneration+1 || !isActiveOperationState(saved.State) ||
		!run.manager.now().Before(saved.Deadline) || saved.CandidateSpec != run.op.CandidateSpec ||
		rec.IssuanceVersion != run.cert.IssuanceVersion || !sameOperationalSpec(normalized, run.cert) {
		return rec, saved, ErrConflict
	}
	return rec, saved, nil
}

func (run *flight) assertOwnership(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return run.manager.store.WithTx(ctx, func(tx Tx) error {
		_, _, err := run.loadOwned(ctx, tx)
		return err
	})
}

func allowedFlightTransition(from, to string) bool {
	if from == to {
		return isActiveOperationState(from)
	}
	switch from {
	case StateAccepted:
		return to == StateIssuing || to == StateCandidate
	case StateIssuing:
		return to == StateCandidate
	case StateCandidate:
		return to == StateDeploying || to == StateAdopted
	case StateDeploying:
		return to == StateAdopted
	}
	return false
}

func (run *flight) checkpoint(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return run.manager.store.WithTx(ctx, func(tx Tx) error {
		_, saved, err := run.loadOwned(ctx, tx)
		if err != nil {
			return err
		}
		if !allowedFlightTransition(saved.State, run.op.State) {
			return ErrConflict
		}
		run.op.Deadline = saved.Deadline
		run.op.UpdatedAt = run.manager.now()
		return putJSON(ctx, tx, CollOperations, run.op.OperationID, run.op)
	})
}

func (run *flight) failIssue(ctx context.Context, code string, err error) error {
	return run.finishFailure(ctx, StateIssueFailed, code, err)
}

func (run *flight) failDeploy(ctx context.Context, code string, err error) error {
	return run.finishFailure(ctx, StateDeployFailed, code, err)
}

func (run *flight) markOrderUnconfirmed(ctx context.Context, err error) error {
	return run.finishFailure(ctx, StateUnknown, "order_unconfirmed", err)
}

func (run *flight) finishFailure(ctx context.Context, state, code string, err error) error {
	now := run.manager.now()
	detail := FailureDetail(err)
	proposed := run.op
	proposed.State = state
	proposed.ErrorCode = code
	proposed.ErrorDetail = detail
	if state == StateIssueFailed || proposed.Candidate != nil {
		proposed.Order.releaseMaterial()
	}
	proposed.FinishedAt = now
	proposed.UpdatedAt = now
	run.failureIntent = &proposed
	if persistErr := run.recordFailure(ctx, proposed); persistErr != nil {
		return errors.Join(err, fmt.Errorf("record terminal operation: %w", persistErr))
	}
	if err != nil {
		return err
	}
	return errors.New(code)
}

// recordFailure serializes terminal reconciliation with the same fence as
// admission. It may run after the execution context is canceled, but cannot
// overwrite a newer generation, resurrect a deleted record, or invent a
// successful result when the store did not commit.
func (run *flight) recordFailure(ctx context.Context, proposed Operation) error {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	var result Operation
	var alreadyTerminal bool
	err := run.manager.store.WithTx(persistCtx, func(tx Tx) error {
		if err := tx.Fence(persistCtx, "cert:"+run.cert.ID); err != nil {
			return err
		}
		var saved Operation
		if err := getJSON(persistCtx, tx, CollOperations, run.op.OperationID, &saved); err != nil {
			return err
		}
		if saved.CertID != proposed.CertID || saved.Dispatch != proposed.Dispatch ||
			saved.Generation != proposed.Generation || saved.Owner != proposed.Owner || saved.OperationID != proposed.OperationID {
			return ErrConflict
		}
		if !isActiveOperationState(saved.State) {
			// Adoption or another terminal transition may have committed
			// even when its caller lost the transaction result.
			result = saved
			alreadyTerminal = true
			return nil
		}
		var latest CertificateRecord
		if err := getJSON(persistCtx, tx, CollCerts, run.cert.ID, &latest); err != nil {
			return err
		}
		latest = versionedRecord(latest)
		normalized, _, _, normErr := normalizeCertificateSpec(latest, run.settings.DefaultCA)
		if normErr != nil {
			return ErrConflict
		}
		if latest.LastRunID != proposed.OperationID || latest.CurrentGeneration == ^uint64(0) ||
			latest.CurrentGeneration+1 != saved.Generation || latest.IssuanceVersion != run.cert.IssuanceVersion ||
			!sameOperationalSpec(normalized, run.cert) {
			return ErrConflict
		}
		if !run.manager.now().Before(saved.Deadline) {
			// Lease expiry is a recovery transition based on persisted facts,
			// never a late execution result.
			proposed = interruptOperation(saved, run.manager.now())
		}
		if proposed.Candidate == nil && saved.Candidate != nil {
			proposed.Candidate = saved.Candidate
		}
		if proposed.Candidate != nil {
			proposed.Order.releaseMaterial()
			if proposed.State == StateIssueFailed {
				proposed.State = StateDeployFailed
			}
		}
		if latest.CurrentGeneration == 0 || proposed.State == StateUnknown {
			latest.Status = proposed.State
		}
		if proposed.ErrorDetail != "" {
			latest.LastError = proposed.ErrorDetail
		} else {
			latest.LastError = proposed.ErrorCode
		}
		latest.UpdatedAt = proposed.UpdatedAt
		if err := putJSON(persistCtx, tx, CollOperations, proposed.OperationID, proposed); err != nil {
			return err
		}
		if err := putJSON(persistCtx, tx, CollCerts, run.cert.ID, latest); err != nil {
			return err
		}
		result = proposed
		return nil
	})
	if err != nil {
		return err
	}
	run.op = result
	run.terminalRecorded = true
	if result.State == StateAdopted {
		run.manager.refreshAfterCommit(persistCtx)
	} else if alreadyTerminal {
		// Recovery already owned and published this terminal transition.
		return ErrConflict
	}
	run.publish(result.State, result.ErrorDetail)
	return nil
}

func (run *flight) failureCode(err error) string {
	if errors.Is(err, ErrInvalidOrder) {
		run.op.Order = OrderCheckpoint{}
		run.op.Stage = "order_invalid"
	}
	var problem *CAProblem
	if errors.As(err, &problem) && problem != nil {
		switch problem.Kind {
		case "rateLimited":
			delay := problem.RetryAfter
			if delay <= 0 {
				delay = time.Hour
			}
			run.op.RetryAt = run.manager.now().Add(delay)
			return "ca_rate_limited"
		case "caa":
			return "ca_caa_denied"
		case "externalAccountRequired":
			return "eab_required"
		case "dns":
			return "ca_dns_failed"
		case "unauthorized":
			return "ca_unauthorized"
		case "connection":
			return "ca_connection_failed"
		case "tls":
			return "tls_validation_failed"
		}
	}
	switch run.op.Stage {
	case "order_invalid":
		return "order_invalid"
	case "validation":
		switch run.op.ChallengeType {
		case ChallengeDNS01:
			return "dns_validation_failed"
		case ChallengeTLSALPN01:
			return "tls_validation_failed"
		default:
			return "http_validation_failed"
		}
	case "propagation":
		return "dns_propagation_timeout"
	case "dns_present":
		return "dns_present_failed"
	case "":
		return "issuance_failed"
	default:
		return run.op.Stage + "_failed"
	}
}

func (run *flight) publish(event, msg string) {
	run.manager.broker.Publish(RunEvent{
		Event:     event,
		CertID:    run.cert.ID,
		RunID:     run.op.OperationID,
		Stage:     run.op.Stage,
		State:     run.op.State,
		Message:   msg,
		Timestamp: run.manager.now(),
	})
}

func candidateCoversTargets(info CertInfo, domains []string, ips []netip.Addr) bool {
	if !info.Present || !info.Valid {
		return false
	}
	haveDomains, haveIPs, err := NormalizeTargets(info.DNSNames, info.IPs)
	return err == nil && slices.Equal(haveDomains, domains) && slices.Equal(haveIPs, ips) &&
		len(info.DNSNames) == len(domains) && len(info.IPs) == len(ips)
}

func certificateIdentity(rec CertificateRecord) string {
	// Only public certificate/signing-policy identity; no credentials.
	// Normalization represents absent SAN families with empty slices; a JSON
	// record round trip with omitempty returns nil. Hash both as the same [];
	// otherwise DNS-only and IP-only records would renew every scheduler tick.
	if rec.Domains == nil {
		rec.Domains = []string{}
	}
	if rec.IPs == nil {
		rec.IPs = []string{}
	}
	v := struct {
		Domains, IPs                []string
		CA, Directory, Key, Profile string
	}{rec.Domains, rec.IPs, rec.CA, rec.CustomDirectoryURL, rec.KeyType, rec.Profile}
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func (run *flight) specID() string {
	// Preserve valid retries across unrelated settings updates (e.g. history
	// retention, repeated CLI defaults). Account identity, not secret bytes,
	// participates in the candidate binding. Certificate-local secret changes
	// rotate IssuanceVersion without exposing a secret-derived hash.
	email := strings.TrimSpace(run.cert.Email)
	if email == "" {
		email = strings.TrimSpace(run.settings.DefaultEmail)
	}
	eab := run.cert.EAB
	if eab.KID == "" && eab.HMACKey == "" {
		eab = run.settings.DefaultEAB
	}
	fields := []string{run.cert.IssuanceVersion, strings.ToLower(email), strings.TrimSpace(eab.KID), string(run.manager.effectiveStack(run.settings)), certificateIdentity(run.cert)}
	raw, _ := json.Marshal(fields)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (run *flight) validateCandidate(b *CertificateBundle, now time.Time) error {
	if b == nil || b.Generation != run.op.Generation {
		return ErrCandidateNeedsReview
	}
	pair, err := tlsstore.ParseKeyPairStrict(b.FullchainPEM, b.KeyPEM)
	if err != nil {
		return ErrCandidateNeedsReview
	}
	if _, _, err := tlsstore.PresentedValidity(&pair, now); err != nil {
		return ErrCandidateNeedsReview
	}
	info, err := InspectPEMBytes(b.FullchainPEM, now)
	if err != nil || !candidateCoversTargets(info, run.domains, run.ips) ||
		!strings.EqualFold(info.SHA256Fingerprint, b.Info.SHA256Fingerprint) {
		return ErrCandidateNeedsReview
	}
	if run.cert.CA == CASelfSigned && !info.IsSelfSigned || run.cert.CA != CASelfSigned && info.IsSelfSigned {
		return ErrCandidateNeedsReview
	}
	switch run.cert.KeyType {
	case "", KeyTypeEC256:
		if info.KeyType != "ECDSA P-256" {
			return ErrCandidateNeedsReview
		}
	case KeyTypeEC384:
		if info.KeyType != "ECDSA P-384" {
			return ErrCandidateNeedsReview
		}
	case KeyTypeRSA2048:
		if info.KeyType != "RSA 2048" {
			return ErrCandidateNeedsReview
		}
	default:
		return ErrCandidateNeedsReview
	}
	b.Info = info
	b.LeafPEM, b.ChainPEM = SplitPEMChain(b.FullchainPEM)
	return nil
}
