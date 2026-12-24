package fastcert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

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
	runCtx, cancel := context.WithCancel(ctx)
	if err := m.broker.registerRun(certID, runID, cancel); err != nil {
		cancel()
		return nil, nil, err
	}
	done := func() {
		cancel()
		m.broker.unregisterRun(certID, runID)
	}

	run.settings, err = m.GetSettings(runCtx)
	if err == nil {
		err = m.store.WithTx(runCtx, func(tx Tx) error {
			return run.accept(runCtx, tx, certID, runID, opts)
		})
	}
	if err != nil {
		done()
		if run.op.OperationID == runID {
			run.op = Operation{} // The store failed to commit acceptance.
		}
		return nil, nil, err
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
	domains, ips, err := NormalizeTargets(rec.Domains, rec.IPs)
	if err != nil {
		return err
	}
	now := run.manager.now()
	var prev Operation
	if rec.LastRunID != "" {
		err := getJSON(ctx, tx, CollOperations, rec.LastRunID, &prev)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if isActiveOperationState(prev.State) && now.Before(prev.Deadline) {
			return ErrConflict
		}
		if prev.Order.Ordering && prev.Order.Location == "" && !opts.Force {
			run.op = prev
			return ErrOrderUnconfirmed
		}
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
	challenge := rec.ChallengeType
	if challenge == "" {
		challenge = ChallengeHTTP01
	}

	run.cert, run.domains, run.ips = rec, domains, ips
	for _, ip := range ips {
		run.ipStrs = append(run.ipStrs, ip.String())
	}
	op := Operation{
		OperationID:   runID,
		CertID:        rec.ID,
		Owner:         "manager",
		Dispatch:      prev.Dispatch + 1,
		Deadline:      now.Add(15 * time.Minute),
		Trigger:       trigger,
		Purpose:       purpose,
		CA:            rec.CA,
		ChallengeType: challenge,
		State:         StateAccepted,
		Stage:         "accepted",
		StartedAt:     now,
		UpdatedAt:     now,
		Generation:    rec.CurrentGeneration + 1,
	}
	if (prev.State == StateDeployFailed || isActiveOperationState(prev.State)) &&
		prev.Candidate != nil && candidateCoversTargets(prev.Candidate.Info, domains, ips) {
		op.Candidate = prev.Candidate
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
		proofs, err := m.domainProof.Check(ctx, run.domains, run.ipStrs)
		if err != nil {
			return run.failIssue(ctx, "domain_proof_failed", err)
		}
		for _, p := range proofs {
			if !p.Verified {
				return run.failIssue(ctx, "domain_proof_denied", &DiagnosticError{
					Detail: "identifier ownership verification failed for " + p.Identifier,
				})
			}
		}
	}

	var bundle CertificateBundle
	if run.op.Candidate != nil {
		bundle = *run.op.Candidate
		run.publish("candidate", "Reusing previous candidate bundle for deploy retry")
	} else {
		run.op.State = StateIssuing
		if err := run.step(ctx, "issuing", ""); err != nil {
			return err
		}
		var err error
		if run.cert.CA == CASelfSigned {
			bundle, err = GenerateSelfSigned(run.domains, run.ips, run.cert.KeyType, 365, "")
			if err != nil {
				return run.failIssue(ctx, "selfsigned_failed", err)
			}
		} else {
			bundle, err = run.issueACME(ctx)
			if err != nil {
				if errors.Is(err, ErrOrderUnconfirmed) {
					return err
				}
				return run.failIssue(ctx, run.failureCode(err), err)
			}
		}
		bundle.Generation = run.op.Generation
		run.op.Candidate = &bundle
		run.op.State = StateCandidate
		if err := run.step(ctx, "candidate", ""); err != nil {
			return err
		}
		run.publish("candidate", "Candidate certificate validated")
	}

	if m.deployHook != nil {
		run.op.State = StateDeploying
		if err := run.step(ctx, "deploying", ""); err != nil {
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
	adopted.Order.KeyPEM = nil

	if err := m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+run.cert.ID); err != nil {
			return err
		}
		var latest CertificateRecord
		if err := getJSON(ctx, tx, CollCerts, run.cert.ID, &latest); err != nil {
			return err
		}
		if latest.LastRunID != run.op.OperationID {
			return ErrConflict
		}
		latest.CurrentGeneration = bundle.Generation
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
	_ = m.Refresh(ctx)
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

func (run *flight) checkpoint(ctx context.Context) error {
	run.op.UpdatedAt = run.manager.now()
	return run.manager.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+run.cert.ID); err != nil {
			return err
		}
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
	if state == StateIssueFailed {
		proposed.Order.KeyPEM = nil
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
	err := run.manager.store.WithTx(persistCtx, func(tx Tx) error {
		if err := tx.Fence(persistCtx, "cert:"+run.cert.ID); err != nil {
			return err
		}
		var saved Operation
		if err := getJSON(persistCtx, tx, CollOperations, run.op.OperationID, &saved); err != nil {
			return err
		}
		if saved.CertID != proposed.CertID || saved.Dispatch != proposed.Dispatch ||
			saved.Generation != proposed.Generation {
			return ErrConflict
		}
		if !isActiveOperationState(saved.State) {
			// Adoption or another terminal transition may have committed
			// even when its caller lost the transaction result.
			result = saved
			return nil
		}
		var latest CertificateRecord
		if err := getJSON(persistCtx, tx, CollCerts, run.cert.ID, &latest); err != nil {
			return err
		}
		if latest.LastRunID != proposed.OperationID {
			return ErrConflict
		}
		if proposed.Candidate == nil && saved.Candidate != nil {
			proposed.Candidate = saved.Candidate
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
		_ = run.manager.Refresh(persistCtx)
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
	for _, d := range domains {
		if !info.MatchesHost(d) {
			return false
		}
	}
	for _, ip := range ips {
		if !info.MatchesHost(ip.String()) {
			return false
		}
	}
	return true
}
