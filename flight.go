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
}

// Issue executes one crash-safe issuance, renewal, or candidate deploy retry.
func (m *Manager) Issue(ctx context.Context, certID string, opts IssueOptions) (Operation, error) {
	if m.now().Year() < 2024 {
		return Operation{}, ErrSystemClockInvalid
	}
	rec, err := m.Get(ctx, certID)
	if err != nil {
		return Operation{}, err
	}
	domains, ips, err := NormalizeTargets(rec.Domains, rec.IPs)
	if err != nil {
		return Operation{}, err
	}
	ipStrs := make([]string, len(ips))
	for i, ip := range ips {
		ipStrs[i] = ip.String()
	}
	settings, err := m.GetSettings(ctx)
	if err != nil {
		return Operation{}, err
	}
	runID, err := cryptox.RandomID("run_")
	if err != nil {
		return Operation{}, err
	}
	now := m.now()
	var prevCandidate *CertificateBundle
	var prevDispatch uint64
	if rec.LastRunID != "" {
		var prevOp Operation
		if err := getJSON(ctx, m.store, CollOperations, rec.LastRunID, &prevOp); err == nil {
			prevDispatch = prevOp.Dispatch
			if prevOp.State == StateUnknown && prevOp.Order.Ordering && prevOp.Order.Location == "" && !opts.Force {
				return prevOp, ErrOrderUnconfirmed
			}
			if prevOp.State == StateDeployFailed && prevOp.Candidate != nil && candidateCoversTargets(prevOp.Candidate.Info, domains, ips) {
				cp := *prevOp.Candidate
				prevCandidate = &cp
			}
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

	run := &flight{
		manager:  m,
		cert:     rec,
		domains:  domains,
		ips:      ips,
		ipStrs:   ipStrs,
		settings: settings,
		op: Operation{
			OperationID:   runID,
			CertID:        rec.ID,
			Owner:         "manager",
			Dispatch:      prevDispatch + 1,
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
			Candidate:     prevCandidate,
		},
	}

	runCtx, cancel := context.WithCancel(ctx)
	m.broker.registerCancel(rec.ID, runID, cancel)
	defer func() {
		cancel()
		m.broker.unregisterCancel(rec.ID, runID)
	}()

	if err := m.store.WithTx(runCtx, func(tx Tx) error {
		if err := tx.Fence(runCtx, "cert:"+rec.ID); err != nil {
			return err
		}
		if err := putJSON(runCtx, tx, CollOperations, run.op.OperationID, run.op); err != nil {
			return err
		}
		rec.LastRunID = run.op.OperationID
		rec.UpdatedAt = now
		return putJSON(runCtx, tx, CollCerts, rec.ID, rec)
	}); err != nil {
		return Operation{}, err
	}
	run.publish("accepted", "Issuance accepted")

	if err := run.execute(runCtx); err != nil {
		return run.op, err
	}
	return run.op, nil
}

// IssueAsync launches Issue on a background goroutine and returns the runID immediately.
func (m *Manager) IssueAsync(ctx context.Context, certID string, opts IssueOptions) (string, error) {
	if _, err := m.Get(ctx, certID); err != nil {
		return "", err
	}
	ch := make(chan string, 1)
	bgCtx := context.WithoutCancel(ctx)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		op, _ := m.Issue(bgCtx, certID, opts)
		select {
		case ch <- op.OperationID:
		default:
		}
	}()
	select {
	case id := <-ch:
		return id, nil
	case <-time.After(100 * time.Millisecond):
		rec, err := m.Get(ctx, certID)
		if err != nil {
			return "", err
		}
		return rec.LastRunID, nil
	}
}

func (run *flight) execute(ctx context.Context) error {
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
				if run.op.State == StateUnknown {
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
	run.op.State = StateAdopted
	run.op.Stage = "adopted"
	run.op.ErrorCode = ""
	run.op.ErrorDetail = ""
	run.op.FinishedAt = now
	run.op.UpdatedAt = now
	run.op.Candidate = nil
	run.op.Order.KeyPEM = nil

	if err := m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "cert:"+run.cert.ID); err != nil {
			return err
		}
		var latest CertificateRecord
		if err := getJSON(ctx, tx, CollCerts, run.cert.ID, &latest); err != nil {
			return err
		}
		latest.CurrentGeneration = bundle.Generation
		latest.CurrentInfo = bundle.Info
		latest.Status = StateAdopted
		latest.LastError = ""
		latest.LastRunID = run.op.OperationID
		latest.UpdatedAt = now
		if err := putJSON(ctx, tx, CollBundles, run.cert.ID, bundle); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, CollCerts, run.cert.ID, latest); err != nil {
			return err
		}
		return putJSON(ctx, tx, CollOperations, run.op.OperationID, run.op)
	}); err != nil {
		return err
	}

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
	run.op.State = state
	run.op.ErrorCode = code
	run.op.ErrorDetail = detail
	run.op.FinishedAt = now
	run.op.UpdatedAt = now

	persistCtx := context.WithoutCancel(ctx)
	_ = run.manager.store.WithTx(persistCtx, func(tx Tx) error {
		if ferr := tx.Fence(persistCtx, "cert:"+run.cert.ID); ferr != nil {
			return ferr
		}
		if perr := putJSON(persistCtx, tx, CollOperations, run.op.OperationID, run.op); perr != nil {
			return perr
		}
		var latest CertificateRecord
		if gerr := getJSON(persistCtx, tx, CollCerts, run.cert.ID, &latest); gerr != nil {
			return gerr
		}
		if latest.CurrentGeneration == 0 || state == StateUnknown {
			latest.Status = state
		}
		if detail != "" {
			latest.LastError = detail
		} else {
			latest.LastError = code
		}
		latest.LastRunID = run.op.OperationID
		latest.UpdatedAt = now
		return putJSON(persistCtx, tx, CollCerts, run.cert.ID, latest)
	})
	run.publish(state, run.op.ErrorDetail)
	if err != nil {
		return err
	}
	return errors.New(code)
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
