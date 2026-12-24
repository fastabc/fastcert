package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
)

type runResult struct {
	CertID      string                     `json:"cert_id"`
	Status      string                     `json:"status"`
	Renewed     bool                       `json:"renewed"`
	Skipped     bool                       `json:"skipped,omitempty"`
	SkipReason  string                     `json:"skip_reason,omitempty"`
	OperationID string                     `json:"operation_id,omitempty"`
	Generation  uint64                     `json:"generation,omitempty"`
	CA          string                     `json:"ca,omitempty"`
	Challenge   string                     `json:"challenge,omitempty"`
	Domains     []string                   `json:"domains,omitempty"`
	IPs         []string                   `json:"ips,omitempty"`
	NotAfter    time.Time                  `json:"not_after,omitempty"`
	Fingerprint string                     `json:"sha256_fingerprint,omitempty"`
	Files       PublishedFiles             `json:"files,omitempty"`
	Error       string                     `json:"error,omitempty"`
	Record      fastcert.CertificateRecord `json:"-"`
}

func resolveChallenge(cfg CLIConfig, ca string) (string, error) {
	if ca == fastcert.CASelfSigned {
		return fastcert.ChallengeHTTP01, nil
	}
	ch := strings.ToLower(strings.TrimSpace(cfg.Challenge))
	if ch != "" {
		switch ch {
		case fastcert.ChallengeDNS01, fastcert.ChallengeHTTP01, fastcert.ChallengeTLSALPN01:
			return ch, nil
		default:
			return "", fmt.Errorf("unsupported --challenge %q (use dns-01, http-01, or tls-alpn-01)", cfg.Challenge)
		}
	}
	selected := 0
	inferred := ""
	if strings.TrimSpace(cfg.DNS.Provider) != "" || strings.TrimSpace(cfg.DNS.CredentialID) != "" {
		selected++
		inferred = fastcert.ChallengeDNS01
	}
	if cfg.HTTP {
		selected++
		inferred = fastcert.ChallengeHTTP01
	}
	if cfg.TLS {
		selected++
		inferred = fastcert.ChallengeTLSALPN01
	}
	if selected > 1 {
		return "", errors.New("multiple challenges enabled; choose one of --dns, --http, or --tls")
	}
	if inferred == "" {
		return "", errors.New("no challenge configured; specify --dns <provider>, --http, or --tls (or use --ca selfsigned)")
	}
	return inferred, nil
}

func cmdRun(ctx context.Context, lc *loadedConfig, rt Runtime) error {
	cfg := lc.Cfg
	ca, customDir, err := resolveCA(cfg.CA, cfg.Server)
	if err != nil {
		return err
	}
	keyType, err := normalizeKeyType(cfg.KeyType)
	if err != nil {
		return err
	}
	domains, ips := splitDomainsAndIPs(cfg.Domains, cfg.IPs)
	if len(domains) == 0 && len(ips) == 0 {
		return errors.New("at least one -d/--domains or --ip target is required")
	}
	if ca != fastcert.CASelfSigned && strings.TrimSpace(cfg.Email) == "" {
		return errors.New("--email (-m) is required for ACME certificate issuance")
	}
	challenge, err := resolveChallenge(cfg, ca)
	if err != nil {
		return err
	}

	dnsProvider := strings.TrimSpace(cfg.DNS.Provider)
	if challenge == fastcert.ChallengeDNS01 && dnsProvider != "" {
		if canonical, _, ok := resolveCanonicalProvider(allDescriptors(), dnsProvider); ok {
			dnsProvider = canonical
		}
	}

	certID := strings.TrimSpace(cfg.ID)
	if certID == "" {
		certID = deriveCertID(domains, ips)
	}
	if certID == "" {
		return errors.New("unable to derive certificate ID; pass --id explicitly")
	}

	mb, err := openIssueManager(ctx, lc, rt, challenge == fastcert.ChallengeTLSALPN01)
	if err != nil {
		return err
	}
	defer mb.Close()

	var listener *challengeListener
	if ca != fastcert.CASelfSigned {
		switch challenge {
		case fastcert.ChallengeHTTP01:
			if cfg.HTTP {
				listener, err = startHTTP01Server(cfg.HTTPPort, mb.mgr.HTTP01Handler())
				if err != nil {
					return err
				}
				defer func() { _ = listener.close() }()
				if !cfg.Quiet {
					fmt.Fprintf(rt.Stderr, "[%s] listening HTTP-01 on %s\n", certID, listener.addr)
				}
			}
		case fastcert.ChallengeTLSALPN01:
			if cfg.TLS {
				listener, err = startTLSALPN01Server(cfg.TLSPort, mb.mgr.ACMEChallenge)
				if err != nil {
					return err
				}
				defer func() { _ = listener.close() }()
				if !cfg.Quiet {
					fmt.Fprintf(rt.Stderr, "[%s] listening TLS-ALPN-01 on %s\n", certID, listener.addr)
				}
			}
		}
	}

	rec := fastcert.CertificateRecord{
		ID:                 certID,
		Name:               certID,
		Domains:            domains,
		IPs:                ips,
		CA:                 ca,
		CustomDirectoryURL: customDir,
		Email:              strings.TrimSpace(cfg.Email),
		ChallengeType:      challenge,
		KeyType:            keyType,
		Profile:            strings.TrimSpace(cfg.Profile),
		DNSProvider:        dnsProvider,
		DNSCredentialID:    strings.TrimSpace(cfg.DNS.CredentialID),
		DNSZone:            strings.TrimSpace(cfg.DNS.Zone),
		DNSCNAMETarget:     strings.TrimSpace(cfg.DNS.CNAMETarget),
		AutoRenew:          true,
		RenewBeforeSeconds: int64(cfg.Days) * 86400,
		EAB: fastcert.EABConfig{
			KID:     strings.TrimSpace(cfg.EAB.KID),
			HMACKey: strings.TrimSpace(cfg.EAB.HMACKey),
		},
		Enabled: true,
	}
	var eab *fastcert.EABConfig
	if rec.EAB.KID != "" || rec.EAB.HMACKey != "" {
		eab = &rec.EAB
	}
	if _, err := mb.mgr.ConfigureWithEAB(ctx, rec, eab); err != nil {
		return fmt.Errorf("configure certificate %q: %w", certID, err)
	}

	stopProgress := attachProgress(mb.mgr, certID, rt.Stderr, cfg.Quiet)
	op, err := mb.mgr.Issue(ctx, certID, fastcert.IssueOptions{
		Force:   cfg.Force,
		Trigger: "cli",
		Purpose: "issue",
	})
	stopProgress()
	if err != nil {
		return fmt.Errorf("issue certificate %q (run %s, code %s): %s", certID, op.OperationID, op.ErrorCode, presentation.ErrorDetail(err))
	}

	saved, err := mb.mgr.Get(ctx, certID)
	if err != nil {
		return err
	}
	files, ok := mb.exporter.LastFiles(certID)
	if !ok {
		files = mb.exporter.PredictFiles(saved)
	}

	res := runResult{
		CertID:      saved.ID,
		Status:      saved.Status,
		Renewed:     true,
		OperationID: op.OperationID,
		Generation:  saved.CurrentGeneration,
		CA:          saved.CA,
		Challenge:   saved.ChallengeType,
		Domains:     saved.Domains,
		IPs:         saved.IPs,
		NotAfter:    saved.CurrentInfo.NotAfter,
		Fingerprint: saved.CurrentInfo.SHA256Fingerprint,
		Files:       files,
		Record:      saved,
	}
	return printRunResult(rt, cfg, res)
}

func cmdRenew(ctx context.Context, lc *loadedConfig, spec *flagSpec, rest []string, rt Runtime) error {
	cfg := lc.Cfg
	// Open manager with TLS-ALPN enabled so any managed TLS-ALPN cert can renew cleanly.
	mb, err := openIssueManager(ctx, lc, rt, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	targets, err := selectRenewTargets(ctx, mb.mgr, cfg, rest)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		if cfg.JSON {
			return writeJSON(rt.Stdout, []runResult{})
		}
		fmt.Fprintln(rt.Stdout, "No managed certificates found.")
		return nil
	}

	// Decide eligibility before binding either challenge listener. A bulk renewal
	// uses automatic policy; an explicitly named certificate uses manual policy.
	cliMap := spec.cliLayerMap()
	_, daysOverridden := cliMap["days"]
	domains, ips := splitDomainsAndIPs(cfg.Domains, cfg.IPs)
	automatic := strings.TrimSpace(cfg.ID) == "" && len(rest) == 0 && len(domains) == 0 && len(ips) == 0
	opts := fastcert.RenewalOptions{Automatic: automatic, Force: cfg.Force}
	if daysOverridden {
		opts.Lead = time.Duration(cfg.Days) * 24 * time.Hour
	}
	type eligibility struct {
		decision fastcert.RenewalDecision
		err      error
	}
	checks := make([]eligibility, len(targets))
	needHTTP, needTLS := false, false
	for i, rec := range targets {
		decision, err := mb.mgr.Renewal(ctx, rec, opts)
		checks[i] = eligibility{decision, err}
		if err != nil || !decision.Due || rec.CA == fastcert.CASelfSigned {
			continue
		}
		switch rec.ChallengeType {
		case fastcert.ChallengeTLSALPN01:
			needTLS = true
		case "", fastcert.ChallengeHTTP01:
			needHTTP = true
		}
	}
	if needHTTP {
		ln, err := startHTTP01Server(cfg.HTTPPort, mb.mgr.HTTP01Handler())
		if err != nil {
			return err
		}
		defer func() { _ = ln.close() }()
		if !cfg.Quiet {
			fmt.Fprintf(rt.Stderr, "[renew] listening HTTP-01 on %s\n", ln.addr)
		}
	}
	if needTLS {
		ln, err := startTLSALPN01Server(cfg.TLSPort, mb.mgr.ACMEChallenge)
		if err != nil {
			return err
		}
		defer func() { _ = ln.close() }()
		if !cfg.Quiet {
			fmt.Fprintf(rt.Stderr, "[renew] listening TLS-ALPN-01 on %s\n", ln.addr)
		}
	}

	results := make([]runResult, 0, len(targets))
	var firstErr error
	for i, rec := range targets {
		decision, err := checks[i].decision, checks[i].err
		if err != nil {
			results = append(results, runResult{CertID: rec.ID, Status: rec.Status, Error: presentation.ErrorDetail(err)})
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		due, reason := decision.Due, decision.Reason
		if !due {
			files := mb.exporter.PredictFiles(rec)
			results = append(results, runResult{
				CertID:      rec.ID,
				Status:      rec.Status,
				Renewed:     false,
				Skipped:     true,
				SkipReason:  reason,
				Generation:  rec.CurrentGeneration,
				CA:          rec.CA,
				Challenge:   rec.ChallengeType,
				Domains:     rec.Domains,
				IPs:         rec.IPs,
				NotAfter:    rec.CurrentInfo.NotAfter,
				Fingerprint: rec.CurrentInfo.SHA256Fingerprint,
				Files:       files,
				Record:      rec,
			})
			continue
		}
		if !cfg.Quiet {
			if cfg.Force {
				fmt.Fprintf(rt.Stderr, "[%s] forcing renewal\n", rec.ID)
			} else {
				fmt.Fprintf(rt.Stderr, "[%s] renewal due (%s)\n", rec.ID, reason)
			}
		}
		stopProgress := attachProgress(mb.mgr, rec.ID, rt.Stderr, cfg.Quiet)
		op, err := mb.mgr.Issue(ctx, rec.ID, fastcert.IssueOptions{
			Automatic: automatic, RenewBefore: opts.Lead, Force: cfg.Force, Trigger: "cli", Purpose: "renew",
		})
		stopProgress()
		if errors.Is(err, fastcert.ErrRenewalNotDue) {
			results = append(results, runResult{CertID: rec.ID, Status: rec.Status, Skipped: true, SkipReason: "renewal no longer due", Generation: rec.CurrentGeneration, NotAfter: rec.CurrentInfo.NotAfter, Record: rec})
			continue
		}
		if err != nil {
			results = append(results, runResult{
				CertID:      rec.ID,
				Status:      op.State,
				OperationID: op.OperationID,
				Error:       presentation.ErrorDetail(err),
			})
			if firstErr == nil {
				firstErr = fmt.Errorf("renew %q: %s", rec.ID, presentation.ErrorDetail(err))
			}
			continue
		}
		saved, err := mb.mgr.Get(ctx, rec.ID)
		if err != nil {
			results = append(results, runResult{CertID: rec.ID, OperationID: op.OperationID, Error: presentation.ErrorDetail(err)})
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		files, ok := mb.exporter.LastFiles(rec.ID)
		if !ok {
			files = mb.exporter.PredictFiles(saved)
		}
		results = append(results, runResult{
			CertID:      saved.ID,
			Status:      saved.Status,
			Renewed:     true,
			OperationID: op.OperationID,
			Generation:  saved.CurrentGeneration,
			CA:          saved.CA,
			Challenge:   saved.ChallengeType,
			Domains:     saved.Domains,
			IPs:         saved.IPs,
			NotAfter:    saved.CurrentInfo.NotAfter,
			Fingerprint: saved.CurrentInfo.SHA256Fingerprint,
			Files:       files,
			Record:      saved,
		})
	}

	if cfg.JSON {
		if err := writeJSON(rt.Stdout, results); err != nil {
			return err
		}
		return firstErr
	}
	if cfg.ExportEnv {
		if len(results) == 1 && results[0].Error == "" {
			fmt.Fprint(rt.Stdout, FormatCertExports(results[0].Record, results[0].Files))
			return firstErr
		}
		return fmt.Errorf("--export-env on renew requires targeting a single certificate (found %d)", len(results))
	}
	for _, r := range results {
		switch {
		case r.Error != "":
			fmt.Fprintf(rt.Stdout, "FAIL  %-24s %s\n", r.CertID, r.Error)
		case r.Skipped:
			fmt.Fprintf(rt.Stdout, "SKIP  %-24s valid until %s (%s)\n", r.CertID, r.NotAfter.Format(time.RFC3339), r.SkipReason)
		default:
			fmt.Fprintf(rt.Stdout, "RENEW %-24s gen=%d expires=%s cert=%s\n", r.CertID, r.Generation, r.NotAfter.Format(time.RFC3339), r.Files.CertPath)
		}
	}
	return firstErr
}

func selectRenewTargets(ctx context.Context, mgr *fastcert.Manager, cfg CLIConfig, rest []string) ([]fastcert.CertificateRecord, error) {
	if id := strings.TrimSpace(cfg.ID); id != "" {
		rec, err := mgr.Get(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("load certificate %q: %w", id, err)
		}
		return []fastcert.CertificateRecord{rec}, nil
	}
	if len(rest) > 0 {
		out := make([]fastcert.CertificateRecord, 0, len(rest))
		for _, id := range rest {
			rec, err := mgr.Get(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("load certificate %q: %w", id, err)
			}
			out = append(out, rec)
		}
		return out, nil
	}
	domains, ips := splitDomainsAndIPs(cfg.Domains, cfg.IPs)
	if len(domains) > 0 || len(ips) > 0 {
		derived := deriveCertID(domains, ips)
		if rec, err := mgr.Get(ctx, derived); err == nil {
			return []fastcert.CertificateRecord{rec}, nil
		} else if !errors.Is(err, fastcert.ErrNotFound) {
			return nil, err
		}
		all, err := mgr.List(ctx)
		if err != nil {
			return nil, err
		}
		want := ""
		if len(domains) > 0 {
			want = strings.ToLower(domains[0])
		} else {
			want = ips[0]
		}
		for _, rec := range all {
			if rec.ID == derived || strings.EqualFold(primaryTargetFromRecord(rec), want) {
				return []fastcert.CertificateRecord{rec}, nil
			}
		}
		return nil, fmt.Errorf("no managed certificate found matching %q", derived)
	}
	all, err := mgr.List(ctx)
	if err != nil {
		return nil, err
	}
	enabled := make([]fastcert.CertificateRecord, 0, len(all))
	for _, rec := range all {
		if rec.Enabled {
			enabled = append(enabled, rec)
		}
	}
	return enabled, nil
}

func printRunResult(rt Runtime, cfg CLIConfig, res runResult) error {
	if cfg.JSON {
		return writeJSON(rt.Stdout, res)
	}
	if cfg.ExportEnv {
		fmt.Fprint(rt.Stdout, FormatCertExports(res.Record, res.Files))
		return nil
	}
	fmt.Fprintf(rt.Stdout, "Issued certificate %q (generation %d)\n", res.CertID, res.Generation)
	if len(res.Domains) > 0 {
		fmt.Fprintf(rt.Stdout, "  Domains:     %s\n", strings.Join(res.Domains, ", "))
	}
	if len(res.IPs) > 0 {
		fmt.Fprintf(rt.Stdout, "  IPs:         %s\n", strings.Join(res.IPs, ", "))
	}
	fmt.Fprintf(rt.Stdout, "  CA:          %s (%s)\n", res.CA, res.Challenge)
	fmt.Fprintf(rt.Stdout, "  Expires:     %s\n", res.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(rt.Stdout, "  Fingerprint: %s\n", res.Fingerprint)
	fmt.Fprintf(rt.Stdout, "  Layout:      %s\n", res.Files.Layout)
	fmt.Fprintf(rt.Stdout, "  Cert:        %s\n", res.Files.CertPath)
	fmt.Fprintf(rt.Stdout, "  Key:         %s\n", res.Files.KeyPath)
	if res.Files.IssuerPath != "" {
		fmt.Fprintf(rt.Stdout, "  Issuer:      %s\n", res.Files.IssuerPath)
	}
	if res.Files.MetaPath != "" {
		fmt.Fprintf(rt.Stdout, "  Metadata:    %s\n", res.Files.MetaPath)
	}
	return nil
}
