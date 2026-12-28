package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/presentation"
)

func cmdList(ctx context.Context, lc *loadedConfig, rt Runtime) error {
	mb, err := openManager(ctx, lc, rt, false, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	recs, err := mb.mgr.ListCertificateRecords(ctx)
	if err != nil {
		return err
	}
	if lc.Cfg.JSON {
		views := make([]presentation.Certificate, 0, len(recs))
		for _, rec := range recs {
			views = append(views, presentation.CertificateRecord(rec))
		}
		return writeJSON(rt.Stdout, views)
	}
	if len(recs) == 0 {
		fmt.Fprintln(rt.Stdout, "No managed certificates found.")
		return nil
	}
	tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tCA\tCHALLENGE\tGEN\tEXPIRES\tDAYS\tTARGETS")
	now := time.Now().UTC()
	for _, r := range recs {
		exp := "-"
		days := "-"
		if !r.CurrentInfo.NotAfter.IsZero() {
			exp = r.CurrentInfo.NotAfter.UTC().Format("2006-01-02")
			days = fmt.Sprintf("%.0f", r.CurrentInfo.NotAfter.Sub(now).Hours()/24)
		}
		targets := append([]string(nil), r.Domains...)
		targets = append(targets, r.IPs...)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			r.ID, r.Status, r.CA, r.ChallengeType, r.CurrentGeneration, exp, days, strings.Join(targets, ","))
	}
	return tw.Flush()
}

func resolveSingleCertID(cfg CLIConfig, rest []string) (string, error) {
	if len(rest) > 0 && strings.TrimSpace(rest[0]) != "" {
		return strings.TrimSpace(rest[0]), nil
	}
	if id := strings.TrimSpace(cfg.ID); id != "" {
		return id, nil
	}
	domains, ips := splitDomainsAndIPs(cfg.Domains, cfg.IPs)
	if derived := deriveCertID(domains, ips); derived != "" {
		return derived, nil
	}
	return "", errors.New("certificate ID is required (pass <id>, --id, or -d <domain>)")
}

func cmdInspect(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	certID, err := resolveSingleCertID(lc.Cfg, rest)
	if err != nil {
		return err
	}
	mb, err := openManager(ctx, lc, rt, false, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	rec, err := mb.mgr.GetCertificateRecord(ctx, certID)
	if err != nil {
		return err
	}
	operations, err := mb.mgr.ListOperations(ctx, certID)
	if err != nil {
		return err
	}
	files := mb.exporter.PredictFiles(rec)

	view := presentation.CertificateRecord(rec)
	if lc.Cfg.JSON {
		projected := make([]presentation.Operation, 0, len(operations))
		for _, op := range operations {
			projected = append(projected, presentation.OperationRecord(op))
		}
		return writeJSON(rt.Stdout, map[string]any{"record": view, "files": files, "operations": projected})
	}
	fmt.Fprintf(rt.Stdout, "Certificate: %s\n", rec.ID)
	fmt.Fprintf(rt.Stdout, "  Status:      %s (generation %d)\n", rec.Status, rec.CurrentGeneration)
	fmt.Fprintf(rt.Stdout, "  CA:          %s", rec.CA)
	if rec.CustomDirectoryURL != "" {
		fmt.Fprintf(rt.Stdout, " (%s)", view.CustomDirectoryURL)
	}
	fmt.Fprintln(rt.Stdout)
	fmt.Fprintf(rt.Stdout, "  Challenge:   %s", rec.ChallengeType)
	if rec.DNSProvider != "" {
		fmt.Fprintf(rt.Stdout, " (provider=%s)", rec.DNSProvider)
	}
	fmt.Fprintln(rt.Stdout)
	if len(rec.Domains) > 0 {
		fmt.Fprintf(rt.Stdout, "  Domains:     %s\n", strings.Join(rec.Domains, ", "))
	}
	if len(rec.IPs) > 0 {
		fmt.Fprintf(rt.Stdout, "  IPs:         %s\n", strings.Join(rec.IPs, ", "))
	}
	if rec.CurrentInfo.Present {
		fmt.Fprintf(rt.Stdout, "  Issuer:      %s\n", rec.CurrentInfo.IssuerDisplayName)
		fmt.Fprintf(rt.Stdout, "  KeyType:     %s\n", rec.CurrentInfo.KeyType)
		fmt.Fprintf(rt.Stdout, "  Valid:       %s -> %s\n",
			rec.CurrentInfo.NotBefore.UTC().Format(time.RFC3339),
			rec.CurrentInfo.NotAfter.UTC().Format(time.RFC3339))
		fmt.Fprintf(rt.Stdout, "  Fingerprint: %s\n", rec.CurrentInfo.SHA256Fingerprint)
		fmt.Fprintf(rt.Stdout, "  Export Cert: %s\n", files.CertPath)
		fmt.Fprintf(rt.Stdout, "  Export Key:  %s\n", files.KeyPath)
	}
	if rec.LastError != "" {
		fmt.Fprintf(rt.Stdout, "  LastError:   %s\n", view.LastError)
	}
	if len(operations) > 0 {
		fmt.Fprintf(rt.Stdout, "\nRecent Operations (%d):\n", len(operations))
		limit := min(len(operations), 5)
		for _, op := range operations[:limit] {
			line := fmt.Sprintf("  - %s  state=%-12s stage=%-12s at=%s",
				op.OperationID, op.State, op.Stage, op.StartedAt.UTC().Format(time.RFC3339))
			if op.ErrorCode != "" {
				line += fmt.Sprintf(" err=%s", op.ErrorCode)
			}
			summary := presentation.OperationRecord(op)
			if summary.ReconcileRequired {
				line += " reconciliation_required"
			}
			if c := summary.DNSCleanup; c != nil {
				line += fmt.Sprintf(" dns_cleanup[pending=%d manual_required=%d exact=%d process_only=%d max_attempts=%d", c.Pending, c.ManualRequired, c.Exact, c.ProcessOnly, c.MaxAttempts)
				if c.NextRetryAt != nil {
					line += " next_retry_at=" + c.NextRetryAt.Format(time.RFC3339)
				}
				line += "]"
			}
			fmt.Fprintln(rt.Stdout, line)
		}
	}
	return nil
}

func cmdPreflight(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	cfg := lc.Cfg
	mb, err := openManager(ctx, lc, rt, true, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	var rec fastcert.CertificateRecord
	if len(rest) > 0 {
		rec, err = mb.mgr.GetCertificateRecord(ctx, rest[0])
		if err != nil {
			return err
		}
	} else if id := strings.TrimSpace(cfg.ID); id != "" && len(cfg.Domains) == 0 && len(cfg.IPs) == 0 {
		rec, err = mb.mgr.GetCertificateRecord(ctx, id)
		if err != nil {
			return err
		}
	} else {
		ca, customDir, err := resolveCA(cfg.CA, cfg.Server)
		if err != nil {
			return err
		}
		keyType, err := normalizeKeyType(cfg.KeyType)
		if err != nil {
			return err
		}
		challenge, err := resolveChallenge(cfg, ca)
		if err != nil {
			return err
		}
		domains, ips := splitDomainsAndIPs(cfg.Domains, cfg.IPs)
		dnsProvider := strings.TrimSpace(cfg.DNS.Provider)
		if canonical, _, ok := resolveCanonicalProvider(allDescriptors(), dnsProvider); ok {
			dnsProvider = canonical
		}
		rec = fastcert.CertificateRecord{
			ID:                 deriveCertID(domains, ips),
			Domains:            domains,
			IPs:                ips,
			CA:                 ca,
			CustomDirectoryURL: customDir,
			Email:              cfg.Email,
			KeyType:            keyType,
			Profile:            strings.TrimSpace(cfg.Profile),
			ChallengeType:      challenge,
			DNSProvider:        dnsProvider,
			DNSCredentialID:    cfg.DNS.CredentialID,
			DNSZone:            cfg.DNS.Zone,
			DNSCNAMETarget:     cfg.DNS.CNAMETarget,
			EAB: fastcert.EABConfig{
				KID:     cfg.EAB.KID,
				HMACKey: cfg.EAB.HMACKey,
			},
		}
	}

	items, err := mb.mgr.Preflight(ctx, rec)
	if err != nil {
		return err
	}
	hasErr := false
	for i := range items {
		items[i].Detail = presentation.Diagnostic(items[i].Detail)
	}
	for _, it := range items {
		if it.Status == "error" {
			hasErr = true
		}
	}
	if cfg.JSON {
		if err := writeJSON(rt.Stdout, items); err != nil {
			return err
		}
	} else {
		tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "CHECK\tSTATUS\tDETAIL")
		for _, it := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", it.Check, strings.ToUpper(it.Status), presentation.Diagnostic(it.Detail))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if hasErr {
		return errors.New("preflight checks reported errors")
	}
	return nil
}

func cmdEnv(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	certID, err := resolveSingleCertID(lc.Cfg, rest)
	if err != nil {
		return err
	}
	mb, err := openManager(ctx, lc, rt, false, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	rec, err := mb.mgr.GetCertificateRecord(ctx, certID)
	if err != nil {
		return err
	}
	files := mb.exporter.PredictFiles(rec)
	fmt.Fprint(rt.Stdout, FormatCertExports(rec, files))
	return nil
}

func cmdExport(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	certID, err := resolveSingleCertID(lc.Cfg, rest)
	if err != nil {
		return err
	}
	mb, err := openManager(ctx, lc, rt, false, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	rec, err := mb.mgr.GetCertificateRecord(ctx, certID)
	if err != nil {
		return err
	}
	var files PublishedFiles
	err = mb.mgr.WithPublishedBundle(ctx, certID, rec.CurrentGeneration, rec.CurrentInfo.SHA256Fingerprint, true, "cli", func(ctx context.Context, bundle fastcert.CertificateBundle) error {
		var publishErr error
		files, publishErr = mb.exporter.Export(ctx, rec.ID, primaryTargetFromBundle(bundle, rec.ID), bundle)
		return publishErr
	})
	if err != nil {
		return err
	}
	if lc.Cfg.JSON {
		return writeJSON(rt.Stdout, files)
	}
	if lc.Cfg.ExportEnv {
		fmt.Fprint(rt.Stdout, FormatCertExports(rec, files))
		return nil
	}
	fmt.Fprintf(rt.Stdout, "Exported %q (%s layout):\n  Cert: %s\n  Key:  %s\n", rec.ID, files.Layout, files.CertPath, files.KeyPath)
	return nil
}

func cmdVersions(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	certID, err := resolveSingleCertID(lc.Cfg, rest)
	if err != nil {
		return err
	}
	mb, err := openManager(ctx, lc, rt, false, true)
	if err != nil {
		return err
	}
	defer mb.Close()

	if _, err := mb.mgr.GetCertificateRecord(ctx, certID); err != nil {
		return err
	}
	versions, err := mb.mgr.ListBundleVersions(ctx, certID)
	if err != nil {
		return err
	}
	if lc.Cfg.JSON {
		views := make([]presentation.BundleVersion, 0, len(versions))
		for _, v := range versions {
			views = append(views, presentation.BundleVersionRecord(v))
		}
		return writeJSON(rt.Stdout, views)
	}
	if len(versions) == 0 {
		fmt.Fprintf(rt.Stdout, "No archived bundle versions found for %q.\n", certID)
		return nil
	}
	tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "GEN\tCURRENT\tADOPTED\tEXPIRES\tFINGERPRINT")
	for _, v := range versions {
		cur := ""
		if v.Current {
			cur = "*"
		}
		exp := "-"
		if !v.Info.NotAfter.IsZero() {
			exp = v.Info.NotAfter.UTC().Format("2006-01-02")
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n",
			v.Generation, cur, v.AdoptedAt.UTC().Format(time.RFC3339), exp, v.Info.SHA256Fingerprint)
	}
	return tw.Flush()
}

func cmdRollback(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	var certID, rawGen string
	switch len(rest) {
	case 2:
		certID, rawGen = strings.TrimSpace(rest[0]), strings.TrimSpace(rest[1])
	case 1:
		var err error
		certID, err = resolveSingleCertID(lc.Cfg, nil)
		if err != nil {
			return errors.New("usage: fastcert rollback <id> <generation>")
		}
		rawGen = strings.TrimSpace(rest[0])
	default:
		return errors.New("usage: fastcert rollback <id> <generation>")
	}
	gen, err := strconv.ParseUint(rawGen, 10, 64)
	if err != nil || gen == 0 {
		return fmt.Errorf("invalid generation %q (expected positive integer)", rawGen)
	}
	mb, err := openManager(ctx, lc, rt, false, false)
	if err != nil {
		return err
	}
	defer mb.Close()

	updated, err := mb.mgr.RollbackBundleVersion(ctx, certID, gen, fastcert.RollbackOptions{Actor: "cli"})
	if err != nil {
		return err
	}
	files, ok := mb.exporter.LastFiles(certID)
	if !ok {
		files = mb.exporter.PredictFiles(updated)
	}
	if lc.Cfg.JSON {
		return writeJSON(rt.Stdout, map[string]any{
			"record":            presentation.CertificateRecord(updated),
			"source_generation": gen,
			"files":             files,
		})
	}
	if lc.Cfg.ExportEnv {
		fmt.Fprint(rt.Stdout, FormatCertExports(updated, files))
		return nil
	}
	fmt.Fprintf(rt.Stdout, "Rolled back %q from generation %d -> %d (%s layout):\n  Cert: %s\n  Key:  %s\n",
		updated.ID, gen, updated.CurrentGeneration, files.Layout, files.CertPath, files.KeyPath)
	return nil
}

func cmdReset(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	certID, err := resolveSingleCertID(lc.Cfg, rest)
	if err != nil {
		return err
	}
	mb, err := openManager(ctx, lc, rt, false, false)
	if err != nil {
		return err
	}
	defer mb.Close()

	// Capture the desired current operation before mutating; the domain method
	// compares this identity under the certificate fence.
	rec, err := mb.mgr.GetCertificateRecord(ctx, certID)
	if err != nil {
		return err
	}
	if err := mb.mgr.ResetOperation(ctx, certID, rec.LastOperationID); err != nil {
		return err
	}
	if lc.Cfg.JSON {
		return writeJSON(rt.Stdout, map[string]any{"cert_id": certID, "reset": true})
	}
	fmt.Fprintf(rt.Stdout, "Reset certificate %q operation state.\n", certID)
	return nil
}
