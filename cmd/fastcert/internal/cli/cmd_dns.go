package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/fastabc/fastcert"
)

func cmdDNS(ctx context.Context, lc *loadedConfig, rest []string, rt Runtime) error {
	if len(rest) == 0 {
		return cmdDNSList(lc, rt)
	}
	sub := strings.ToLower(strings.TrimSpace(rest[0]))
	args := rest[1:]
	switch sub {
	case "list", "ls":
		return cmdDNSList(lc, rt)
	case "info", "show":
		if len(args) == 0 {
			return errors.New("usage: fastcert dns info <provider>")
		}
		return cmdDNSInfo(lc, args[0], rt)
	case "env", "export":
		if len(args) == 0 {
			return errors.New("usage: fastcert dns env <provider>")
		}
		return cmdDNSEnv(lc, args[0], rt)
	case "cred", "creds":
		return cmdDNSCred(ctx, lc, args, rt)
	default:
		return fmt.Errorf("unknown dns subcommand %q (use list, info, env, or cred)", sub)
	}
}

func cmdDNSList(lc *loadedConfig, rt Runtime) error {
	descs := allDescriptors()
	if lc.Cfg.JSON {
		return writeJSON(rt.Stdout, descs)
	}
	tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PROVIDER\tDISPLAY NAME\tALIASES\tREQUIRED ENV VARS")
	for _, d := range descs {
		var reqEnvs []string
		for _, f := range d.Fields {
			if f.Required {
				if f.EnvFallback != "" {
					reqEnvs = append(reqEnvs, f.EnvFallback)
				} else {
					reqEnvs = append(reqEnvs, f.Key)
				}
			}
		}
		envStr := strings.Join(reqEnvs, ", ")
		if envStr == "" {
			if len(d.Fields) > 0 {
				envStr = "(SDK default / optional)"
			} else {
				envStr = "-"
			}
		}
		aliases := "-"
		if len(d.Aliases) > 0 {
			aliases = strings.Join(d.Aliases, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.Name, d.DisplayName, aliases, envStr)
	}
	return tw.Flush()
}

func cmdDNSInfo(lc *loadedConfig, provider string, rt Runtime) error {
	_, desc, ok := resolveCanonicalProvider(allDescriptors(), provider)
	if !ok {
		return fmt.Errorf("unknown DNS provider %q (run 'fastcert dns list')", provider)
	}
	if lc.Cfg.JSON {
		return writeJSON(rt.Stdout, map[string]any{
			"descriptor": desc,
			"env_vars":   providerEnvSummary(desc, lc.EnvIndex),
		})
	}
	fmt.Fprintf(rt.Stdout, "Provider:     %s (%s)\n", desc.Name, desc.DisplayName)
	if len(desc.Aliases) > 0 {
		fmt.Fprintf(rt.Stdout, "Aliases:      %s\n", strings.Join(desc.Aliases, ", "))
	}
	switch {
	case desc.AutoZone:
		fmt.Fprintln(rt.Stdout, "DNS Zone:     auto-discovered (optional --dns.zone override)")
	case desc.RequiresZone:
		fmt.Fprintln(rt.Stdout, "DNS Zone:     required (--dns.zone)")
	}
	if len(desc.Fields) == 0 {
		fmt.Fprintln(rt.Stdout, "Credentials:  none (interactive)")
		return nil
	}
	fmt.Fprintln(rt.Stdout, "\nFields:")
	tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  KEY\tREQUIRED\tSECRET\tPRIMARY ENV\tALL RECOGNIZED ENVS")
	for _, f := range desc.Fields {
		allEnvs := lc.EnvIndex.AliasesFor(desc.Name, f.Key)
		fmt.Fprintf(tw, "  %s\t%t\t%t\t%s\t%s\n",
			f.Key, f.Required, f.Secret, f.EnvFallback, strings.Join(allEnvs, ", "))
	}
	return tw.Flush()
}

func providerEnvSummary(desc fastcert.DNSProviderDescriptor, idx *dnsEnvIndex) map[string][]string {
	out := make(map[string][]string, len(desc.Fields))
	for _, f := range desc.Fields {
		out[f.Key] = idx.AliasesFor(desc.Name, f.Key)
	}
	return out
}

func cmdDNSEnv(lc *loadedConfig, provider string, rt Runtime) error {
	_, desc, ok := resolveCanonicalProvider(allDescriptors(), provider)
	if !ok {
		return fmt.Errorf("unknown DNS provider %q (run 'fastcert dns list')", provider)
	}
	fmt.Fprint(rt.Stdout, FormatProviderEnvTemplate(desc, lc.EnvIndex))
	return nil
}

func cmdDNSCred(ctx context.Context, lc *loadedConfig, args []string, rt Runtime) error {
	if len(args) == 0 {
		return errors.New("usage: fastcert dns cred <set|list|rm>")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	mb, err := openManager(ctx, lc, rt, false, action == "list" || action == "ls")
	if err != nil {
		return err
	}
	defer mb.Close()

	rest := args[1:]
	switch action {
	case "list", "ls":
		creds, err := mb.mgr.ListDNSCredentials(ctx)
		if err != nil {
			return err
		}
		if lc.Cfg.JSON {
			return writeJSON(rt.Stdout, creds)
		}
		if len(creds) == 0 {
			fmt.Fprintln(rt.Stdout, "No stored DNS credentials.")
			return nil
		}
		tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tPROVIDER\tFIELDS\tUPDATED")
		for _, c := range creds {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.ID, c.Provider, strings.Join(c.FieldNames, ","), c.UpdatedAt.UTC().Format("2006-01-02"))
		}
		return tw.Flush()

	case "set", "save":
		if len(rest) == 0 {
			return errors.New("usage: fastcert dns cred set <id> --dns <provider> [--dns.cred key=value ...]")
		}
		credID := strings.TrimSpace(rest[0])
		providerName := strings.TrimSpace(lc.Cfg.DNS.Provider)
		if providerName == "" {
			return errors.New("--dns <provider> is required when saving credentials")
		}
		canonical, desc, ok := resolveCanonicalProvider(allDescriptors(), providerName)
		if !ok {
			return fmt.Errorf("unknown DNS provider %q", providerName)
		}
		fields, err := fastcert.NormalizeDNSCredentialLayers(&desc, lc.Cfg.DNSCreds[canonical], lc.CLICreds)
		if err != nil {
			return err
		}
		if err := normalizeProviderCreds(canonical, fields, true); err != nil {
			return err
		}
		saved, err := mb.mgr.UpsertDNSCredential(ctx, fastcert.DNSCredentialRecord{
			ID:       credID,
			Name:     credID,
			Provider: canonical,
			Fields:   fields,
		})
		if err != nil {
			return err
		}
		if lc.Cfg.JSON {
			return writeJSON(rt.Stdout, saved)
		}
		fmt.Fprintf(rt.Stdout, "Saved DNS credential %q for provider %q (fields: %s)\n", saved.ID, saved.Provider, strings.Join(saved.FieldNames, ", "))
		return nil

	case "rm", "delete", "del":
		if len(rest) == 0 {
			return errors.New("usage: fastcert dns cred rm <id>")
		}
		if err := mb.mgr.DeleteDNSCredential(ctx, rest[0]); err != nil {
			return err
		}
		if lc.Cfg.JSON {
			return writeJSON(rt.Stdout, map[string]any{"id": rest[0], "deleted": true})
		}
		fmt.Fprintf(rt.Stdout, "Deleted DNS credential %q\n", rest[0])
		return nil

	default:
		return fmt.Errorf("unknown dns cred action %q (use set, list, or rm)", action)
	}
}
