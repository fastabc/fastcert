package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
)

// ShellQuote wraps s in strict POSIX single quotes so it is safe to pass to `eval`.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// FormatCertExports formats shell export statements for a certificate and its exported files.
func FormatCertExports(rec fastcert.CertificateRecord, files PublishedFiles) string {
	var b strings.Builder
	writeKV := func(k, v string) {
		if v == "" {
			fmt.Fprintf(&b, "unset %s\n", k)
			return
		}
		fmt.Fprintf(&b, "export %s=%s\n", k, ShellQuote(v))
	}
	writeKV("FASTCERT_CERT_ID", rec.ID)
	writeKV("FASTCERT_PRIMARY", primaryTargetFromRecord(rec))
	domains, ips := recordExportTargets(rec)
	writeKV("FASTCERT_DOMAINS", strings.Join(domains, ","))
	writeKV("FASTCERT_IPS", strings.Join(ips, ","))
	writeKV("FASTCERT_LAYOUT", files.Layout)
	writeKV("FASTCERT_CERT_DIR", files.Dir)
	writeKV("FASTCERT_CERT", files.CertPath)
	writeKV("FASTCERT_FULLCHAIN", files.CertPath)
	writeKV("FASTCERT_KEY", files.KeyPath)
	writeKV("FASTCERT_ISSUER_CERT", files.IssuerPath)
	writeKV("FASTCERT_LEAF_CERT", files.LeafPath)
	writeKV("FASTCERT_META_FILE", files.MetaPath)
	generation, notAfter := "", ""
	if rec.CurrentGeneration > 0 {
		generation = strconv.FormatUint(rec.CurrentGeneration, 10)
	}
	if !rec.CurrentInfo.NotAfter.IsZero() {
		notAfter = rec.CurrentInfo.NotAfter.UTC().Format(time.RFC3339)
	}
	writeKV("FASTCERT_GENERATION", generation)
	writeKV("FASTCERT_FINGERPRINT", rec.CurrentInfo.SHA256Fingerprint)
	writeKV("FASTCERT_NOT_AFTER", notAfter)
	return b.String()
}

// FormatProviderEnvTemplate generates a ready-to-edit .env / shell `export` template
// for a DNS-01 provider descriptor.
func FormatProviderEnvTemplate(desc fastcert.DNSProviderDescriptor, idx *dnsEnvIndex) string {
	var b strings.Builder
	title := desc.DisplayName
	if title == "" {
		title = desc.Name
	}
	fmt.Fprintf(&b, "# FastCert DNS-01 environment variables for %s (%s)\n", title, desc.Name)
	if len(desc.Aliases) > 0 {
		fmt.Fprintf(&b, "# Provider aliases: %s\n", strings.Join(desc.Aliases, ", "))
	}
	fmt.Fprintf(&b, "# Usage: fastcert dns env %s >> .env\n\n", desc.Name)
	fmt.Fprintf(&b, "export FASTCERT_DNS__PROVIDER=%s\n", ShellQuote(desc.Name))

	if len(desc.Fields) == 0 {
		b.WriteString("# This provider requires no API credentials.\n")
		return b.String()
	}
	pUpper := strings.ToUpper(strings.ReplaceAll(desc.Name, "-", "_"))
	for _, f := range desc.Fields {
		envVar := f.EnvFallback
		if envVar == "" {
			envVar = "FASTCERT_" + pUpper + "_" + strings.ToUpper(f.Key)
		}
		req := "optional"
		if f.Required {
			req = "required"
		}
		if f.Secret {
			req += ", secret"
		}
		fmt.Fprintf(&b, "\n# %s (%s)\n", f.Label, req)
		if idx != nil {
			var others []string
			for _, a := range idx.AliasesFor(desc.Name, f.Key) {
				if a != envVar {
					others = append(others, a)
				}
			}
			if len(others) > 0 {
				fmt.Fprintf(&b, "# Also recognized: %s\n", strings.Join(others, ", "))
			}
		}
		placeholder := f.Placeholder
		if placeholder == "" {
			placeholder = "<" + f.Key + ">"
		}
		if f.Required {
			fmt.Fprintf(&b, "export %s=%s\n", envVar, ShellQuote(placeholder))
		} else {
			fmt.Fprintf(&b, "# export %s=%s\n", envVar, ShellQuote(placeholder))
		}
	}
	return b.String()
}
