package cli

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"text/tabwriter"

	"github.com/fastabc/fastconf"
	"github.com/fastabc/fastconf/schema"
)

func cmdConfig(_ context.Context, lc *loadedConfig, spec *flagSpec, rest []string, rt Runtime) error {
	if len(rest) == 0 {
		return cmdConfigDump(lc, spec, rt)
	}
	sub := strings.ToLower(strings.TrimSpace(rest[0]))
	args := rest[1:]
	switch sub {
	case "dump", "show":
		return cmdConfigDump(lc, spec, rt)
	case "explain":
		path := ""
		if len(args) > 0 {
			path = strings.TrimSpace(args[0])
		}
		return cmdConfigExplain(lc, path, rt)
	case "template", "init", "schema":
		return cmdConfigTemplate(spec, rt)
	default:
		return fmt.Errorf("unknown config subcommand %q (use dump, explain, or template)", sub)
	}
}

func cmdConfigDump(lc *loadedConfig, spec *flagSpec, rt Runtime) error {
	formatStr := strings.ToLower(strings.TrimSpace(spec.format))
	if formatStr == "" {
		if lc.Cfg.JSON {
			formatStr = "json"
		} else {
			formatStr = "yaml"
		}
	}
	var fcFormat fastconf.Format
	switch formatStr {
	case "yaml", "yml":
		fcFormat = fastconf.YAML
	case "json":
		fcFormat = fastconf.JSON
	case "toml":
		fcFormat = fastconf.TOML
	default:
		return fmt.Errorf("unsupported dump --format %q (use yaml, json, or toml)", formatStr)
	}
	var (
		data []byte
		err  error
	)
	if spec.unredacted {
		data, err = lc.State.Unredacted().Dump(fcFormat)
	} else {
		data, err = lc.State.Dump(fcFormat)
	}
	if err != nil {
		return err
	}
	_, err = rt.Stdout.Write(data)
	return err
}

func cmdConfigExplain(lc *loadedConfig, path string, rt Runtime) error {
	if path == "" {
		return fmt.Errorf("usage: fastcert config explain <dotted.path> (e.g. email, layout, dns.provider, dns_creds.cloudflare.api_token)")
	}
	origins := lc.State.Explain(path)
	if lc.Cfg.JSON {
		return writeJSON(rt.Stdout, map[string]any{
			"path":    path,
			"origins": origins,
		})
	}
	if len(origins) == 0 {
		fmt.Fprintf(rt.Stdout, "No provenance entries for %q.\n", path)
		return nil
	}
	tw := tabwriter.NewWriter(rt.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tSOURCE\tVALUE")
	for _, o := range origins {
		fmt.Fprintf(tw, "%s\t%s\t%v\n", o.Source.Kind, o.Source.Path, o.Value)
	}
	return tw.Flush()
}

func cmdConfigTemplate(spec *flagSpec, rt Runtime) error {
	formatStr := strings.ToLower(strings.TrimSpace(spec.format))
	if formatStr == "" {
		formatStr = "env"
	}
	t := reflect.TypeFor[CLIConfig]()
	var (
		data []byte
		err  error
	)
	switch formatStr {
	case "env", "dotenv":
		data, err = schema.ExampleEnv(t, "FASTCERT_", "__")
	case "export", "shell":
		data, err = schema.ExampleEnv(t, "FASTCERT_", "__")
		if err == nil {
			var b strings.Builder
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					b.WriteString(line)
				} else {
					b.WriteString("export ")
					b.WriteString(line)
				}
				b.WriteByte('\n')
			}
			data = []byte(strings.TrimSuffix(b.String(), "\n"))
		}
	case "yaml", "yml":
		data, err = schema.ExampleYAML(t)
	case "jsonschema", "schema", "json":
		data, err = schema.JSONSchema(t)
	default:
		return fmt.Errorf("unsupported template --format %q (use env, export, yaml, or jsonschema)", formatStr)
	}
	if err != nil {
		return err
	}
	_, err = rt.Stdout.Write(data)
	return err
}
