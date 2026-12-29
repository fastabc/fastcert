package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
)

// CLIConfig is the unified strongly-typed configuration assembled by fastconf
// from optional config files, .env files (including `export KEY=VALUE`),
// process environment variables, and explicit CLI flags.
type CLIConfig struct {
	Path             string                       `json:"path" default:".fastcert" desc:"State and certificate root directory"`
	Out              string                       `json:"out" desc:"Certificate output directory (defaults to path)"`
	Layout           string                       `json:"layout" default:"lego" fc:"oneof=lego|flat|versioned" desc:"Certificate export layout (lego, flat, versioned)"`
	CA               string                       `json:"ca" default:"letsencrypt" desc:"ACME CA preset (letsencrypt, staging, zerossl, google, buypass, selfsigned, custom)"`
	Server           string                       `json:"server" desc:"Custom ACME directory URL (overrides ca)"`
	Email            string                       `json:"email" desc:"ACME account contact email"`
	ID               string                       `json:"id" desc:"Certificate record ID (auto-derived from primary domain/IP when empty)"`
	Domains          []string                     `json:"domains" desc:"Certificate DNS SANs (repeat -d or comma-separated)"`
	IPs              []string                     `json:"ips" desc:"Certificate public IP SANs"`
	KeyType          string                       `json:"key_type" default:"ec256" desc:"Leaf private key type (ec256, ec384, rsa2048)"`
	Profile          string                       `json:"profile" default:"auto" desc:"ACME issuance profile (auto, shortlived, tlsserver)"`
	Days             int                          `json:"days" default:"30" fc:"min=1,max=365" desc:"Renewal lead window in days"`
	Challenge        string                       `json:"challenge" desc:"Explicit challenge type (dns-01, http-01, tls-alpn-01)"`
	HTTP             bool                         `json:"http" desc:"Enable standalone HTTP-01 challenge server"`
	HTTPPort         string                       `json:"http_port" default:":80" desc:"Standalone HTTP-01 listen address"`
	TLS              bool                         `json:"tls" desc:"Enable standalone TLS-ALPN-01 challenge server"`
	TLSPort          string                       `json:"tls_port" default:":443" desc:"Standalone TLS-ALPN-01 listen address"`
	DNS              DNSCLIConfig                 `json:"dns"`
	EAB              EABCLIConfig                 `json:"eab"`
	NetworkStack     string                       `json:"network_stack" default:"auto" fc:"oneof=auto|ipv4_prefer|ipv4_only|ipv6_only" desc:"Outbound IP stack preference"`
	CARoot           string                       `json:"ca_root" desc:"Custom CA root certificate PEM file for ACME HTTPS connections"`
	AllowLoopbackCA  bool                         `json:"allow_loopback_ca" desc:"Permit loopback ACME directory endpoints (local testing)"`
	AllowPlainHTTPCA bool                         `json:"allow_plain_http_ca" desc:"Permit plain HTTP ACME endpoints (local testing)"`
	AllowLoopbackDNS bool                         `json:"allow_loopback_dns" desc:"Permit loopback DNS resolvers/NS checks (local testing)"`
	StateKeyEnv      string                       `json:"state_key_env" desc:"Environment variable containing 32-byte hex/base64 state store encryption key"`
	StateKeyFile     string                       `json:"state_key_file" desc:"Path to 0600 file containing 32-byte raw/hex/base64 state store encryption key"`
	StateKeyRingDir  string                       `json:"state_keyring_dir" desc:"Directory managed by fastkit/cryptox FileKeyRing for rotatable state encryption"`
	StateKeyScope    string                       `json:"state_key_scope" default:"fastcert/cli" desc:"AEAD encryption scope for encrypted state store"`
	DNSCreds         map[string]map[string]string `json:"dns_creds" desc:"Per-provider DNS-01 credentials populated from env/.env/config"`
	Force            bool                         `json:"force" desc:"Force issuance or renewal even when not due"`
	ExportEnv        bool                         `json:"export_env" desc:"Print shell export FASTCERT_* variables after issuance/renewal"`
	JSON             bool                         `json:"json" desc:"Emit machine-readable JSON output"`
	Quiet            bool                         `json:"quiet" desc:"Suppress live progress logs on stderr"`
}

// DNSCLIConfig holds DNS-01 challenge options.
type DNSCLIConfig struct {
	Provider        string        `json:"provider" desc:"DNS-01 provider name or alias (e.g. cloudflare, alidns, route53, manual)"`
	CredentialID    string        `json:"credential_id" desc:"Stored DNS credential record ID in local state store"`
	Zone            string        `json:"zone" desc:"Authoritative DNS zone; omit only when the provider supports discovery or has a fixed zone"`
	CNAMETarget     string        `json:"cname_target" desc:"Delegated _acme-challenge CNAME target"`
	PropagationMode string        `json:"propagation_mode" default:"authoritative_only" fc:"oneof=authoritative_only|authoritative_and_recursive|delay_only" desc:"DNS-01 TXT propagation check mode"`
	Resolvers       []string      `json:"resolvers" desc:"Custom recursive DNS resolvers (host or host:port)"`
	Timeout         time.Duration `json:"timeout" default:"120s" desc:"DNS-01 propagation timeout"`
	Interval        time.Duration `json:"interval" default:"2s" desc:"DNS-01 propagation polling interval"`
	Delay           time.Duration `json:"delay" default:"15s" desc:"Static wait duration for delay_only mode"`
}

// EABCLIConfig holds ACME External Account Binding inputs.
type EABCLIConfig struct {
	KID     string `json:"kid" desc:"ACME External Account Binding key identifier"`
	HMACKey string `json:"hmac_key" fc:"secret" desc:"ACME External Account Binding base64url HMAC key"`
}

// resolveCA maps user-friendly CA presets and --server to fastcert's CA & CustomDirectoryURL.
func resolveCA(caPreset, serverURL string) (string, string, error) {
	if s := strings.TrimSpace(serverURL); s != "" {
		return fastcert.CACustom, s, nil
	}
	switch strings.ToLower(strings.TrimSpace(caPreset)) {
	case "", "letsencrypt", "le", "prod", "production":
		return fastcert.CALetsEncrypt, "", nil
	case "letsencrypt_staging", "letsencrypt-staging", "staging", "le-staging":
		return fastcert.CALetsEncryptStaging, "", nil
	case "zerossl":
		return fastcert.CACustom, "https://acme.zerossl.com/v2/DV90", nil
	case "google", "gts":
		return fastcert.CACustom, "https://dv.acme-v02.api.pki.goog/directory", nil
	case "google-staging", "gts-staging":
		return fastcert.CACustom, "https://dv.acme-v02.test-api.pki.goog/directory", nil
	case "buypass":
		return fastcert.CACustom, "https://api.buypass.com/acme/directory", nil
	case "buypass-staging":
		return fastcert.CACustom, "https://api.test4.buypass.no/acme/directory", nil
	case "selfsigned", "self-signed":
		return fastcert.CASelfSigned, "", nil
	case "custom":
		return "", "", errors.New("--server is required when --ca=custom")
	default:
		if strings.HasPrefix(caPreset, "http://") || strings.HasPrefix(caPreset, "https://") {
			return fastcert.CACustom, caPreset, nil
		}
		return "", "", fmt.Errorf("unsupported --ca %q (use letsencrypt, staging, zerossl, google, buypass, selfsigned, or --server URL)", caPreset)
	}
}

func normalizeKeyType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "ec256", "p256", "ecdsa256":
		return fastcert.KeyTypeEC256, nil
	case "ec384", "p384", "ecdsa384":
		return fastcert.KeyTypeEC384, nil
	case "rsa2048", "rsa":
		return fastcert.KeyTypeRSA2048, nil
	default:
		return "", fmt.Errorf("unsupported --key-type %q (supported: ec256, ec384, rsa2048)", raw)
	}
}
