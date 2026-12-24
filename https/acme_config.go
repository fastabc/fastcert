package https

// ACMEConfig describes ACME issuance for the configured DNS allowlist, never client-supplied SNI.
type ACMEConfig struct {
	DNSZone            string `json:"dns_zone,omitempty"`
	Email              string `json:"email"`
	AcceptTerms        bool   `json:"accept_terms"`
	StateDir           string `json:"state_dir"`
	SealKeyFile        string `json:"seal_key_file"`
	Challenge          string `json:"challenge,omitempty"`
	HTTPListen         string `json:"http_listen,omitempty"`
	DirectoryURL       string `json:"directory_url,omitempty"`
	DirectoryCAFile    string `json:"directory_ca_file,omitempty"`
	DNSProvider        string `json:"dns_provider,omitempty"`
	DNSCredentialsFile string `json:"dns_credentials_file,omitempty"`
}
