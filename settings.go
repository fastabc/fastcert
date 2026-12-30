package fastcert

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/fastabc/fastkit/cryptox"
)

const (
	settingsRecordID        = "default"
	initialSettingsVersion  = "settings-initial"
	maxRecursiveNameservers = 8
)

// Settings stores platform-wide ACME and DNS-01 defaults.
type Settings struct {
	ConfigVersion             string             `json:"config_version,omitempty"`
	DefaultCA                 string             `json:"default_ca,omitempty"`
	DefaultEmail              string             `json:"default_email,omitempty"`
	DefaultKeyType            string             `json:"default_key_type,omitempty"`
	DefaultAutoRenew          *bool              `json:"default_auto_renew,omitempty"`
	DefaultRenewBeforeSeconds int64              `json:"default_renew_before_seconds,omitempty"`
	NetworkStack              NetworkStack       `json:"network_stack,omitempty"`
	PropagationMode           DNSPropagationMode `json:"propagation_mode,omitempty"`
	PropagationTimeoutSeconds int                `json:"propagation_timeout_seconds,omitempty"`
	PollingIntervalSeconds    int                `json:"polling_interval_seconds,omitempty"`
	PropagationDelaySeconds   int                `json:"propagation_delay_seconds,omitempty"`
	RecursiveNameservers      []string           `json:"recursive_nameservers,omitempty"`
	History                   HistoryConfig      `json:"history,omitempty"`
	DefaultEAB                EABConfig          `json:"default_eab,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

// DefaultSettings returns conservative built-in defaults.
func DefaultSettings() Settings {
	return Settings{
		DefaultCA:                 CALetsEncrypt,
		DefaultKeyType:            KeyTypeEC256,
		DefaultAutoRenew:          boolPtr(true),
		DefaultRenewBeforeSeconds: 0,
		NetworkStack:              NetworkStackAuto,
		PropagationMode:           DNSPropagationAuthoritativeOnly,
		PropagationTimeoutSeconds: 120,
		PollingIntervalSeconds:    2,
		PropagationDelaySeconds:   15,
		History: HistoryConfig{
			RetainDays:        30,
			MaxOperations:     50,
			MaxBundleVersions: DefaultMaxBundleVersions,
		},
	}
}

// GetSettings loads stored settings merged with defaults.
func (m *Manager) GetSettings(ctx context.Context) (Settings, error) {
	return readSettings(ctx, m.ledgerFor(ctx))
}

func readSettings(ctx context.Context, store ledgerReader) (Settings, error) {
	def := DefaultSettings()
	def.ConfigVersion = initialSettingsVersion
	var saved Settings
	err := getJSON(ctx, store, CollSettings, settingsRecordID, &saved)
	if errors.Is(err, ErrNotFound) {
		return def, nil
	}
	if err != nil {
		return Settings{}, err
	}
	// The initial sentinel represents absence only. A persisted row without its
	// own revision cannot participate in conditional writes; never invent one.
	if strings.TrimSpace(saved.ConfigVersion) == "" || saved.ConfigVersion == initialSettingsVersion {
		return Settings{}, &DiagnosticError{Detail: "stored settings have no valid config_version"}
	}
	saved, err = normalizeSettingsSpec(saved)
	if err != nil || !validEAB(saved.DefaultEAB) {
		return Settings{}, &DiagnosticError{Detail: "stored settings are invalid"}
	}
	return mergeSettings(saved, def), nil
}

func mergeSettings(saved, def Settings) Settings {
	if saved.DefaultCA == "" {
		saved.DefaultCA = def.DefaultCA
	}
	if saved.DefaultKeyType == "" {
		saved.DefaultKeyType = def.DefaultKeyType
	}
	if saved.DefaultAutoRenew == nil && def.DefaultAutoRenew != nil {
		saved.DefaultAutoRenew = boolPtr(*def.DefaultAutoRenew)
	}
	if saved.DefaultRenewBeforeSeconds == 0 {
		saved.DefaultRenewBeforeSeconds = def.DefaultRenewBeforeSeconds
	}
	if saved.NetworkStack == "" {
		saved.NetworkStack = def.NetworkStack
	}
	if saved.PropagationMode == "" {
		saved.PropagationMode = def.PropagationMode
	}
	if saved.PropagationTimeoutSeconds == 0 {
		saved.PropagationTimeoutSeconds = def.PropagationTimeoutSeconds
	}
	if saved.PollingIntervalSeconds == 0 {
		saved.PollingIntervalSeconds = def.PollingIntervalSeconds
	}
	if saved.PropagationDelaySeconds == 0 {
		saved.PropagationDelaySeconds = def.PropagationDelaySeconds
	}
	if saved.History.RetainDays == 0 {
		saved.History.RetainDays = def.History.RetainDays
	}
	if saved.History.MaxOperations == 0 {
		saved.History.MaxOperations = def.History.MaxOperations
	}
	if saved.History.MaxBundleVersions == 0 {
		saved.History.MaxBundleVersions = def.History.MaxBundleVersions
	}
	return saved
}

// InitializeSettings creates platform defaults exactly once, including when the
// seed equals the built-in defaults. An existing record always wins: startup
// on another host cannot reset operator settings or EAB credentials. It returns
// the effective settings and whether this call committed the initial record.
func (m *Manager) InitializeSettings(ctx context.Context, seed Settings) (effective Settings, created bool, err error) {
	err = m.withTx(ctx, func(tx *storeTx) error {
		old, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		// The sentinel is exclusively an absent row; readSettings rejects it on disk.
		if old.ConfigVersion != initialSettingsVersion {
			effective, created = old, false
			return nil
		}
		s, err := normalizeSettingsSpec(seed)
		if err != nil {
			return err
		}
		if err := m.checkSettingsPolicy(s); err != nil {
			return err
		}
		if !validEAB(s.DefaultEAB) {
			return fmt.Errorf("%w: incomplete default EAB credentials", ErrValidation)
		}
		s.ConfigVersion, err = cryptox.RandomID("cfg_")
		if err != nil {
			return err
		}
		// Persist the caller's spec like updateSettings, so later built-in
		// default changes still apply to fields the seed left unset.
		effective, created = mergeSettings(s, DefaultSettings()), true
		return putJSON(ctx, tx, CollSettings, settingsRecordID, s)
	})
	if err != nil {
		return Settings{}, false, err
	}
	return effective, created, nil
}

// UpdateSettings validates and persists platform-wide settings.
func (m *Manager) UpdateSettings(ctx context.Context, s Settings) (Settings, error) {
	return m.UpdateSettingsWithEAB(ctx, s, &s.DefaultEAB)
}

// UpdateSettingsWithEAB changes defaults and the optional EAB replacement atomically.
// A nil replacement retains credentials; a pointer to an empty value clears them.
func (m *Manager) UpdateSettingsWithEAB(ctx context.Context, s Settings, eab *EABConfig) (Settings, error) {
	return m.updateSettings(ctx, s, eab, nil)
}

// UpdateSettingsConditional atomically updates settings only at the expected config version.
func (m *Manager) UpdateSettingsConditional(ctx context.Context, s Settings, eab *EABConfig, expectedVersion string) (Settings, error) {
	return m.updateSettings(ctx, s, eab, &expectedVersion)
}

// normalizeSettingsSpec validates what a caller supplied before zero-value defaults
// are applied. Custom is a selector, not a default URL: every certificate using
// it (including one inheriting it) still has to supply its own directory.
func normalizeSettingsSpec(s Settings) (Settings, error) {
	if s.DefaultCA != "" {
		s.DefaultCA = normalizeCAName(s.DefaultCA)
		if !supportedCA(s.DefaultCA) {
			return Settings{}, &DiagnosticError{Detail: "unsupported default_ca", Err: ErrValidation}
		}
	}
	if s.DefaultKeyType != "" {
		s.DefaultKeyType = strings.ToLower(strings.TrimSpace(s.DefaultKeyType))
		switch s.DefaultKeyType {
		case KeyTypeEC256, KeyTypeEC384, KeyTypeRSA2048:
		default:
			return Settings{}, &DiagnosticError{Detail: "unsupported default_key_type", Err: ErrValidation}
		}
	}
	if s.DefaultRenewBeforeSeconds < 0 || s.DefaultRenewBeforeSeconds > math.MaxInt64/int64(time.Second) {
		return Settings{}, &DiagnosticError{Detail: "default_renew_before_seconds must be a non-negative duration in whole seconds", Err: ErrValidation}
	}
	for _, field := range []struct {
		name    string
		seconds int
	}{
		{"propagation_timeout_seconds", s.PropagationTimeoutSeconds},
		{"polling_interval_seconds", s.PollingIntervalSeconds},
		{"propagation_delay_seconds", s.PropagationDelaySeconds},
	} {
		if field.seconds < 0 || int64(field.seconds) > math.MaxInt64/int64(time.Second) {
			return Settings{}, &DiagnosticError{Detail: field.name + " must be a non-negative duration in whole seconds", Err: ErrValidation}
		}
	}
	if s.NetworkStack != "" {
		norm, ok := NormalizeNetworkStack(string(s.NetworkStack))
		if !ok {
			return Settings{}, &DiagnosticError{Detail: "invalid network_stack", Err: ErrValidation}
		}
		s.NetworkStack = norm
	}
	if s.PropagationMode != "" {
		norm, ok := NormalizeDNSPropagationMode(string(s.PropagationMode))
		if !ok {
			return Settings{}, &DiagnosticError{Detail: "invalid propagation_mode", Err: ErrValidation}
		}
		s.PropagationMode = norm
	}
	if s.History.RetainDays < 0 || int64(s.History.RetainDays) > math.MaxInt64/int64(24*time.Hour) {
		return Settings{}, &DiagnosticError{Detail: "invalid history.retain_days", Err: ErrValidation}
	}
	if s.History.MaxOperations < 0 {
		return Settings{}, &DiagnosticError{Detail: "invalid history.max_operations_per_cert", Err: ErrValidation}
	}
	if s.History.MaxBundleVersions < 0 {
		return Settings{}, &DiagnosticError{Detail: "invalid history.max_bundle_versions", Err: ErrValidation}
	}
	resolvers, err := normalizeRecursiveNameservers(s.RecursiveNameservers)
	if err != nil {
		return Settings{}, err
	}
	s.RecursiveNameservers = resolvers
	return s, nil
}

func normalizeRecursiveNameservers(raw []string) ([]string, error) {
	if len(raw) > maxRecursiveNameservers {
		return nil, &DiagnosticError{Detail: "recursive_nameservers exceeds maximum of 8 entries", Err: ErrValidation}
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		host, port := s, "53"
		if h, p, err := net.SplitHostPort(s); err == nil {
			host, port = h, p
		}
		pNum, err := strconv.Atoi(port)
		if err != nil || pNum < 1 || pNum > 65535 {
			return nil, &DiagnosticError{Detail: "recursive_nameservers contains an invalid port", Err: ErrValidation}
		}
		host = strings.Trim(host, "[]")
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return nil, &DiagnosticError{Detail: "recursive_nameservers contains an invalid or disallowed IP address", Err: ErrValidation}
		}
		canonical := net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(pNum))
		if _, dup := seen[canonical]; !dup {
			seen[canonical] = struct{}{}
			out = append(out, canonical)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (m *Manager) checkSettingsPolicy(s Settings) error {
	allowLoopback := m.allowLoopback || m.ssrfPolicy.AllowLoopback
	for _, ep := range s.RecursiveNameservers {
		host, port, err := net.SplitHostPort(ep)
		if err != nil {
			return &DiagnosticError{Detail: "recursive_nameservers contains an invalid endpoint", Err: ErrValidation}
		}
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return &DiagnosticError{Detail: "recursive_nameservers contains an invalid IP address", Err: ErrValidation}
		}
		if !allowLoopback && (ip.IsLoopback() || port != "53") {
			return &DiagnosticError{Detail: "recursive_nameservers must use non-loopback IP and DNS port 53", Err: ErrValidation}
		}
	}
	return nil
}

func (m *Manager) updateSettings(ctx context.Context, s Settings, eab *EABConfig, expected *string) (Settings, error) {
	s, err := normalizeSettingsSpec(s)
	if err != nil {
		return Settings{}, err
	}
	if err := m.checkSettingsPolicy(s); err != nil {
		return Settings{}, err
	}
	version, err := cryptox.RandomID("cfg_")
	if err != nil {
		return Settings{}, err
	}
	var changed bool
	if err := m.withTx(ctx, func(tx *storeTx) error {
		changed = false
		old, err := readSettings(ctx, tx)
		if err != nil {
			return err
		}
		if expected != nil && (*expected == "" || old.ConfigVersion != *expected) {
			return ErrPreconditionFailed
		}
		if eab == nil {
			s.DefaultEAB = old.DefaultEAB
		} else {
			s.DefaultEAB = *eab
		}
		if !validEAB(s.DefaultEAB) {
			return fmt.Errorf("%w: incomplete default EAB credentials", ErrValidation)
		}
		// Preserve the version when the effective settings are unchanged.
		// CLI/host reapplication of defaults must not invalidate operators'
		// edits or deployable candidates.
		s.ConfigVersion = old.ConfigVersion
		if reflect.DeepEqual(mergeSettings(s, DefaultSettings()), old) {
			s = old
			return nil
		}
		s.ConfigVersion = version
		changed = true
		return putJSON(ctx, tx, CollSettings, settingsRecordID, s)
	}); err != nil {
		return Settings{}, err
	}
	if changed {
		m.broker.PublishEvent(ControlEvent{Kind: "cert.settings.updated", Resource: "cert", Timestamp: m.now()})
	}
	return mergeSettings(s, DefaultSettings()), nil
}
