package fastcert

import (
	"context"
	"errors"
	"fmt"
	"github.com/fastabc/fastkit/cryptox"
	"math"
	"reflect"
	"time"
)

const settingsRecordID = "default"

// Settings stores platform-wide ACME and DNS-01 defaults.
type Settings struct {
	ConfigVersion             string             `json:"config_version,omitempty"`
	DefaultCA                 string             `json:"default_ca,omitempty"`
	DefaultEmail              string             `json:"default_email,omitempty"`
	NetworkStack              NetworkStack       `json:"network_stack,omitempty"`
	PropagationMode           DNSPropagationMode `json:"propagation_mode,omitempty"`
	PropagationTimeoutSeconds int                `json:"propagation_timeout_seconds,omitempty"`
	PollingIntervalSeconds    int                `json:"polling_interval_seconds,omitempty"`
	PropagationDelaySeconds   int                `json:"propagation_delay_seconds,omitempty"`
	RecursiveNameservers      []string           `json:"recursive_nameservers,omitempty"`
	History                   HistoryConfig      `json:"history,omitempty"`
	DefaultEAB                EABConfig          `json:"default_eab,omitempty"`
}

// DefaultSettings returns conservative built-in defaults.
func DefaultSettings() Settings {
	return Settings{
		DefaultCA:                 CALetsEncrypt,
		NetworkStack:              NetworkStackAuto,
		PropagationMode:           DNSPropagationAuthoritativeOnly,
		PropagationTimeoutSeconds: 120,
		PollingIntervalSeconds:    2,
		PropagationDelaySeconds:   15,
		History: HistoryConfig{
			RetainDays: 30,
			MaxRuns:    50,
		},
	}
}

// GetSettings loads stored settings merged with defaults.
func (m *Manager) GetSettings(ctx context.Context) (Settings, error) {
	return readSettings(ctx, m.store)
}

func readSettings(ctx context.Context, store Store) (Settings, error) {
	def := DefaultSettings()
	def.ConfigVersion = "settings-initial"
	var saved Settings
	err := getJSON(ctx, store, CollSettings, settingsRecordID, &saved)
	if errors.Is(err, ErrNotFound) {
		return def, nil
	}
	if err != nil {
		return Settings{}, err
	}
	return mergeSettings(saved, def), nil
}

func mergeSettings(saved, def Settings) Settings {
	if saved.ConfigVersion == "" {
		saved.ConfigVersion = "settings-legacy"
	}
	if saved.DefaultCA == "" {
		saved.DefaultCA = def.DefaultCA
	}
	if saved.NetworkStack == "" {
		saved.NetworkStack = def.NetworkStack
	}
	if saved.PropagationMode == "" {
		saved.PropagationMode = def.PropagationMode
	}
	if saved.PropagationTimeoutSeconds <= 0 {
		saved.PropagationTimeoutSeconds = def.PropagationTimeoutSeconds
	}
	if saved.PollingIntervalSeconds <= 0 {
		saved.PollingIntervalSeconds = def.PollingIntervalSeconds
	}
	if saved.PropagationDelaySeconds <= 0 {
		saved.PropagationDelaySeconds = def.PropagationDelaySeconds
	}
	if saved.History.RetainDays <= 0 {
		saved.History.RetainDays = def.History.RetainDays
	}
	if saved.History.MaxRuns <= 0 {
		saved.History.MaxRuns = def.History.MaxRuns
	}
	return saved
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

func (m *Manager) updateSettings(ctx context.Context, s Settings, eab *EABConfig, expected *string) (Settings, error) {
	if s.NetworkStack != "" {
		norm, ok := NormalizeNetworkStack(string(s.NetworkStack))
		if !ok {
			return Settings{}, fmt.Errorf("%w: invalid network_stack %q", ErrValidation, s.NetworkStack)
		}
		s.NetworkStack = norm
	}
	if s.PropagationMode != "" {
		norm, ok := NormalizeDNSPropagationMode(string(s.PropagationMode))
		if !ok {
			return Settings{}, fmt.Errorf("%w: invalid propagation_mode %q", ErrValidation, s.PropagationMode)
		}
		s.PropagationMode = norm
	}
	if s.History.RetainDays < 0 || int64(s.History.RetainDays) > math.MaxInt64/int64(24*time.Hour) || s.History.MaxRuns < 0 {
		return Settings{}, fmt.Errorf("%w: invalid history retention", ErrValidation)
	}
	version, err := cryptox.RandomID("cfg_")
	if err != nil {
		return Settings{}, err
	}
	if err := m.store.WithTx(ctx, func(tx Tx) error {
		if err := tx.Fence(ctx, "settings:"+settingsRecordID); err != nil {
			return err
		}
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
		return putJSON(ctx, tx, CollSettings, settingsRecordID, s)
	}); err != nil {
		return Settings{}, err
	}
	return mergeSettings(s, DefaultSettings()), nil
}
