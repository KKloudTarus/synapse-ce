package main

import (
	"errors"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// startupSettingsError runs the configuration checks that come straight after config.Load, in order.
// Setting syntax goes first: Load keeps the default for a value it cannot parse, so a dependency check
// that reads such a setting would otherwise report the default's consequence and hide the typo. A
// malformed value wraps config.ErrMalformedSetting and names each variable and its accepted syntax, never
// the value.
func startupSettingsError(cfg config.Config) error {
	if err := cfg.ValidateSettingSyntax(); err != nil {
		return err
	}
	if cfg.CSPMEnabled && !cfg.FleetAssetsEnabled {
		return errors.New("SYNAPSE_CSPM_ENABLED requires SYNAPSE_FLEET_ASSETS_ENABLED=true")
	}
	if cfg.CSPMEnabled && len(cfg.CSPMProviders) == 0 {
		return errors.New("SYNAPSE_CSPM_ENABLED requires SYNAPSE_CSPM_PROVIDERS")
	}
	return nil
}
