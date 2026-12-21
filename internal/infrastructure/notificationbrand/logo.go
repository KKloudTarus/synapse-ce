// Package notificationbrand shares the Synapse mark between email and its sandboxed preview.
package notificationbrand

import _ "embed"

const LogoCID = "synapse-logo@synapse.invalid"

// The same small, transparent mark used by the documentation site.
//
//go:embed synapse.png
var logo string

func LogoPNG() []byte { return []byte(logo) }
