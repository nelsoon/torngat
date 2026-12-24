// Package formulas holds what the program is built with: the views, whose files api/ makes.
package formulas

import "embed"

// Views has the files of views/: what a formula can read of each kind, with the type of every
// field (api/src/custom_limit/views.rs).
//
//go:embed views/*.json
var Views embed.FS
