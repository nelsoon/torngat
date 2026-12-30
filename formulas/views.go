// Package formulas holds what the program is built with: the views, whose files api/ makes.
package formulas

import (
	"embed"
	"io/fs"
)

// Views has the files of views/: what a formula can read of each kind, with the type of every
// field (api/src/custom_constraint/views.rs).
//
//go:embed views/*.json
var Views embed.FS

//go:embed conditions/views/*.json
var conditions embed.FS

// Conditions has the view of the conditions of role bindings and deny rules
// (crates/formula-client/src/condition.rs), as Views has those of the constraints. It is apart, as a program
// serves the one or the other.
func Conditions() (fs.FS, error) { return fs.Sub(conditions, "conditions") }
