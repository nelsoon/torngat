package formula

import (
	_ "embed"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nelsoon/torngat/formulas"
)

func views(t testing.TB) map[string]*View {
	t.Helper()
	all, err := LoadViews(formulas.Views)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// said reads JSON as the protocol does: numbers are not rounded.
func said(t testing.TB, text string) map[string]any {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var v map[string]any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// instance is the object of the vectors. crates/formula-client/examples/program.rs asks with it too.
//
//go:embed testdata/instance.json
var instance string

func conditions(t testing.TB) *View {
	t.Helper()
	dir, err := formulas.Conditions()
	if err != nil {
		t.Fatal(err)
	}
	all, err := LoadViews(dir)
	if err != nil || len(all) != 1 || all["condition/1"] == nil {
		t.Fatalf("%d views, %v", len(all), err)
	}
	return all["condition/1"]
}

// tagged is the object of the vectors of conditions.
//
//go:embed testdata/conditions/instance.json
var tagged string
