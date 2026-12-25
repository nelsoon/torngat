package formula

import (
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

const instance = `{
	"resource": {"name": "shop-web-1", "labels": {"team": "core", "n": "9007199254740993"}, "spec": {
		"vcpus": 4, "memory_mib": 9007199254740993, "power_state": "running",
		"capabilities": ["live_migratable"],
		"boot_disk": {"volume_type": "fast", "size_gib": 10, "keep": true,
			"image": {"name": "debian", "platform": true}},
		"disks": [{"volume": "data"}, {"volume": "logs"}],
		"interfaces": [{"network": "prod-a"}]}},
	"old": {"name": "", "labels": {}, "spec": {
		"vcpus": 0, "memory_mib": 0, "power_state": "", "capabilities": [],
		"boot_disk": {"volume_type": "", "size_gib": 0, "keep": false,
			"image": {"name": "", "platform": false}},
		"disks": [], "interfaces": []}},
	"project": {"name": "shop", "tags": {"env": "prod"}},
	"request": {"method": "create"}}`
