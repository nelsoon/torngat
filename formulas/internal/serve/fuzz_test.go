package serve

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/nelsoon/torngat/formulas/internal/wire"
)

// A frame of any bytes is refused, or has an answer in the protocol with a result for each formula.
func FuzzFrame(f *testing.F) {
	s := start(f)
	frame := func(body string) {
		var out bytes.Buffer
		if err := wire.WriteFrame(&out, []byte(body)); err != nil {
			f.Fatal(err)
		}
		f.Add(out.Bytes())
	}
	frame(hello)
	frame(`{"id":1,"op":"check","env":"limit/instance/1","formulas":["resource.spec.vcpus <= 8","1.5 < 2.0"]}`)
	frame(`{"id":2,"op":"evaluate","env":"limit/volume/1","formulas":["true","resource.labels.team == 'core'"],"keep":true,"input":` + aVolume("data", 1) + `}`)
	f.Add([]byte{0, 3, 0, 1})
	f.Add([]byte{0, 0, 0, 5, '{', '}'})
	f.Fuzz(func(t *testing.T, sent []byte) {
		r := bytes.NewReader(sent)
		size, err := wire.ReadLen(r)
		if err != nil {
			return
		}
		body, err := wire.ReadBody(r, size)
		if err != nil {
			return
		}
		if h, err := wire.ParseHello(body); err == nil && len(h.Implementation) > 64 {
			t.Fatal("a name that is too long")
		}
		answer, err := s.answer(body)
		if err != nil || answer == nil {
			return
		}
		var asked struct {
			ID       uint64
			Formulas []string
		}
		if err := json.Unmarshal(body, &asked); err != nil {
			t.Fatalf("answers what is no JSON: %v", err)
		}
		if answer.ID != asked.ID || len(answer.Results) != len(asked.Formulas) {
			t.Fatalf("%d results for %d formulas", len(answer.Results), len(asked.Formulas))
		}
		if said, err := json.Marshal(answer); err != nil || len(said) > wire.MaxFrame {
			t.Fatalf("an answer of %d bytes: %v", len(said), err)
		}
	})
}
