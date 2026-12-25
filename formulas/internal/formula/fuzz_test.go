package formula

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cel.dev/cel-go/interpreter"
)

// Any text is refused with a place that is in it, or is a formula within the bounds that names
// fields of its view, and that gives an answer or an error of its own: never a caught panic of the
// library, never late by much.
func FuzzFormula(f *testing.F) {
	v := views(f)["limit/instance/1"]
	for _, c := range vectors(f) {
		f.Add(c.Formula)
	}
	input, _ := v.Input(said(f, instance))
	paths := map[string]bool{}
	var add func(name string, k *kind)
	add = func(name string, k *kind) {
		paths[name] = true
		for field, of := range k.fields {
			add(name+"."+field, of)
		}
	}
	for name, k := range v.fields {
		add(name, k)
	}
	f.Fuzz(func(t *testing.T, text string) {
		// Much more than what it takes: a fuzzer runs beside others. It ends the process, as a formula
		// that never comes back would only look like the end of the fuzzer's time.
		late := time.AfterFunc(3*time.Second, func() { panic("no end after 3 s: " + text) })
		defer late.Stop()
		m, failed := v.make(text)
		if failed != nil {
			if failed.At != nil && (*failed.At < 0 || int(*failed.At) > utf8.RuneCountInString(text)) {
				t.Fatalf("refused at %d", *failed.At)
			}
			return
		}
		if m.measured.Depth > MaxDepth || m.measured.Nodes > MaxNodes || len(text) > MaxBytes {
			t.Fatalf("over a bound: %+v", m.measured)
		}
		for _, name := range m.measured.Names {
			if !paths[name] {
				t.Fatalf("reads %q", name)
			}
		}
		out, _, err := m.program.ContextEval(context.Background(), map[string]any(input))
		var stopped interpreter.EvalCancelledError
		switch {
		case err == nil:
			if _, ok := out.Value().(bool); !ok {
				t.Fatalf("answers %v", out)
			}
		case errors.As(err, &stopped):
			t.Fatalf("so small an object passed a limit: %v", err)
		case strings.Contains(err.Error(), "internal error"), strings.Contains(err.Error(), "no such overload"):
			t.Fatalf("not an error of the language: %v", err)
		}
	})
}
