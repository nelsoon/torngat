package formula

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

// Any text is refused with a place that is in it, or is a formula within the bounds that names
// fields of its view, and that gives an answer or an error of its own: never a caught panic of the
// library, never late by much.
func FuzzFormula(f *testing.F) {
	fuzz(f, views(f)["limit/instance/1"], "testdata", instance)
}

// The same of conditions, and that an answer rests on the tags that the formula is said to name alone.
func FuzzCondition(f *testing.F) {
	// The program takes these escapes, and the API's scan does not: no vectors.
	f.Add(`resource.tags.env == '\x00' || resource.tags.env in ['\000', '\x00\x00']`)
	fuzz(f, conditions(f), "testdata/conditions", tagged)
}

func fuzz(f *testing.F, v *View, dir, object string) {
	for _, c := range vectors(f, dir) {
		f.Add(c.Formula)
	}
	input, _ := v.Input(said(f, object))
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
		if v.tagged {
			all, f1 := m.run(context.Background(), input)
			some, f2 := m.run(context.Background(), onlyNamed(input, m.measured.Tags))
			if !same(all, f1, some, f2) {
				t.Fatalf("%v, %+v, and %v, %+v with the tags %q alone", all, f1, some, f2, m.measured.Tags)
			}
		}
	})
}

// onlyNamed is an input of conditions as the API makes it from the tags that a formula names: no other
// key, and a value that it does not name is one that no tag can have.
func onlyNamed(input Input, named []NamedTag) Input {
	all := input["resource"].(map[string]any)["tags"].(map[string]any)
	some := map[string]any{}
	for _, tag := range named {
		if value, ok := all[tag.Key]; ok {
			if !slices.Contains(tag.Values, value.(string)) {
				// The program takes '\x00' in a formula, which the API's scan refuses: not one of those.
				other := "\x00"
				for slices.Contains(tag.Values, other) {
					other += "\x00"
				}
				value = other
			}
			some[tag.Key] = value
		}
	}
	return Input{"resource": map[string]any{"tags": some}, "request": input["request"]}
}

func same(a ref.Val, f1 *Failed, b ref.Val, f2 *Failed) bool {
	if f1 != nil || f2 != nil {
		return f1 != nil && f2 != nil && f1.Reason == f2.Reason
	}
	return a.Equal(b) == types.True
}
