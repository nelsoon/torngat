package formula

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/expr"
	_ "cel.dev/expr/conformance/proto2"
	_ "cel.dev/expr/conformance/proto3"
	conformance "cel.dev/expr/conformance/test"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
)

// The official files of the language, whole (testdata/conformance/README.md): each formula of them
// is refused by the check, or gives the answer that the file says. How many of each file are
// answered is written down, so that a new version of the library or a change of the allowed part
// cannot move one unseen.
func TestEveryOfficialFormulaIsRefusedOrAnsweredAsTheLanguageSays(t *testing.T) {
	answered := map[string]string{}
	content, err := os.ReadFile("testdata/conformance-answered.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, &answered); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("testdata/conformance/*.textproto")
	if err != nil || len(files) != 33 {
		t.Fatalf("%d official files: %v", len(files), err)
	}
	for _, path := range files {
		name := strings.TrimSuffix(filepath.Base(path), ".textproto")
		t.Run(name, func(t *testing.T) {
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var file conformance.SimpleTestFile
			if err := prototext.Unmarshal(content, &file); err != nil {
				t.Fatal(err)
			}
			all, taken := 0, 0
			for _, section := range file.Section {
				for _, c := range section.Test {
					all++
					took, err := official(c)
					if took {
						taken++
					}
					if err != nil {
						t.Errorf("%s/%s: %q: %v", section.Name, c.Name, c.Expr, err)
					}
				}
			}
			if got := fmt.Sprintf("%d of %d", taken, all); got != answered[name] {
				t.Errorf("answers %s, and %s is written down", got, answered[name])
			}
		})
	}
}

// official tells whether the check takes the formula, and what is wrong with its answer.
func official(c *conformance.SimpleTest) (bool, error) {
	// A view always has a field.
	declared := map[string]any{"unused": "int"}
	for _, d := range c.TypeEnv {
		if of := declaration(d.GetIdent().GetType()); of != nil {
			declared[d.Name] = of
		}
	}
	v, err := NewView("official", declared)
	if err != nil {
		return false, err
	}
	m, refused := v.makeOf(c.Expr, nil)
	// No view has names that a container shortens, and has() and the loops are always there.
	if refused != nil || c.Container != "" || c.DisableMacros {
		return false, nil
	}
	input := Input{}
	for name, bound := range c.Bindings {
		if input[name], err = cel.ProtoAsValue(types.DefaultTypeAdapter, bound.GetValue()); err != nil {
			return true, err
		}
	}
	got, failed := m.run(context.Background(), input)
	if c.GetEvalError() != nil || c.GetAnyEvalErrors() != nil {
		if failed == nil {
			return true, fmt.Errorf("answers %v, and must fail", got)
		}
		return true, nil
	}
	if failed != nil {
		return true, fmt.Errorf("fails: %v", failed.Reason)
	}
	want := ref.Val(types.True)
	if said := c.GetValue(); said != nil {
		want, err = cel.ProtoAsValue(types.DefaultTypeAdapter, said)
	} else if said := c.GetTypedResult().GetResult(); said != nil {
		want, err = cel.ProtoAsValue(types.DefaultTypeAdapter, said)
	}
	if err != nil {
		return true, err
	}
	a, err1 := cel.ValueAsProto(got)
	b, err2 := cel.ValueAsProto(want)
	if err1 != nil || err2 != nil || !proto.Equal(a, b) {
		return true, fmt.Errorf("answers %v, and must answer %v", got, want)
	}
	return true, nil
}

// declaration is a type as a view says it, or nil when no view can have it.
func declaration(t *expr.Type) any {
	element := func(word string, t *expr.Type) any {
		if of := declaration(t); of != nil {
			return map[string]any{word: of}
		}
		return nil
	}
	switch t.GetPrimitive() {
	case expr.Type_BOOL:
		return "bool"
	case expr.Type_INT64:
		return "int"
	case expr.Type_STRING:
		return "string"
	}
	if l := t.GetListType(); l != nil {
		return element("list", l.ElemType)
	}
	if m := t.GetMapType(); m != nil && m.KeyType.GetPrimitive() == expr.Type_STRING {
		return element("map", m.ValueType)
	}
	return nil
}
