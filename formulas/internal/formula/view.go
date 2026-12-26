// Package formula checks and runs formulas: the part of CEL that is allowed, on the closed list of
// fields of a view, within bounds of size, cost and time.
package formula

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

// View is what a formula can read: names, each with its type.
type View struct {
	Name   string
	fields map[string]*kind
	// the allowed part of the language here
	functions map[string][]string
	// whether it has the tags of a node
	tagged bool
	env    *cel.Env
}

// kind is the type of a field: a truth value, a whole number, a text, a time, or one of these made
// of them.
type kind struct {
	t *cel.Type
	// The tags of a node: a map of texts that a formula asks for exact keys and values alone.
	tags bool
	// of a list or a map (its keys are texts)
	element *kind
	// of an object
	fields map[string]*kind
}

var errView = errors.New("a view that cannot be declared")

// LoadViews declares every view of views/. One that it cannot declare whole is an error.
func LoadViews(dir fs.FS) (map[string]*View, error) {
	files, err := fs.Glob(dir, "views/*.json")
	if err != nil {
		return nil, err
	}
	views := map[string]*View{}
	for _, file := range files {
		content, err := fs.ReadFile(dir, file)
		if err != nil {
			return nil, err
		}
		var said struct {
			View   string
			Fields map[string]any
		}
		if err := json.Unmarshal(content, &said); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if said.View == "" || views[said.View] != nil {
			return nil, fmt.Errorf("%s: %w", file, errView)
		}
		v, err := NewView(said.View, said.Fields)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		views[v.Name] = v
	}
	if len(views) == 0 {
		return nil, errView
	}
	return views, nil
}

// NewView declares a view from its fields, each "int", "bool", "string", "time", "tags" (one at most),
// {"list": type}, {"map": type} or {"object": {name: type}}.
func NewView(name string, declared map[string]any) (*View, error) {
	objects := provider{}
	all, err := objects.declare(map[string]any{"object": declared})
	if err != nil {
		return nil, err
	}
	v := &View{Name: name, fields: all.fields, functions: functions, tagged: all.holds(isTags)}
	if all.holds(func(k *kind) bool { return k.is(types.TimestampKind) }) {
		v.functions = withTimes
	}
	options := append(language(v.functions), cel.CustomTypeProvider(objects))
	for name, k := range v.fields {
		options = append(options, cel.Variable(name, k.t))
	}
	v.env, err = cel.NewCustomEnv(options...)
	return v, err
}

// provider knows the objects of a view and nothing else: no type of cel-go's own, no constant.
type provider map[string]*kind

func (p provider) declare(said any) (*kind, error) {
	switch said {
	case "int":
		return &kind{t: cel.IntType}, nil
	case "bool":
		return &kind{t: cel.BoolType}, nil
	case "string":
		return &kind{t: cel.StringType}, nil
	case "time":
		return &kind{t: cel.TimestampType}, nil
	case "tags":
		text := &kind{t: cel.StringType}
		return &kind{t: cel.MapType(text.t, text.t), element: text, tags: true}, nil
	}
	of, ok := said.(map[string]any)
	if !ok || len(of) != 1 {
		return nil, errView
	}
	if fields, ok := of["object"].(map[string]any); ok && len(fields) > 0 {
		return p.object(of, fields)
	}
	for word, element := range of {
		e, err := p.declare(element)
		if err != nil {
			return nil, err
		}
		switch word {
		case "list":
			return &kind{t: cel.ListType(e.t), element: e}, nil
		case "map":
			return &kind{t: cel.MapType(cel.StringType, e.t), element: e}, nil
		}
	}
	return nil, errView
}

func (p provider) object(said any, fields map[string]any) (*kind, error) {
	// The type's name is its declaration: two objects of the same fields are of one type, and no
	// formula can write the name.
	name, err := json.Marshal(said)
	if err != nil {
		return nil, err
	}
	k := &kind{t: cel.ObjectType(string(name)), fields: map[string]*kind{}}
	for field, t := range fields {
		if k.fields[field], err = p.declare(t); err != nil {
			return nil, err
		}
	}
	p[string(name)] = k
	return k, nil
}

func (p provider) EnumValue(string) ref.Val         { return types.NewErr("no such constant") }
func (p provider) FindIdent(string) (ref.Val, bool) { return nil, false }

func (p provider) FindStructType(object string) (*cel.Type, bool) {
	if k, ok := p[object]; ok {
		return types.NewTypeTypeWithParam(k.t), true
	}
	return nil, false
}

func (p provider) FindStructFieldNames(string) ([]string, bool) {
	return nil, false
}

func (p provider) FindStructFieldType(object, field string) (*types.FieldType, bool) {
	if k, ok := p[object]; ok {
		if f, ok := k.fields[field]; ok {
			return &types.FieldType{Type: f.t}, true
		}
	}
	return nil, false
}

func (p provider) NewValue(string, map[string]ref.Val) ref.Val {
	return types.NewErr("no object can be made")
}

// Input is what a request asks about, in the types of its view.
type Input map[string]any

// Input gives the values of a request's input the types that the view says. An input with another
// field, without one, or with a value of another type is not one of the view.
func (v *View) Input(said map[string]any) (Input, bool) {
	read, ok := (&kind{t: cel.AnyType, fields: v.fields}).value(said)
	fields, _ := read.(map[string]any)
	return fields, ok
}

func (k *kind) is(t types.Kind) bool { return k.t.Kind() == t }

func isTags(k *kind) bool { return k.tags }

// holds tells whether it, or one that is in it, is such a one.
func (k *kind) holds(is func(*kind) bool) bool {
	if is(k) || k.element != nil && k.element.holds(is) {
		return true
	}
	for _, field := range k.fields {
		if field.holds(is) {
			return true
		}
	}
	return false
}

// written is how a time is written, in a formula and in an input. It is less than cel-go takes, which
// has small letters and any number of digits too: another implementation may not.
var written = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$`)

// instant reads a time, from year 1 to year 9999.
func instant(text string) (types.Timestamp, bool) {
	if !written.MatchString(text) {
		return types.Timestamp{}, false
	}
	t, ok := types.String(text).ConvertToType(types.TimestampType).(types.Timestamp)
	return t, ok
}

func (k *kind) value(said any) (any, bool) {
	switch said := said.(type) {
	case string:
		if k.is(types.TimestampKind) {
			return instant(said)
		}
		return said, k.is(types.StringKind)
	case bool:
		return said, k.is(types.BoolKind)
	case json.Number:
		n, err := strconv.ParseInt(said.String(), 10, 64)
		return n, err == nil && k.is(types.IntKind)
	case []any:
		if !k.is(types.ListKind) {
			return nil, false
		}
		list := make([]any, len(said))
		for i, e := range said {
			var ok bool
			if list[i], ok = k.element.value(e); !ok {
				return nil, false
			}
		}
		return list, true
	case map[string]any:
		if k.fields == nil && !k.is(types.MapKind) || k.fields != nil && len(said) != len(k.fields) {
			return nil, false
		}
		fields := make(map[string]any, len(said))
		for name, e := range said {
			of := k.element
			if k.fields != nil {
				of = k.fields[name]
			}
			if of == nil {
				return nil, false
			}
			var ok bool
			if fields[name], ok = of.value(e); !ok {
				return nil, false
			}
		}
		return fields, true
	}
	return nil, false
}
